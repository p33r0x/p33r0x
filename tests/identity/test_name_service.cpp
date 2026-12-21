// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Alexey Shvetsov <alexxyum@gmail.com>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://gnu.org>.

// Tests for the name service (PLAN sec. 4.3, step 8e-1): the username
// validation, the domain-tagged record key, the signed publication
// (make_name_record) and the resolution (resolve_name) over a DhtNode with an
// empty in-memory transport (local store only). Run: ./test_name_service
#include "common/test_util.h"
#include "identity/name_service.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace crypto   = p33r0x::crypto;
namespace dht      = p33r0x::dht;
namespace identity = p33r0x::identity;
using testutil::bytes;

namespace
{

// An empty in-memory transport: the tests exercise the local store only.
class EmptyTransport final : public dht::Transport
{
public:
    std::vector<dht::NodeContact> find_nodes(const dht::NodeContact& peer [[maybe_unused]],
                                             const dht::NodeId&      target [[maybe_unused]],
                                             std::size_t             k [[maybe_unused]]) override
    { return {}; }
    bool store(const dht::NodeContact& peer [[maybe_unused]], const dht::Record& record [[maybe_unused]]) override
    { return false; }
    bool get_record(const dht::NodeContact& peer [[maybe_unused]],
                    const dht::NodeId&      key [[maybe_unused]],
                    dht::Record&            out [[maybe_unused]]) override
    { return false; }
};

// A DhtNode with a controlled clock over the empty transport.
dht::DhtNode make_node(uint64_t now)
{
    static EmptyTransport transport;
    const dht::NodeId     id = dht::NodeId::from_data(bytes("test-node"));
    return dht::DhtNode(id, transport, 3, [now] { return now; }, dht::Endpoint{ "127.0.0.1", 4200 });
}

} // namespace

TEST(ValidUsername, BoundariesAndCharset)
{
    // Length bounds: 3..32.
    EXPECT_FALSE(identity::valid_username(""));
    EXPECT_FALSE(identity::valid_username("ab"));
    EXPECT_TRUE(identity::valid_username("abc"));
    EXPECT_TRUE(identity::valid_username(std::string(32, 'a')));
    EXPECT_FALSE(identity::valid_username(std::string(33, 'a')));
    // URL-safe set [A-Za-z0-9_.-].
    EXPECT_TRUE(identity::valid_username("alice_1"));
    EXPECT_TRUE(identity::valid_username("alice.smith"));
    EXPECT_TRUE(identity::valid_username("alice-smith"));
    EXPECT_TRUE(identity::valid_username("Alice99"));
    // Everything else is rejected.
    EXPECT_FALSE(identity::valid_username("alice smith")); // space
    EXPECT_FALSE(identity::valid_username("alice@home"));  // @
    EXPECT_FALSE(identity::valid_username("alice#1"));     // #
    EXPECT_FALSE(identity::valid_username("ali/ce"));      // /
    EXPECT_FALSE(identity::valid_username("ali\u0441e"));  // non-ASCII
}

TEST(NameRecordKey, DomainTaggedAndDistinct)
{
    const dht::NodeId k1 = identity::name_record_key("alice");
    const dht::NodeId k2 = identity::name_record_key("alice");
    const dht::NodeId k3 = identity::name_record_key("bob");
    // Deterministic; case matters (hashed as-is); distinct names -> distinct keys.
    EXPECT_EQ(k1, k2);
    EXPECT_NE(k1, k3);
    EXPECT_NE(identity::name_record_key("Alice"), k1);
    // The domain tag separates the key space: a name key is never an identity
    // node_id (which hashes "p33r0x/nodeid/v1" || pub).
    const crypto::KeyPair owner = crypto::KeyPair::generate();
    EXPECT_NE(k1, dht::node_id_from_public_key(owner));
}

TEST(MakeNameRecord, SignedAndVerifiable)
{
    const crypto::KeyPair owner = crypto::KeyPair::generate();
    const uint64_t        now   = 777'000;
    const dht::Record rec = identity::make_name_record(owner, "alice", now, identity::kNameRecordTtlMs);
    // The key is the domain-tagged name key, the account's pub travels inside,
    // the deadline is now + ttl, and the signature verifies.
    EXPECT_EQ(rec.key, identity::name_record_key("alice"));
    EXPECT_EQ(rec.pub, owner.pub_raw());
    EXPECT_EQ(rec.expires_at, now + identity::kNameRecordTtlMs);
    EXPECT_TRUE(rec.verify());
    EXPECT_FALSE(rec.expired(now + identity::kNameRecordTtlMs));
    EXPECT_TRUE(rec.expired(now + identity::kNameRecordTtlMs + 1));
    // An invalid name is rejected before anything is signed.
    EXPECT_THROW(identity::make_name_record(owner, "x", now), std::invalid_argument);
    EXPECT_THROW(identity::make_name_record(owner, "bad name", now), std::invalid_argument);
}

TEST(ResolveName, RoundTrip)
{
    const uint64_t        now    = 1'000'000;
    dht::DhtNode          node   = make_node(now);
    const crypto::KeyPair owner  = crypto::KeyPair::generate();
    const crypto::KeyPair owner2 = crypto::KeyPair::public_from_raw(owner.pub_raw());
    node.store(identity::make_name_record(owner, "alice", now));
    const auto resolved = identity::resolve_name(node, "alice", now);
    ASSERT_TRUE(resolved.has_value());
    EXPECT_EQ(resolved->pub_raw(), owner.pub_raw());
    // The resolved pub yields the node_id the onion descriptor is keyed by.
    EXPECT_EQ(dht::node_id_from_public_key(*resolved), dht::node_id_from_public_key(owner2));
    // An unknown name is simply absent.
    EXPECT_FALSE(identity::resolve_name(node, "bob", now).has_value());
    // The record has expired by then.
    EXPECT_FALSE(identity::resolve_name(node, "alice", now + identity::kNameRecordTtlMs + 1).has_value());
}

TEST(ResolveName, RejectsTamperedAndMismatched)
{
    const uint64_t        now   = 1'000'000;
    dht::DhtNode          node  = make_node(now);
    const crypto::KeyPair owner = crypto::KeyPair::generate();

    // A record whose key is for "alice" but whose value carries "bob": the
    // signature is valid (the owner signed it), but the value's name does not
    // match the requested one -> rejected (defense in depth).
    dht::Record mismatched;
    mismatched.key = identity::name_record_key("alice");
    mismatched.pub = owner.pub_raw();
    std::vector<uint8_t> value;
    value.push_back(3); // name_len
    value.insert(value.end(), { 'b', 'o', 'b' });
    for (int i = 0; i < 8; ++i)
        value.push_back(0); // registered_at = 0
    mismatched.value      = value;
    mismatched.expires_at = now + identity::kNameRecordTtlMs;
    mismatched.sig        = owner.sign(mismatched.signing_payload());
    node.store(mismatched);
    EXPECT_FALSE(identity::resolve_name(node, "alice", now).has_value());

    // A tampered value breaks the signature.
    node.store(identity::make_name_record(owner, "carol", now));
    // (Re-store a tampered copy under the same key: same owner, allowed.)
    dht::Record tampered = identity::make_name_record(owner, "carol", now);
    tampered.value[0]    = static_cast<uint8_t>(tampered.value[0] ^ 0xff);
    node.store(tampered);
    EXPECT_FALSE(identity::resolve_name(node, "carol", now).has_value());
}