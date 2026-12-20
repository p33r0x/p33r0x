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

// Tests for the onion descriptor records (ONION.md §10): the value wire format,
// the derived record key (a separate namespace — the relay's node_id key is
// taken by its addr record), the signed publication
// (make_onion_descriptor_record), the self-contained resolution
// (resolve_onion_descriptor, how guard relays are looked up) and the contact-
// bound lookup (lookup_onion_descriptor) over a DhtNode with an empty
// in-memory transport (local store only — replication is the DHT's job,
// tested in test_dht). Run: ./test_onion_descriptor
#include "onion/onion_descriptor.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"
#include "net/peer_addr.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace crypto = p33r0x::crypto;
namespace dht    = p33r0x::dht;
namespace net    = p33r0x::net;
namespace onion  = p33r0x::onion;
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

onion::OnionDescriptor make_descriptor(uint16_t port)
{
    onion::OnionDescriptor d;
    d.onion_addr    = dht::Endpoint{ "127.0.0.1", port };
    d.advertised_ip = "203.0.113.7";
    return d;
}

} // namespace

TEST(OnionDescriptor, EncodeWireFormat)
{
    onion::OnionDescriptor d;
    d.onion_addr    = dht::Endpoint{ "ab", 0x0102 }; // host "ab", port LE
    d.advertised_ip = "cd";
    std::vector<uint8_t> wire;
    ASSERT_TRUE(onion::encode_onion_descriptor(d, wire));
    // host_len(2) || 'a' 'b' || port LE (0x02 0x01) || ip_len(2) || 'c' 'd'
    ASSERT_EQ(wire.size(), 8u);
    EXPECT_EQ(wire[0], 2); // host_len
    EXPECT_EQ(wire[1], 'a');
    EXPECT_EQ(wire[2], 'b');
    EXPECT_EQ(wire[3], 0x02); // port LE low byte
    EXPECT_EQ(wire[4], 0x01); // port LE high byte
    EXPECT_EQ(wire[5], 2);    // ip_len
    EXPECT_EQ(wire[6], 'c');
    EXPECT_EQ(wire[7], 'd');
}

TEST(OnionDescriptor, DecodeRoundTrip)
{
    const onion::OnionDescriptor in = make_descriptor(4205);
    std::vector<uint8_t>         wire;
    ASSERT_TRUE(onion::encode_onion_descriptor(in, wire));
    onion::OnionDescriptor out;
    ASSERT_TRUE(onion::decode_onion_descriptor(wire, out));
    EXPECT_EQ(out.onion_addr.host, "127.0.0.1");
    EXPECT_EQ(out.onion_addr.port, 4205);
    EXPECT_EQ(out.advertised_ip, "203.0.113.7");
}

TEST(OnionDescriptor, EncodeRejectsTooLong)
{
    onion::OnionDescriptor d;
    d.onion_addr    = dht::Endpoint{ std::string(256, 'x'), 1 };
    d.advertised_ip = "1.2.3.4";
    std::vector<uint8_t> wire{ 1, 2, 3 };
    EXPECT_FALSE(onion::encode_onion_descriptor(d, wire));
    EXPECT_EQ(wire.size(), 3u); // unchanged on failure
}

TEST(OnionDescriptor, DecodeRejectsMalformed)
{
    onion::OnionDescriptor out;
    // Too short to even carry a host_len.
    EXPECT_FALSE(onion::decode_onion_descriptor(std::vector<uint8_t>(1, 4), out));
    // host_len claims more bytes than are present.
    std::vector<uint8_t> bad{ 200, 'a', 'b' };
    EXPECT_FALSE(onion::decode_onion_descriptor(bad, out));
}

TEST(OnionDescriptorKey, SeparateNamespace)
{
    const dht::NodeId id  = dht::NodeId::from_data(bytes("relay-1"));
    const dht::NodeId key = onion::onion_descriptor_key(id);
    // The descriptor key is a domain-tagged derivation: never the node_id
    // itself (the addr record owns that key), deterministic, and distinct per
    // node_id.
    EXPECT_NE(key, id);
    EXPECT_EQ(key, onion::onion_descriptor_key(id));
    EXPECT_NE(key, onion::onion_descriptor_key(dht::NodeId::from_data(bytes("relay-2"))));
}

TEST(MakeOnionDescriptorRecord, SignedAndVerifiable)
{
    const crypto::KeyPair owner = crypto::KeyPair::generate();
    const uint64_t        now   = 555'000;
    const dht::Record     rec   = onion::make_onion_descriptor_record(
            owner, make_descriptor(4205), now, onion::kOnionDescriptorTtlMs);
    // The key is the derived descriptor key of the identity's node_id, the
    // owner's pub travels in the record; the deadline is now + ttl.
    EXPECT_EQ(rec.key, onion::onion_descriptor_key(dht::node_id_from_public_key(owner)));
    EXPECT_EQ(rec.pub, owner.pub_raw());
    EXPECT_EQ(rec.expires_at, now + onion::kOnionDescriptorTtlMs);
    EXPECT_TRUE(rec.verify());
    EXPECT_FALSE(rec.expired(now + onion::kOnionDescriptorTtlMs));
    EXPECT_TRUE(rec.expired(now + onion::kOnionDescriptorTtlMs + 1));
}

TEST(MakeOnionDescriptorRecord, TamperBreaksSignature)
{
    const crypto::KeyPair owner = crypto::KeyPair::generate();
    const dht::Record rec = onion::make_onion_descriptor_record(owner, make_descriptor(4205), 0);
    // Tampering with the value breaks the signature (verified against the pub
    // the record carries).
    dht::Record tampered = rec;
    tampered.value[0]    = static_cast<uint8_t>(tampered.value[0] ^ 0xff);
    EXPECT_FALSE(tampered.verify());
}

TEST(LookupOnionDescriptor, FindsPublishedDescriptor)
{
    const uint64_t        now       = 1'000'000;
    dht::DhtNode          node      = make_node(now);
    const crypto::KeyPair owner     = crypto::KeyPair::generate();
    const crypto::KeyPair owner_pub = crypto::KeyPair::public_from_raw(owner.pub_raw());
    const dht::Record rec = onion::make_onion_descriptor_record(owner, make_descriptor(4205), now);
    EXPECT_EQ(node.store(rec), 0u); // no peers: stored locally only
    const auto found =
            onion::lookup_onion_descriptor(node, dht::node_id_from_public_key(owner), owner_pub, now);
    ASSERT_TRUE(found.has_value());
    EXPECT_EQ(found->onion_addr.host, "127.0.0.1");
    EXPECT_EQ(found->onion_addr.port, 4205);
    EXPECT_EQ(found->advertised_ip, "203.0.113.7");
}

TEST(LookupOnionDescriptor, RejectsWrongKeyExpiryAndMissing)
{
    const uint64_t        now       = 1'000'000;
    dht::DhtNode          node      = make_node(now);
    const crypto::KeyPair owner     = crypto::KeyPair::generate();
    const crypto::KeyPair owner_pub = crypto::KeyPair::public_from_raw(owner.pub_raw());
    const crypto::KeyPair alien     = crypto::KeyPair::generate();
    const crypto::KeyPair alien_pub = crypto::KeyPair::public_from_raw(alien.pub_raw());
    const dht::Record rec = onion::make_onion_descriptor_record(owner, make_descriptor(4205), now);
    node.store(rec);
    const dht::NodeId owner_id = dht::node_id_from_public_key(owner);
    // A foreign public key does not verify the owner's signature.
    EXPECT_FALSE(onion::lookup_onion_descriptor(node, owner_id, alien_pub, now).has_value());
    // The record has expired by then.
    EXPECT_FALSE(onion::lookup_onion_descriptor(
                         node, owner_id, owner_pub, now + onion::kOnionDescriptorTtlMs + 1)
                         .has_value());
    // An unknown key is simply absent.
    const dht::NodeId other = dht::NodeId::from_data(bytes("other-key"));
    EXPECT_FALSE(onion::lookup_onion_descriptor(node, other, owner_pub, now).has_value());
}

TEST(ResolveOnionDescriptor, FindsPublishedDescriptorSelfContained)
{
    // Guard-style resolution: the client knows only the relay's node_id (no
    // contact key); the pub travels inside the record.
    const uint64_t        now      = 1'000'000;
    dht::DhtNode          node     = make_node(now);
    const crypto::KeyPair relay    = crypto::KeyPair::generate();
    const dht::NodeId     relay_id = dht::node_id_from_public_key(relay);
    node.store(onion::make_onion_descriptor_record(relay, make_descriptor(4205), now));
    const auto resolved = onion::resolve_onion_descriptor(node, relay_id, now);
    ASSERT_TRUE(resolved.has_value());
    EXPECT_EQ(resolved->pub, relay.pub_raw());
    EXPECT_EQ(resolved->descriptor.onion_addr.port, 4205);
    EXPECT_EQ(resolved->descriptor.advertised_ip, "203.0.113.7");
    // An unknown relay is simply absent.
    const dht::NodeId other = dht::NodeId::from_data(bytes("other-relay"));
    EXPECT_FALSE(onion::resolve_onion_descriptor(node, other, now).has_value());
    // The record has expired by then.
    EXPECT_FALSE(
            onion::resolve_onion_descriptor(node, relay_id, now + onion::kOnionDescriptorTtlMs + 1).has_value());
}

TEST(ResolveOnionDescriptor, RejectsSpoofedOwnerAndTampering)
{
    const uint64_t        now       = 1'000'000;
    dht::DhtNode          node      = make_node(now);
    const crypto::KeyPair victim    = crypto::KeyPair::generate();
    const crypto::KeyPair attacker  = crypto::KeyPair::generate();
    const dht::NodeId     victim_id = dht::node_id_from_public_key(victim);
    // A first-writer attack: a record under the victim's derived key carrying
    // the attacker's pub (the attacker signs it, so the signature is valid).
    dht::Record spoofed;
    spoofed.key = onion::onion_descriptor_key(victim_id);
    spoofed.pub = attacker.pub_raw();
    onion::OnionDescriptor bad;
    bad.onion_addr    = dht::Endpoint{ "198.51.100.1", 9 };
    bad.advertised_ip = "198.51.100.1";
    onion::encode_onion_descriptor(bad, spoofed.value);
    spoofed.expires_at = now + onion::kOnionDescriptorTtlMs;
    spoofed.sig        = attacker.sign(spoofed.signing_payload());
    node.store(spoofed);
    // The pub does not yield the victim's node_id: rejected.
    EXPECT_FALSE(onion::resolve_onion_descriptor(node, victim_id, now).has_value());
    // A legitimate record under another key is unaffected by the spoof.
    node.store(onion::make_onion_descriptor_record(victim, make_descriptor(4205), now));
    const auto resolved = onion::resolve_onion_descriptor(node, victim_id, now);
    ASSERT_TRUE(resolved.has_value());
    EXPECT_EQ(resolved->descriptor.onion_addr.port, 4205);
    // Tampering with a resolved record's value breaks the signature.
    const dht::Record good = onion::make_onion_descriptor_record(victim, make_descriptor(4205), now);
    dht::Record tampered = good;
    tampered.value[0]    = static_cast<uint8_t>(tampered.value[0] ^ 0xff);
    node.store(tampered); // same key+pub as good: allowed overwrite
    EXPECT_FALSE(onion::resolve_onion_descriptor(node, victim_id, now).has_value());
}

TEST(OnionDescriptor, CoexistsWithAddrRecord)
{
    // Regression for the key collision: the relay's addr record and onion
    // descriptor share the owner (same node_id) but must not overwrite each
    // other — the descriptor lives under the derived key.
    const uint64_t        now       = 1'000'000;
    dht::DhtNode          node      = make_node(now);
    const crypto::KeyPair owner     = crypto::KeyPair::generate();
    const crypto::KeyPair owner_pub = crypto::KeyPair::public_from_raw(owner.pub_raw());
    net::ObservedAddr     observed;
    observed.host          = "127.0.0.1";
    observed.family        = 4;
    observed.addr          = { 127, 0, 0, 1 };
    observed.port          = 4201;
    const dht::Record addr = net::make_addr_record(owner, observed, now);
    node.store(addr);
    node.store(onion::make_onion_descriptor_record(owner, make_descriptor(4205), now));
    // Both records are present under their own keys.
    EXPECT_TRUE(node.has_local(addr.key));
    EXPECT_TRUE(node.has_local(onion::onion_descriptor_key(dht::node_id_from_public_key(owner))));
    EXPECT_TRUE(net::lookup_peer_addr(node, addr.key, owner_pub, now).has_value());
    EXPECT_TRUE(onion::resolve_onion_descriptor(node, dht::node_id_from_public_key(owner), now).has_value());
}