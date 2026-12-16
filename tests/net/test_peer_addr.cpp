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

// Tests for the peer address records in the DHT (PLAN §5.2, step A): the
// value wire format, the NodeId derivation from the identity public key,
// the signed publication (make_addr_record) and the lookup with the
// signature + expiry checks (lookup_peer_addr) over a DhtNode with an empty
// in-memory transport (local store only — the replication itself is the
// DHT's job, tested in test_dht). Run: ./test_peer_addr
#include "net/peer_addr.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace net    = p33r0x::net;
namespace dht    = p33r0x::dht;
namespace crypto = p33r0x::crypto;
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

net::ObservedAddr make_observed(uint16_t port)
{
    net::ObservedAddr observed;
    observed.host   = "127.0.0.1";
    observed.family = 4;
    observed.addr   = { 127, 0, 0, 1 };
    observed.port   = port;
    return observed;
}

} // namespace

TEST(NodeIdFromPublicKey, DeterministicAndDistinct)
{
    const crypto::KeyPair k1   = crypto::KeyPair::generate();
    const crypto::KeyPair k2   = crypto::KeyPair::generate();
    const dht::NodeId     id1a = dht::node_id_from_public_key(k1);
    const dht::NodeId     id1b = dht::node_id_from_public_key(k1);
    const dht::NodeId     id2  = dht::node_id_from_public_key(k2);
    EXPECT_EQ(id1a, id1b); // deterministic
    EXPECT_NE(id1a, id2);  // different keys -> different IDs
    // The span overload matches the KeyPair overload.
    EXPECT_EQ(id1a, dht::node_id_from_public_key(std::span<const uint8_t>(k1.pub_raw())));
    // A wrong-size key is a programmer error.
    const std::vector<uint8_t> short_key(10, 0);
    EXPECT_THROW(dht::node_id_from_public_key(std::span<const uint8_t>(short_key)), std::invalid_argument);
}

TEST(PeerAddrValue, EncodeWireFormat)
{
    net::PeerAddrValue in;
    in.family = 6;
    in.port   = 0x0102; // on the wire: 0x02 0x01 (LE)
    in.ts     = 0x0100; // on the wire: 0x00 0x01 ... (LE)
    in.addr   = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    std::vector<uint8_t> wire;
    ASSERT_TRUE(net::encode_peer_addr_value(in, wire));
    ASSERT_EQ(wire.size(), net::kPeerAddrValueSize);
    EXPECT_EQ(wire[0], 6);     // family first
    EXPECT_EQ(wire[1], 1);     // first address byte
    EXPECT_EQ(wire[16], 16);   // last address byte
    EXPECT_EQ(wire[17], 0x02); // port LE low byte
    EXPECT_EQ(wire[18], 0x01); // port LE high byte
    EXPECT_EQ(wire[20], 0x01); // ts LE byte (0x0100 at offset 19)
}

TEST(PeerAddrValue, DecodeRoundTrip)
{
    net::PeerAddrValue in;
    in.family = 6;
    in.port   = 9;
    in.ts     = 0xdeadbeefcafeULL;
    in.addr   = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    std::vector<uint8_t> wire;
    ASSERT_TRUE(net::encode_peer_addr_value(in, wire));
    net::PeerAddrValue out;
    ASSERT_TRUE(net::decode_peer_addr_value(wire, out));
    EXPECT_EQ(out.family, 6);
    EXPECT_EQ(out.port, 9);
    EXPECT_EQ(out.ts, 0xdeadbeefcafeULL);
    EXPECT_EQ(out.addr, in.addr);
}

TEST(PeerAddrValue, EncodeRejectsBadFamily)
{
    net::PeerAddrValue in;
    in.family = 0;
    std::vector<uint8_t> wire{ 1, 2, 3 };
    EXPECT_FALSE(net::encode_peer_addr_value(in, wire));
    EXPECT_EQ(wire.size(), 3u); // unchanged on failure
}

TEST(PeerAddrValue, DecodeRejectsMalformed)
{
    net::PeerAddrValue out;
    // Too short.
    EXPECT_FALSE(net::decode_peer_addr_value(std::vector<uint8_t>(20, 4), out));
    // Right size, bad family.
    std::vector<uint8_t> bad_family(net::kPeerAddrValueSize, 0);
    bad_family[0] = 3;
    EXPECT_FALSE(net::decode_peer_addr_value(bad_family, out));
}

TEST(PeerAddrHost, FromBytesAndInvalidFamily)
{
    net::PeerAddrValue v4;
    v4.family = 4;
    v4.addr   = { 127, 0, 0, 1 };
    EXPECT_EQ(net::peer_addr_host(v4), "127.0.0.1");
    net::PeerAddrValue bad;
    bad.family = 9;
    EXPECT_EQ(net::peer_addr_host(bad), "");
}

TEST(MakeAddrRecord, SignedAndVerifiable)
{
    const crypto::KeyPair owner     = crypto::KeyPair::generate();
    const crypto::KeyPair owner_pub = crypto::KeyPair::public_from_raw(owner.pub_raw());
    const uint64_t        now       = 555'000;
    const dht::Record rec = net::make_addr_record(owner, make_observed(4201), now, net::kPeerAddrTtlMs);
    // The key is bound to the identity; the deadline is now + ttl.
    EXPECT_EQ(rec.key, dht::node_id_from_public_key(owner));
    EXPECT_EQ(rec.expires_at, now + net::kPeerAddrTtlMs);
    EXPECT_TRUE(rec.verify(owner_pub));
    EXPECT_FALSE(rec.expired(now + net::kPeerAddrTtlMs));
    EXPECT_TRUE(rec.expired(now + net::kPeerAddrTtlMs + 1));
}

TEST(MakeAddrRecord, TamperBreaksSignatureAndBadFamilyThrows)
{
    const crypto::KeyPair owner     = crypto::KeyPair::generate();
    const crypto::KeyPair owner_pub = crypto::KeyPair::public_from_raw(owner.pub_raw());
    const dht::Record     rec       = net::make_addr_record(owner, make_observed(4201), 0);
    // Tampering with the value breaks the signature.
    dht::Record tampered = rec;
    tampered.value[0]    = static_cast<uint8_t>(tampered.value[0] ^ 0xff);
    EXPECT_FALSE(tampered.verify(owner_pub));
    // An observed address without a family is a programmer error.
    net::ObservedAddr no_family = make_observed(1);
    no_family.family            = 0;
    EXPECT_THROW(net::make_addr_record(owner, no_family, 0), std::invalid_argument);
}

TEST(LookupPeerAddr, FindsPublishedAddress)
{
    const uint64_t        now       = 1'000'000;
    dht::DhtNode          node      = make_node(now);
    const crypto::KeyPair owner     = crypto::KeyPair::generate();
    const crypto::KeyPair owner_pub = crypto::KeyPair::public_from_raw(owner.pub_raw());
    const dht::Record rec = net::make_addr_record(owner, make_observed(4201), now, net::kPeerAddrTtlMs);
    EXPECT_EQ(node.store(rec), 0u); // no peers: stored locally only
    const auto found = net::lookup_peer_addr(node, rec.key, owner_pub, now);
    ASSERT_TRUE(found.has_value());
    EXPECT_EQ(found->family, 4);
    EXPECT_EQ(found->port, 4201);
    EXPECT_EQ(found->ts, now);
    EXPECT_EQ(net::peer_addr_host(*found), "127.0.0.1");
}

TEST(LookupPeerAddr, RejectsWrongKeyExpiryAndMissing)
{
    const uint64_t        now       = 1'000'000;
    dht::DhtNode          node      = make_node(now);
    const crypto::KeyPair owner     = crypto::KeyPair::generate();
    const crypto::KeyPair owner_pub = crypto::KeyPair::public_from_raw(owner.pub_raw());
    const crypto::KeyPair alien     = crypto::KeyPair::generate();
    const crypto::KeyPair alien_pub = crypto::KeyPair::public_from_raw(alien.pub_raw());
    const dht::Record rec = net::make_addr_record(owner, make_observed(4201), now, net::kPeerAddrTtlMs);
    node.store(rec);
    // A foreign public key does not verify the owner's signature.
    EXPECT_FALSE(net::lookup_peer_addr(node, rec.key, alien_pub, now).has_value());
    // The record has expired by then.
    EXPECT_FALSE(net::lookup_peer_addr(node, rec.key, owner_pub, now + net::kPeerAddrTtlMs + 1).has_value());
    // An unknown key is simply absent.
    const dht::NodeId other = dht::NodeId::from_data(bytes("other-key"));
    EXPECT_FALSE(net::lookup_peer_addr(node, other, owner_pub, now).has_value());
}