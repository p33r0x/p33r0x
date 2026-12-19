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

// Unit tests for the DHT layer: NodeId (Streebog-256, Kademlia metrics), the
// k-bucket RoutingTable, Record, and DhtNode (store/lookup/replication over an
// in-memory transport). Run: ./test_dht
#include "crypto/gost.h"
#include "dht/dht_node.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "dht/record.h"
#include "dht/routing_table.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"

#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace p33r0x::crypto;
using namespace p33r0x::dht;
using testutil::bytes;

namespace
{

// All-zero identifier (convenient local/target for crafted-distance tests).
NodeId zero_id()
{
    std::array<uint8_t, NodeId::kSize> arr{};
    return NodeId::from_bytes(arr);
}

// Identifier with a single non-zero byte at `pos` (crafted distances).
NodeId id_with_byte(std::size_t pos, uint8_t value)
{
    std::array<uint8_t, NodeId::kSize> arr{};
    arr[pos] = value;
    return NodeId::from_bytes(arr);
}

// Identifier with two crafted bytes (byte 0 = most significant, byte 31 = least).
NodeId id_with_two(uint8_t first, uint8_t last)
{
    std::array<uint8_t, NodeId::kSize> arr{};
    arr[0]                 = first;
    arr[NodeId::kSize - 1] = last;
    return NodeId::from_bytes(arr);
}

// Build a record properly signed by `owner`. The generic store does not
// require key == node_id(pub) (only the addr layer does), so `key` is arbitrary
// and `owner` is just a valid signer; rpc_store verifies the signature, so the
// record must carry the owner's pub and a real signature over key||pub||value.
Record make_record(const NodeId& key, const std::vector<uint8_t>& value, const KeyPair& owner, uint64_t expires)
{
    Record r;
    r.key        = key;
    r.pub        = owner.pub_raw();
    r.value      = value;
    r.expires_at = expires;
    r.sig        = owner.sign(r.signing_payload());
    return r;
}

// In-memory transport for tests: routes each RPC straight to the registered
// node's handler. An unregistered peer is "offline" (empty / false answers),
// which is how lookup's tolerance of dead nodes is exercised.
class MemoryTransport final : public Transport
{
public:
    void register_node(const NodeId& id, DhtNode* node) { nodes_[id] = node; }

    std::vector<NodeContact> find_nodes(const NodeContact& peer, const NodeId& target, std::size_t k) override
    {
        const auto it = nodes_.find(peer.id);
        if (it == nodes_.end())
            return {};
        return it->second->rpc_find_nodes(target, k);
    }

    bool store(const NodeContact& peer, const Record& record) override
    {
        const auto it = nodes_.find(peer.id);
        if (it == nodes_.end())
            return false;
        return it->second->rpc_store(record);
    }

    bool get_record(const NodeContact& peer, const NodeId& key, Record& out) override
    {
        const auto it = nodes_.find(peer.id);
        if (it == nodes_.end())
            return false;
        return it->second->rpc_get(key, out);
    }

private:
    std::map<NodeId, DhtNode*> nodes_;
};

// A small test network: one shared transport and one shared clock, so every
// node sees the same "now" and expiry behaviour is deterministic.
struct TestNet
{
    MemoryTransport                       transport;
    std::vector<std::unique_ptr<DhtNode>> nodes;
    uint64_t                              now       = 1000;
    uint16_t                              next_port = 2000;

    DhtNode* add(const NodeId& id, std::size_t k = 3)
    {
        const Endpoint ep{ "127.0.0.1", next_port++ };
        auto*          node = new DhtNode(id, transport, k, [this] { return now; }, ep);
        nodes.emplace_back(node);
        transport.register_node(id, node);
        return node;
    }
};

// Connect two nodes bidirectionally (each learns the other as a neighbour).
void connect(DhtNode* a, DhtNode* b)
{
    a->add_neighbor(b->local_id(), b->local_endpoint());
    b->add_neighbor(a->local_id(), a->local_endpoint());
}

} // namespace

// --- NodeId ---

TEST(NodeId, FromDataDeterministicAndDistinct)
{
    const std::vector<uint8_t> a{ 'a', 'b', 'c' };
    const std::vector<uint8_t> b{ 'a', 'b', 'd' };
    const NodeId               id_a = NodeId::from_data(a);
    EXPECT_EQ(id_a, NodeId::from_data(a)); // deterministic
    EXPECT_NE(id_a, NodeId::from_data(b)); // distinct data -> distinct ID
    EXPECT_EQ(id_a.bytes().size(), NodeId::kSize);
}

TEST(NodeId, HexRoundtrip)
{
    const NodeId      id  = NodeId::from_data(std::vector<uint8_t>{ 'x', 'y', 'z' });
    const std::string hex = id.to_hex();
    ASSERT_EQ(hex.size(), NodeId::kSize * 2);
    NodeId parsed;
    ASSERT_TRUE(NodeId::from_hex(hex, parsed));
    EXPECT_EQ(parsed, id);
    // Case-insensitive.
    std::string upper = hex;
    for (char& c : upper)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    ASSERT_TRUE(NodeId::from_hex(upper, parsed));
    EXPECT_EQ(parsed, id);
}

TEST(NodeId, HexRejectsBadInput)
{
    NodeId parsed;
    EXPECT_FALSE(NodeId::from_hex("zz", parsed));                 // too short
    EXPECT_FALSE(NodeId::from_hex(std::string(64, 'g'), parsed)); // non-hex
    EXPECT_FALSE(NodeId::from_hex(std::string(63, '0'), parsed)); // wrong length
}

TEST(NodeId, FromBytesValidatesSize)
{
    EXPECT_THROW(NodeId::from_bytes(std::vector<uint8_t>(31)), std::invalid_argument);
    EXPECT_THROW(NodeId::from_bytes(std::vector<uint8_t>(33)), std::invalid_argument);
    EXPECT_NO_THROW(NodeId::from_bytes(std::vector<uint8_t>(NodeId::kSize)));
}

TEST(NodeId, CommonPrefixBits)
{
    const NodeId z = zero_id();
    EXPECT_EQ(common_prefix_bits(z, z), 256);                      // identical
    EXPECT_EQ(common_prefix_bits(z, id_with_byte(0, 0x80)), 0);    // differ at MSB
    EXPECT_EQ(common_prefix_bits(z, id_with_byte(31, 0x01)), 255); // differ at last bit
    // 0xF0=11110000 vs 0xF8=11111000: share the top 4 bits.
    EXPECT_EQ(common_prefix_bits(id_with_byte(0, 0xF0), id_with_byte(0, 0xF8)), 4);
    // Symmetry.
    EXPECT_EQ(common_prefix_bits(id_with_byte(0, 0xF0), z), common_prefix_bits(z, id_with_byte(0, 0xF0)));
}

TEST(NodeId, XorDistanceAndCloser)
{
    const NodeId z = zero_id();
    const NodeId a = id_with_byte(31, 0x01);
    const NodeId b = id_with_byte(0, 0x80);
    const auto   d = xor_distance(a, a);
    for (const uint8_t byte : d)
        EXPECT_EQ(byte, 0);                   // a^a == 0
    EXPECT_EQ(xor_distance(a, z), a.bytes()); // z is all-zero
    EXPECT_TRUE(closer_to(a, z, b));          // a (dist 1) closer to z than b (dist 0x80..)
    EXPECT_FALSE(closer_to(b, z, a));
}

// --- RoutingTable ---

TEST(RoutingTable, AddKnownSizeLocalRejected)
{
    const NodeId local = id_with_byte(0, 0x11);
    RoutingTable table(local, /*k=*/4);
    EXPECT_EQ(table.size(), 0u);
    EXPECT_FALSE(table.add_node(local)); // the local ID is never stored
    const NodeId n = id_with_byte(0, 0x22);
    EXPECT_TRUE(table.add_node(n));
    EXPECT_TRUE(table.known(n));
    EXPECT_EQ(table.size(), 1u);
    EXPECT_FALSE(table.known(local));
}

TEST(RoutingTable, ClosestContactsOrderedByDistance)
{
    const NodeId local = zero_id();
    RoutingTable table(local, /*k=*/10);
    const NodeId near1 = id_with_two(0x00, 0x01); // XOR distance to zero == 1
    const NodeId near2 = id_with_two(0x00, 0x02); // distance == 2
    const NodeId far   = id_with_two(0x80, 0x00); // distance == 0x80.. (large)
    table.add_node(far);
    table.add_node(near2);
    table.add_node(near1);
    EXPECT_EQ(table.size(), 3u);

    const std::vector<NodeContact> closest = table.closest_contacts(zero_id(), 2);
    ASSERT_EQ(closest.size(), 2u);
    EXPECT_EQ(closest[0].id, near1); // nearest first
    EXPECT_EQ(closest[1].id, near2);

    // Requesting more than present returns everything, still ordered.
    const std::vector<NodeContact> all = table.closest_contacts(zero_id(), 10);
    ASSERT_EQ(all.size(), 3u);
    EXPECT_EQ(all[0].id, near1);
    EXPECT_EQ(all[1].id, near2);
    EXPECT_EQ(all[2].id, far);
}

TEST(RoutingTable, BucketCapsAtK)
{
    RoutingTable table(zero_id(), /*k=*/3);
    // Five nodes sharing byte0=0x80 -> all land in bucket 0 (differ at MSB).
    for (uint8_t i = 1; i <= 5; ++i)
        EXPECT_TRUE(table.add_node(id_with_two(0x80, i)));
    EXPECT_EQ(table.size(), 3u); // capped at k, not 5
}

TEST(RoutingTable, BucketEvictsLeastRecentlySeen)
{
    RoutingTable table(zero_id(), /*k=*/3);
    for (uint8_t i = 1; i <= 5; ++i)
        table.add_node(id_with_two(0x80, i));
    // The two oldest (i=1,2) were evicted; the three newest remain.
    EXPECT_FALSE(table.known(id_with_two(0x80, 1)));
    EXPECT_FALSE(table.known(id_with_two(0x80, 2)));
    EXPECT_TRUE(table.known(id_with_two(0x80, 3)));
    EXPECT_TRUE(table.known(id_with_two(0x80, 4)));
    EXPECT_TRUE(table.known(id_with_two(0x80, 5)));
}

TEST(RoutingTable, ReAddingExistingNodeDoesNotGrowOrEvict)
{
    const NodeId local = zero_id();
    RoutingTable table(local, /*k=*/2);
    const NodeId a = id_with_two(0x80, 1);
    const NodeId b = id_with_two(0x80, 2);
    table.add_node(a);
    table.add_node(a); // re-add: updates last_seen, no growth
    EXPECT_EQ(table.size(), 1u);
    table.add_node(b);
    EXPECT_EQ(table.size(), 2u);
    table.add_node(a); // a is now the most recently seen; b must survive eviction
    const NodeId c = id_with_two(0x80, 3);
    table.add_node(c); // bucket full -> evict least recently seen (b)
    EXPECT_TRUE(table.known(a));
    EXPECT_FALSE(table.known(b));
    EXPECT_TRUE(table.known(c));
    EXPECT_EQ(table.size(), 2u);
}

TEST(RoutingTable, RemoveNode)
{
    const NodeId local = zero_id();
    RoutingTable table(local, 4);
    const NodeId n = id_with_two(0x80, 7);
    table.add_node(n);
    EXPECT_EQ(table.size(), 1u);
    EXPECT_TRUE(table.remove_node(n));
    EXPECT_FALSE(table.known(n));
    EXPECT_EQ(table.size(), 0u);
    EXPECT_FALSE(table.remove_node(n)); // already gone
    EXPECT_FALSE(table.remove_node(local));
}

TEST(RoutingTable, AllContacts)
{
    const NodeId local = zero_id();
    RoutingTable table(local, 4);
    EXPECT_TRUE(table.all_contacts().empty());
    const NodeId a = id_with_two(0x80, 1);
    const NodeId b = id_with_two(0x80, 2);
    table.add_node(a);
    table.add_node(b);
    const std::vector<NodeContact> all = table.all_contacts();
    ASSERT_EQ(all.size(), 2u);
    for (const NodeContact& c : all)
        EXPECT_TRUE(c.id == a || c.id == b);
}

// --- Record ---

TEST(Record, SigningPayloadIsKeyPubThenValue)
{
    Record r;
    r.key                        = NodeId::from_bytes(std::vector<uint8_t>(32, 0xAB));
    r.pub                        = std::vector<uint8_t>(128, 0xCD);
    r.value                      = bytes("val");
    const std::vector<uint8_t> p = r.signing_payload();
    ASSERT_EQ(p.size(), 32u + 128u + 3u);
    for (std::size_t i = 0; i < 32; ++i)
        EXPECT_EQ(p[i], 0xAB);
    for (std::size_t i = 32; i < 160; ++i)
        EXPECT_EQ(p[i], 0xCD);
    EXPECT_EQ(std::vector<uint8_t>(p.begin() + 160, p.end()), r.value);
}

TEST(Record, ExpiredDeadline)
{
    Record r;
    r.expires_at = 0;
    EXPECT_FALSE(r.expired(0));
    EXPECT_FALSE(r.expired(1000000)); // 0 = never expires
    r.expires_at = 1000;
    EXPECT_FALSE(r.expired(999));
    EXPECT_FALSE(r.expired(1000)); // now == deadline: not yet (strictly >)
    EXPECT_TRUE(r.expired(1001));
}

TEST(Record, WireRoundtrip)
{
    Record r;
    r.key                           = NodeId::from_data(bytes("key"));
    r.pub                           = std::vector<uint8_t>(128, 0x77);
    r.value                         = bytes("value-data");
    r.sig                           = std::vector<uint8_t>(128, 0x5A);
    r.expires_at                    = 1234567890123ULL;
    const std::vector<uint8_t> wire = r.to_wire();
    Record                     parsed;
    ASSERT_TRUE(Record::from_wire(wire, parsed));
    EXPECT_EQ(parsed.key, r.key);
    EXPECT_EQ(parsed.pub, r.pub);
    EXPECT_EQ(parsed.value, r.value);
    EXPECT_EQ(parsed.sig, r.sig);
    EXPECT_EQ(parsed.expires_at, r.expires_at);
}

TEST(Record, WireRejectsMalformed)
{
    Record parsed;
    EXPECT_FALSE(Record::from_wire({}, parsed));
    EXPECT_FALSE(Record::from_wire(std::vector<uint8_t>(10, 0), parsed)); // too short
    Record r;
    r.key                           = NodeId::from_bytes(std::vector<uint8_t>(32, 1));
    r.pub                           = std::vector<uint8_t>(128, 2);
    r.value                         = bytes("abc");
    r.sig                           = std::vector<uint8_t>(128, 3);
    r.expires_at                    = 5;
    const std::vector<uint8_t> wire = r.to_wire();
    EXPECT_FALSE(Record::from_wire(std::span<const uint8_t>(wire.data(), wire.size() - 1), parsed));
    std::vector<uint8_t> extra = wire;
    extra.push_back(0);
    EXPECT_FALSE(Record::from_wire(extra, parsed)); // trailing garbage
}

TEST(Record, VerifySignature)
{
    const KeyPair owner = KeyPair::generate();
    Record        r;
    r.key   = NodeId::from_data(bytes("name"));
    r.pub   = owner.pub_raw();
    r.value = bytes("payload");
    r.sig   = owner.sign(r.signing_payload());
    EXPECT_TRUE(r.verify()); // verifies against the pub the record carries

    Record bad = r;
    bad.value[0] ^= 1; // tampered value -> signature no longer matches
    EXPECT_FALSE(bad.verify());

    // A different pub with the same signature: the signature does not match it.
    const KeyPair other     = KeyPair::generate();
    Record        wrong_pub = r;
    wrong_pub.pub           = other.pub_raw();
    EXPECT_FALSE(wrong_pub.verify());

    // Empty / malformed pub: false, never a throw.
    Record empty_pub = r;
    empty_pub.pub.clear();
    EXPECT_FALSE(empty_pub.verify());
    Record short_pub = r;
    short_pub.pub.resize(10);
    EXPECT_FALSE(short_pub.verify());
}

// --- DhtNode ---

TEST(DhtNode, StoreLoneNodeStoresLocally)
{
    TestNet       net;
    DhtNode*      a     = net.add(id_with_byte(0, 0x11));
    const NodeId  key   = NodeId::from_data(bytes("name"));
    const KeyPair owner = KeyPair::generate();
    const Record  r     = make_record(key, bytes("descriptor"), owner, 0);
    EXPECT_EQ(a->store(r), 0u); // no peers to replicate to
    EXPECT_TRUE(a->has_local(key));
    EXPECT_EQ(a->local_record_count(), 1u);
    const Record* found = a->find_local(key);
    ASSERT_NE(found, nullptr);
    EXPECT_EQ(found->value, r.value);
}

TEST(DhtNode, StoreRejectsExpired)
{
    TestNet net;
    net.now             = 1000;
    DhtNode*      a     = net.add(id_with_byte(0, 0x11));
    const NodeId  key   = NodeId::from_data(bytes("k"));
    const KeyPair owner = KeyPair::generate();
    const Record  r     = make_record(key, bytes("v"), owner, /*expires=*/500); // already expired
    EXPECT_EQ(a->store(r), 0u);
    EXPECT_FALSE(a->has_local(key));
    EXPECT_EQ(a->local_record_count(), 0u);
}

TEST(DhtNode, RpcStoreCapsValueSize)
{
    TestNet       net;
    DhtNode*      a     = net.add(id_with_byte(0, 0x11));
    const NodeId  key   = NodeId::from_data(bytes("cap-key"));
    const KeyPair owner = KeyPair::generate();
    // The RPC Store is open to any peer: a value above the cap is rejected
    // (memory-exhaustion protection), a value at the cap is accepted.
    const Record big = make_record(key, std::vector<uint8_t>(kMaxRecordValueSize + 1, 0x42), owner, 0);
    EXPECT_FALSE(a->rpc_store(big));
    EXPECT_EQ(a->local_record_count(), 0u);
    const Record ok = make_record(key, std::vector<uint8_t>(kMaxRecordValueSize, 0x42), owner, 0);
    EXPECT_TRUE(a->rpc_store(ok));
    EXPECT_EQ(a->local_record_count(), 1u);
}

TEST(DhtNode, RpcStoreCapsRecordCount)
{
    TestNet       net;
    DhtNode*      a     = net.add(id_with_byte(0, 0x11));
    const KeyPair owner = KeyPair::generate(); // one owner for all records (keygen is slow)
    // Fill the store to the cap with distinct keys...
    for (std::size_t i = 0; i < kMaxStoredRecords; i++)
    {
        const Record r =
                make_record(NodeId::from_data(bytes("k" + std::to_string(i))), bytes("v"), owner, 0);
        ASSERT_TRUE(a->rpc_store(r));
    }
    // ...a new key beyond the cap is rejected, a refresh of an existing key
    // still goes through.
    const Record extra = make_record(NodeId::from_data(bytes("overflow")), bytes("v"), owner, 0);
    EXPECT_FALSE(a->rpc_store(extra));
    const Record refresh = make_record(NodeId::from_data(bytes("k0")), bytes("v2"), owner, 0);
    EXPECT_TRUE(a->rpc_store(refresh));
    EXPECT_EQ(a->local_record_count(), kMaxStoredRecords);
}

TEST(DhtNode, RpcStoreRejectsBadSignature)
{
    TestNet       net;
    DhtNode*      a     = net.add(id_with_byte(0, 0x11));
    const NodeId  key   = NodeId::from_data(bytes("bad-sig"));
    const KeyPair owner = KeyPair::generate();
    Record        r     = make_record(key, bytes("v"), owner, 0);
    r.sig[0] ^= 1; // corrupt the signature
    EXPECT_FALSE(a->rpc_store(r));
    EXPECT_EQ(a->local_record_count(), 0u);
}

TEST(DhtNode, RpcStoreOwnershipFirstWriterWins)
{
    TestNet       net;
    DhtNode*      a        = net.add(id_with_byte(0, 0x11));
    const NodeId  key      = NodeId::from_data(bytes("owned"));
    const KeyPair owner    = KeyPair::generate();
    const KeyPair attacker = KeyPair::generate();

    // The owner writes first: accepted.
    const Record first = make_record(key, bytes("owner-value"), owner, 0);
    EXPECT_TRUE(a->rpc_store(first));

    // A refresh by the same owner (same pub): accepted.
    const Record refresh = make_record(key, bytes("owner-value-2"), owner, 0);
    EXPECT_TRUE(a->rpc_store(refresh));
    Record out;
    ASSERT_TRUE(a->rpc_get(key, out));
    EXPECT_EQ(out.value, bytes("owner-value-2"));

    // Overwrite by a DIFFERENT owner (different pub, valid self-signature):
    // rejected — the key belongs to the first writer (audit: no poisoning).
    const Record hostile = make_record(key, bytes("attacker-value"), attacker, 0);
    EXPECT_FALSE(a->rpc_store(hostile));
    ASSERT_TRUE(a->rpc_get(key, out));
    EXPECT_EQ(out.value, bytes("owner-value-2")); // unchanged
}

TEST(DhtNode, ReplicationToClosest)
{
    TestNet      net;
    const NodeId key = zero_id(); // key at the origin
    // Crafted distances to zero: n1 = 1, n2 = 2, n3 = 0x80.. (far).
    DhtNode* n1 = net.add(id_with_two(0x00, 0x01), /*k=*/2);
    DhtNode* n2 = net.add(id_with_two(0x00, 0x02), /*k=*/2);
    DhtNode* n3 = net.add(id_with_two(0x80, 0x00), /*k=*/2);
    connect(n1, n2);
    connect(n1, n3);
    connect(n2, n3);

    const KeyPair owner = KeyPair::generate();
    const Record  r     = make_record(key, bytes("v"), owner, 0);
    // n1 stores: candidates {n1,n2,n3} sorted by distance to zero -> n1,n2,n3.
    // k = 2 -> the two closest (n1, n2) get it; n3 does not.
    n1->store(r);
    EXPECT_TRUE(n1->has_local(key));  // n1 is closest, keeps a copy
    EXPECT_TRUE(n2->has_local(key));  // second closest, via STORE
    EXPECT_FALSE(n3->has_local(key)); // third, beyond k
}

TEST(DhtNode, LookupFindsRecordFromPeer)
{
    TestNet      net;
    const NodeId owner_id = id_with_byte(0, 0xA0);
    const NodeId key      = id_with_byte(0, 0xA1); // very close to owner
    DhtNode*     owner    = net.add(owner_id);
    DhtNode*     querier  = net.add(id_with_byte(0, 0x10));
    querier->add_neighbor(owner_id, owner->local_endpoint()); // querier knows owner; owner does not know querier

    const KeyPair signer = KeyPair::generate();
    const Record  r      = make_record(key, bytes("payload"), signer, 0);
    owner->store(r);
    EXPECT_TRUE(owner->has_local(key)); // owner is the only candidate -> stores locally

    const std::optional<Record> found = querier->lookup(key);
    ASSERT_TRUE(found.has_value());
    EXPECT_EQ(found->key, key);
    EXPECT_EQ(found->value, r.value);
}

TEST(DhtNode, LookupReturnsNulloptWhenAbsent)
{
    TestNet  net;
    DhtNode* a = net.add(id_with_byte(0, 0x31));
    DhtNode* b = net.add(id_with_byte(0, 0x51));
    connect(a, b);
    const std::optional<Record> found = a->lookup(NodeId::from_data(bytes("absent")));
    EXPECT_FALSE(found.has_value());
}

TEST(DhtNode, LookupSkipsExpiredRecord)
{
    TestNet      net;
    const NodeId key     = NodeId::from_data(bytes("expiring"));
    DhtNode*     owner   = net.add(id_with_byte(0, 0xB0));
    DhtNode*     querier = net.add(id_with_byte(0, 0xC0));
    querier->add_neighbor(owner->local_id(), owner->local_endpoint());

    net.now              = 1000;
    const KeyPair signer = KeyPair::generate();
    const Record  r      = make_record(key, bytes("v"), signer, /*expires=*/2000);
    owner->store(r); // not yet expired (1000 < 2000)
    EXPECT_TRUE(owner->has_local(key));

    net.now = 3000;                                 // the record has expired by now
    EXPECT_FALSE(querier->lookup(key).has_value()); // owner.rpc_get rejects expired
}

TEST(DhtNode, RpcFindNodesReturnsClosest)
{
    TestNet  net;
    DhtNode* a = net.add(zero_id(), 10);
    DhtNode* b = net.add(id_with_byte(0, 0x01));
    DhtNode* c = net.add(id_with_byte(0, 0x02));
    connect(a, b);
    connect(a, c);
    // a knows b (distance 1 to zero) and c (distance 2 to zero).
    const std::vector<NodeContact> closest = a->rpc_find_nodes(zero_id(), 1);
    ASSERT_EQ(closest.size(), 1u);
    EXPECT_EQ(closest[0].id, b->local_id()); // b is closer to zero than c
}

TEST(DhtNode, FindNodesCarriesContactEndpoints)
{
    TestNet  net;
    DhtNode* a = net.add(zero_id(), 10);
    DhtNode* b = net.add(id_with_byte(0, 0x01));
    connect(a, b);
    // a's table holds b with b's address; FIND_NODE must carry it so peers learn
    // how to reach discovered nodes.
    const std::vector<NodeContact> closest = a->rpc_find_nodes(zero_id(), 1);
    ASSERT_EQ(closest.size(), 1u);
    EXPECT_EQ(closest[0].id, b->local_id());
    EXPECT_EQ(closest[0].endpoint, b->local_endpoint());
    EXPECT_FALSE(closest[0].endpoint.host.empty());
}

TEST(DhtNode, RpcStoreAcceptsAndRejectsExpired)
{
    TestNet net;
    net.now          = 1000;
    DhtNode*     a   = net.add(id_with_byte(0, 0x71));
    const NodeId key = NodeId::from_data(bytes("rpc"));

    const KeyPair owner = KeyPair::generate();
    const Record  fresh = make_record(key, bytes("v"), owner, /*expires=*/2000);
    EXPECT_TRUE(a->rpc_store(fresh));
    EXPECT_TRUE(a->has_local(key));

    const Record stale =
            make_record(NodeId::from_data(bytes("stale")), bytes("v"), owner, /*expires=*/500);
    EXPECT_FALSE(a->rpc_store(stale)); // expired at now = 1000
    EXPECT_FALSE(a->has_local(stale.key));
}

TEST(DhtNode, RpcGetReturnsLocalRecord)
{
    TestNet       net;
    DhtNode*      a     = net.add(id_with_byte(0, 0x91));
    const NodeId  key   = NodeId::from_data(bytes("get-me"));
    const KeyPair owner = KeyPair::generate();
    const Record  r     = make_record(key, bytes("here"), owner, 0);
    a->rpc_store(r);

    Record out;
    EXPECT_TRUE(a->rpc_get(key, out));
    EXPECT_EQ(out.value, r.value);

    Record missing;
    EXPECT_FALSE(a->rpc_get(NodeId::from_data(bytes("nope")), missing));
}

// --- refresh() (active table maintenance) ---

TEST(DhtNode, RefreshDiscoversNewNodes)
{
    TestNet  net;
    DhtNode* a = net.add(id_with_byte(0, 0x01));
    DhtNode* b = net.add(id_with_byte(0, 0x02));
    DhtNode* c = net.add(id_with_byte(1, 0x04));
    DhtNode* d = net.add(id_with_byte(1, 0x08));
    connect(a, b);
    connect(b, c);
    connect(b, d);
    // a knows only b; b knows a, c, d. a->refresh() queries b and learns c, d.
    ASSERT_EQ(a->routing_table().size(), 1u);

    const std::size_t added = a->refresh();

    EXPECT_EQ(added, 2u); // a learned c and d (it skips itself)
    EXPECT_EQ(a->routing_table().size(), 3u);
    EXPECT_TRUE(a->routing_table().known(c->local_id()));
    EXPECT_TRUE(a->routing_table().known(d->local_id()));
}

TEST(DhtNode, RefreshWithEmptyTableIsNoop)
{
    TestNet  net;
    DhtNode* a = net.add(id_with_byte(0, 0x01));
    // No neighbours: nothing to query, the table stays empty.
    EXPECT_EQ(a->refresh(), 0u);
    EXPECT_EQ(a->routing_table().size(), 0u);
}

// --- thread safety (serving + maintenance concurrently; TSAN catches races) ---

TEST(DhtNode, ConcurrentServingAndRefreshIsRaceFree)
{
    TestNet  net;
    DhtNode* a = net.add(id_with_byte(0, 0x01));
    DhtNode* b = net.add(id_with_byte(0, 0x02));
    DhtNode* c = net.add(id_with_byte(1, 0x04));
    connect(a, b);
    connect(b, c);

    std::atomic<bool> stop{ false };
    const NodeId      key   = id_with_byte(2, 0x08);
    const KeyPair     owner = KeyPair::generate();
    const Record      rec   = make_record(key, bytes("v"), owner, /*expires=*/1000000);

    // Thread 1: serving — mutate/read a's state through the RPC handlers.
    std::thread serving(
            [&]
            {
                while (!stop.load())
                {
                    a->rpc_store(rec);
                    Record out;
                    static_cast<void>(a->rpc_get(key, out));
                    static_cast<void>(a->rpc_find_nodes(key, 3));
                }
            });
    // Thread 2: maintenance — refresh/lookup mutate a's table and query peers.
    std::thread maintenance(
            [&]
            {
                while (!stop.load())
                {
                    static_cast<void>(a->refresh());
                    static_cast<void>(a->lookup(id_with_byte(3, 0x10)));
                }
            });

    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    stop.store(true);
    serving.join();
    maintenance.join();

    // Reaching here without a TSAN report or deadlock = race-free. The node is
    // still consistent: the served record is present.
    EXPECT_TRUE(a->has_local(key));
}

// --- replicate_stored() (active re-replication of held records) ---

TEST(DhtNode, ReplicateStoredReReplicatesToClosest)
{
    TestNet  net;
    DhtNode* a = net.add(id_with_byte(0, 0x01), 3);
    DhtNode* b = net.add(id_with_byte(0, 0x02), 3);
    connect(a, b);

    // a holds a record (as if a peer stored it on a); b does not have it yet.
    const NodeId  key   = NodeId::from_data(bytes("replicate-me"));
    const KeyPair owner = KeyPair::generate();
    const Record  rec   = make_record(key, bytes("v"), owner, /*expires=*/200000);
    ASSERT_TRUE(a->rpc_store(rec));
    ASSERT_TRUE(a->has_local(key));
    ASSERT_FALSE(b->has_local(key));

    // a re-replicates its stored records: b (among the k closest) gets a replica.
    const std::size_t accepted = a->replicate_stored();

    EXPECT_GE(accepted, 1u);
    EXPECT_TRUE(b->has_local(key));
}

TEST(DhtNode, ReplicateStoredSkipsExpired)
{
    TestNet net;
    net.now    = 1000;
    DhtNode* a = net.add(id_with_byte(0, 0x01), 3);
    DhtNode* b = net.add(id_with_byte(0, 0x02), 3);
    connect(a, b);

    const NodeId  key   = NodeId::from_data(bytes("exp-repl"));
    const KeyPair owner = KeyPair::generate();
    const Record  rec   = make_record(key, bytes("v"), owner, /*expires=*/2000);
    ASSERT_TRUE(a->rpc_store(rec)); // fresh at now = 1000

    net.now = 3000; // the record is now expired (2000 <= 3000)
    EXPECT_EQ(a->replicate_stored(), 0u);
    EXPECT_FALSE(b->has_local(key));
    EXPECT_FALSE(a->has_local(key)); // replication purges the expired record
}