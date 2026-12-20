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

// Tests for the guard store and the guard selection (ONION.md §11): the file
// format (round-trip, damaged lines), the TTL drop and the ensure_guards
// refresh — /24-diverse selection from onion descriptors resolved over a DhtNode
// with an empty in-memory transport (local store only). Run:
// ./test_onion_guard_store
#include "onion/guard_store.h"
#include "onion/onion_descriptor.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"

#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace crypto   = p33r0x::crypto;
namespace dht      = p33r0x::dht;
namespace identity = p33r0x::identity;
namespace onion    = p33r0x::onion;
using testutil::bytes;
using testutil::hex;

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

// A unique temp file path (removed by the caller at the end of a test).
std::string temp_path(const std::string& name)
{
    static std::atomic<unsigned> counter{ 0 };
    return (std::filesystem::temp_directory_path()
            / ("p33r0x_test_guard_store_" + std::to_string(counter.fetch_add(1)) + "_" + name))
            .string();
}

// A relay candidate: a fresh identity + its advertised IP + onion port.
struct RelaySpec
{
    crypto::KeyPair kp;
    dht::NodeId     id;
    std::string     ip;
    uint16_t        port = 0;
};

RelaySpec make_relay(std::string_view ip, uint16_t port)
{
    RelaySpec r;
    r.kp   = crypto::KeyPair::generate();
    r.id   = dht::node_id_from_public_key(r.kp);
    r.ip   = std::string(ip);
    r.port = port;
    return r;
}

// Publish a relay's onion descriptor into the node's local store.
void publish_relay(dht::DhtNode& node, const RelaySpec& r, uint64_t now)
{
    onion::OnionDescriptor d;
    d.onion_addr    = dht::Endpoint{ r.ip, r.port };
    d.advertised_ip = r.ip;
    node.store(onion::make_onion_descriptor_record(r.kp, d, now));
}

// A guard with all fields set (for the file-format tests).
onion::OnionGuard make_guard(const dht::NodeId& id, std::span<const uint8_t> pub, uint64_t selected_ms)
{
    onion::OnionGuard g;
    g.node_id       = id;
    g.pub           = std::vector<uint8_t>(pub.begin(), pub.end());
    g.onion_addr    = dht::Endpoint{ "198.51.100.7", 4205 };
    g.advertised_ip = "198.51.100.7";
    g.selected_ms   = selected_ms;
    return g;
}

// A 128-byte pub filled with one byte (the file format requires the full size).
std::vector<uint8_t> pub128(uint8_t fill)
{ return std::vector<uint8_t>(128, fill); }

// Valid field values for the damaged-line tests (functions, not statics:
// the initializers may throw).
std::string good_node_hex()
{ return dht::NodeId::from_data(bytes("relay-1")).to_hex(); }
std::string good_pub_hex()
{ return hex(std::vector<uint8_t>(128, 0xab)); }

// Write one damaged line to a temp guard file and expect IdentityError.
void expect_damaged_line(const std::string& name, const std::string& line)
{
    const std::string path = temp_path(name);
    {
        std::ofstream f(path);
        f << "# p33r0x onion guards v1\n" << line << "\n";
    }
    onion::GuardStore store;
    EXPECT_THROW(store.load(path), identity::IdentityError);
    std::filesystem::remove(path);
}

} // namespace

TEST(GuardStore, SaveLoadRoundTrip)
{
    const std::string          path = temp_path("roundtrip");
    const dht::NodeId          id1  = dht::NodeId::from_data(bytes("relay-1"));
    const dht::NodeId          id2  = dht::NodeId::from_data(bytes("relay-2"));
    onion::GuardStore          store;
    const std::vector<uint8_t> pub1 = pub128(0xaa);
    const std::vector<uint8_t> pub2 = pub128(0xbb);
    store.add(make_guard(id1, pub1, 1'000));
    store.add(make_guard(id2, pub2, 2'000));
    ASSERT_TRUE(store.save(path));

    onion::GuardStore loaded;
    ASSERT_TRUE(loaded.load(path));
    ASSERT_EQ(loaded.size(), 2u);
    EXPECT_EQ(loaded.guards()[0].node_id, id1);
    EXPECT_EQ(loaded.guards()[0].pub, pub1);
    EXPECT_EQ(loaded.guards()[0].onion_addr.host, "198.51.100.7");
    EXPECT_EQ(loaded.guards()[0].onion_addr.port, 4205);
    EXPECT_EQ(loaded.guards()[0].advertised_ip, "198.51.100.7");
    EXPECT_EQ(loaded.guards()[0].selected_ms, 1'000u);
    EXPECT_EQ(loaded.guards()[1].node_id, id2);
    EXPECT_EQ(loaded.guards()[1].selected_ms, 2'000u);
    std::filesystem::remove(path);
}

TEST(GuardStore, LoadMissingFileFalse)
{
    onion::GuardStore store;
    EXPECT_FALSE(store.load("/nonexistent/p33r0x/guards/file/path"));
}

TEST(GuardStore, CommentsAndEmptyLinesIgnored)
{
    const std::string path = temp_path("comments");
    {
        std::ofstream f(path);
        f << "# p33r0x onion guards v1\n"
          << "\n"
          << "# a comment in between\n";
    }
    onion::GuardStore store;
    ASSERT_TRUE(store.load(path));
    EXPECT_EQ(store.size(), 0u);
    std::filesystem::remove(path);
}

// The damaged-line cases, grouped by the field that is damaged (each in its
// own TEST so a failure names the class at once).
TEST(GuardStore, DamagedFieldCountThrows)
{
    expect_damaged_line("five_fields",
                        good_node_hex() + "\t" + good_pub_hex() + "\thost\t4205\t1.2.3.4");
    expect_damaged_line(
            "seven_fields",
            good_node_hex() + "\t" + good_pub_hex() + "\thost\t4205\t1.2.3.4\t100\textra");
}

TEST(GuardStore, DamagedHexThrows)
{
    expect_damaged_line(
            "bad_node_id",
            "zz" + good_node_hex().substr(2) + "\t" + good_pub_hex() + "\thost\t4205\t1.2.3.4\t100");
    expect_damaged_line(
            "short_pub",
            good_node_hex() + "\t" + good_pub_hex().substr(0, 10) + "\thost\t4205\t1.2.3.4\t100");
}

TEST(GuardStore, DamagedNumericFieldsThrow)
{
    expect_damaged_line("bad_port",
                        good_node_hex() + "\t" + good_pub_hex() + "\thost\t70000\t1.2.3.4\t100");
    expect_damaged_line("non_numeric_port",
                        good_node_hex() + "\t" + good_pub_hex() + "\thost\tabc\t1.2.3.4\t100");
    expect_damaged_line("bad_selected_ms",
                        good_node_hex() + "\t" + good_pub_hex() + "\thost\t4205\t1.2.3.4\tabc");
}

TEST(GuardStore, DamagedHostIpThrows)
{
    expect_damaged_line("empty_host",
                        good_node_hex() + "\t" + good_pub_hex() + "\t\t4205\t1.2.3.4\t100");
    expect_damaged_line("empty_ip", good_node_hex() + "\t" + good_pub_hex() + "\thost\t4205\t\t100");
    // A control character inside the host splits the line in two: the first
    // part then has too few fields.
    expect_damaged_line("control_char_host",
                        good_node_hex() + "\t" + good_pub_hex() + "\th\nost\t4205\t1.2.3.4\t100");
}

TEST(GuardStore, ValidLineLoads)
{
    const std::string path = temp_path("valid");
    {
        std::ofstream f(path);
        f << "# p33r0x onion guards v1\n"
          << good_node_hex() << "\t" << good_pub_hex() << "\thost.example\t4205\t1.2.3.4\t100\n";
    }
    onion::GuardStore store;
    ASSERT_TRUE(store.load(path));
    ASSERT_EQ(store.size(), 1u);
    EXPECT_EQ(store.guards()[0].node_id.to_hex(), good_node_hex());
    EXPECT_EQ(store.guards()[0].onion_addr.host, "host.example");
    EXPECT_EQ(store.guards()[0].selected_ms, 100u);
    std::filesystem::remove(path);
}

TEST(GuardStore, DropExpiredBoundaries)
{
    onion::GuardStore store;
    const dht::NodeId id = dht::NodeId::from_data(bytes("relay-1"));
    store.add(make_guard(id, pub128(0xaa), 1'000)); // age exactly ttl -> kept
    store.add(make_guard(dht::NodeId::from_data(bytes("relay-2")), pub128(0xbb), 999)); // age ttl+1 -> dropped
    store.add(make_guard(dht::NodeId::from_data(bytes("relay-3")), pub128(0xcc), 5'000'000)); // future -> age 0 -> kept
    store.drop_expired(2'000, 1'000);
    ASSERT_EQ(store.size(), 2u);
    EXPECT_TRUE(store.contains(id));
    EXPECT_FALSE(store.contains(dht::NodeId::from_data(bytes("relay-2"))));
    EXPECT_TRUE(store.contains(dht::NodeId::from_data(bytes("relay-3"))));
}

TEST(GuardStore, AddReplacesByNodeId)
{
    onion::GuardStore          store;
    const dht::NodeId          id    = dht::NodeId::from_data(bytes("relay-1"));
    const std::vector<uint8_t> pub_a = pub128(0xaa);
    const std::vector<uint8_t> pub_b = pub128(0xbb);
    store.add(make_guard(id, pub_a, 1'000));
    onion::OnionGuard refreshed = make_guard(id, pub_b, 2'000);
    refreshed.advertised_ip     = "203.0.113.9";
    store.add(std::move(refreshed));
    ASSERT_EQ(store.size(), 1u);
    EXPECT_EQ(store.guards()[0].pub, pub_b);
    EXPECT_EQ(store.guards()[0].selected_ms, 2'000u);
    EXPECT_EQ(store.guards()[0].advertised_ip, "203.0.113.9");
}

TEST(EnsureGuards, SelectsDiverseFromDht)
{
    const uint64_t now  = 5'000'000;
    dht::DhtNode   node = make_node(now);
    // Five relays: two share a /24 (203.0.113), three distinct.
    const RelaySpec r1 = make_relay("203.0.113.1", 4205);
    const RelaySpec r2 = make_relay("203.0.113.2", 4206); // same /24 as r1
    const RelaySpec r3 = make_relay("198.51.100.1", 4205);
    const RelaySpec r4 = make_relay("192.0.2.1", 4205);
    const RelaySpec r5 = make_relay("203.0.114.1", 4205); // 203.0.114 != 203.0.113
    publish_relay(node, r1, now);
    publish_relay(node, r2, now);
    publish_relay(node, r3, now);
    publish_relay(node, r4, now);
    publish_relay(node, r5, now);

    onion::GuardStore              store;
    const std::vector<dht::NodeId> known = { r1.id, r2.id, r3.id, r4.id, r5.id };
    const auto guards = onion::ensure_guards(node, known, store, 3, onion::kDefaultGuardTtlMs, now);
    // Greedy /24 diversity in order: r1 (203.0.113), r3 (198.51.100), r4
    // (192.0.2) — r2 shares r1's /24 and r5 comes later.
    ASSERT_EQ(guards.size(), 3u);
    EXPECT_EQ(guards[0].node_id, r1.id);
    EXPECT_EQ(guards[1].node_id, r3.id);
    EXPECT_EQ(guards[2].node_id, r4.id);
    // Full guard data + selection time.
    EXPECT_EQ(guards[0].pub, r1.kp.pub_raw());
    EXPECT_EQ(guards[0].onion_addr.port, 4205);
    EXPECT_EQ(guards[0].advertised_ip, "203.0.113.1");
    EXPECT_EQ(guards[0].selected_ms, now);
    EXPECT_EQ(store.size(), 3u);
}

TEST(EnsureGuards, TopsUpExistingAndSkipsDuplicates)
{
    const uint64_t  now  = 5'000'000;
    dht::DhtNode    node = make_node(now);
    const RelaySpec r1   = make_relay("203.0.113.1", 4205);
    const RelaySpec r3   = make_relay("198.51.100.1", 4205);
    const RelaySpec r4   = make_relay("192.0.2.1", 4205);
    publish_relay(node, r1, now);
    publish_relay(node, r3, now);
    publish_relay(node, r4, now);

    onion::GuardStore store;
    // r1 is already a guard: it must not be picked again; the deficit is 2.
    store.add(make_guard(r1.id, r1.kp.pub_raw(), now - 1'000));
    const std::vector<dht::NodeId> known = { r1.id, r3.id, r4.id };
    const auto guards = onion::ensure_guards(node, known, store, 3, onion::kDefaultGuardTtlMs, now);
    ASSERT_EQ(guards.size(), 3u);
    EXPECT_EQ(guards[0].node_id, r1.id); // the existing one is kept in place
    EXPECT_EQ(guards[1].node_id, r3.id);
    EXPECT_EQ(guards[2].node_id, r4.id);
    EXPECT_EQ(store.size(), 3u);
}

TEST(EnsureGuards, FullSetIsUnchanged)
{
    const uint64_t    now  = 5'000'000;
    dht::DhtNode      node = make_node(now);
    onion::GuardStore store;
    for (int i = 0; i < 3; ++i)
        store.add(make_guard(dht::NodeId::from_data(bytes(std::to_string(i))), pub128(0xaa), now));
    // n is already reached: no DHT lookup, no change.
    const auto guards = onion::ensure_guards(
            node, { dht::NodeId::from_data(bytes("unknown")) }, store, 3, onion::kDefaultGuardTtlMs, now);
    EXPECT_EQ(guards.size(), 3u);
    EXPECT_EQ(store.size(), 3u);
}

TEST(EnsureGuards, DropsExpiredThenTopsUp)
{
    // now is past kDefaultGuardTtlMs so the expired-guard timestamps stay positive.
    const uint64_t  now  = 700'000'000;
    dht::DhtNode    node = make_node(now);
    const RelaySpec r1   = make_relay("203.0.113.1", 4205);
    const RelaySpec r2   = make_relay("198.51.100.1", 4205);
    publish_relay(node, r1, now);
    publish_relay(node, r2, now);

    onion::GuardStore store;
    // An expired guard (selected long ago) + r1 already present.
    store.add(make_guard(
            dht::NodeId::from_data(bytes("old-guard")), pub128(0xaa), now - onion::kDefaultGuardTtlMs - 1));
    store.add(make_guard(r1.id, r1.kp.pub_raw(), now - 1'000));
    const std::vector<dht::NodeId> known = { r1.id, r2.id };
    const auto guards = onion::ensure_guards(node, known, store, 3, onion::kDefaultGuardTtlMs, now);
    // The expired one is gone; the deficit (2) is filled by r2 (r1 is present).
    ASSERT_EQ(guards.size(), 2u);
    EXPECT_EQ(guards[0].node_id, r1.id);
    EXPECT_EQ(guards[1].node_id, r2.id);
    EXPECT_FALSE(store.contains(dht::NodeId::from_data(bytes("old-guard"))));
}

TEST(EnsureGuards, SkipsSpoofedDescriptor)
{
    const uint64_t  now    = 5'000'000;
    dht::DhtNode    node   = make_node(now);
    const RelaySpec victim = make_relay("203.0.113.1", 4205);
    const RelaySpec rogue  = make_relay("198.51.100.1", 4205); // a distinct /24
    publish_relay(node, rogue, now); // the rogue's own legitimate descriptor
    // A first-writer attack: a record under the victim's derived key carrying
    // the rogue's pub (the rogue signs it). In the local store it overwrites
    // the victim's record (store() does not check ownership — rpc_store does,
    // tested in test_dht); resolve() still rejects it, because the pub does not
    // yield the victim's node_id.
    dht::Record spoofed;
    spoofed.key = onion::onion_descriptor_key(victim.id);
    spoofed.pub = rogue.kp.pub_raw();
    onion::OnionDescriptor bad;
    bad.onion_addr    = dht::Endpoint{ "198.51.100.1", 9 };
    bad.advertised_ip = "198.51.100.1";
    onion::encode_onion_descriptor(bad, spoofed.value);
    spoofed.expires_at = now + onion::kOnionDescriptorTtlMs;
    spoofed.sig        = rogue.kp.sign(spoofed.signing_payload());
    node.store(spoofed);

    onion::GuardStore              store;
    const std::vector<dht::NodeId> known = { victim.id, rogue.id };
    const auto guards = onion::ensure_guards(node, known, store, 2, onion::kDefaultGuardTtlMs, now);
    // The victim's slot stays empty (the spoof is rejected); the rogue — whose
    // own descriptor is legitimate — is selected. The spoof never enters the store.
    ASSERT_EQ(guards.size(), 1u);
    EXPECT_EQ(guards[0].node_id, rogue.id);
    EXPECT_FALSE(store.contains(victim.id));
    EXPECT_TRUE(store.contains(rogue.id));
}

TEST(EnsureGuards, SkipsExpiredDescriptor)
{
    // now is past kOnionDescriptorTtlMs so the stale timestamp stays positive.
    const uint64_t  now   = 700'000'000;
    dht::DhtNode    node  = make_node(now);
    const RelaySpec stale = make_relay("203.0.113.1", 4205);
    const RelaySpec fresh = make_relay("198.51.100.1", 4205);
    // Published so that its descriptor is already expired at `now`.
    onion::OnionDescriptor d;
    d.onion_addr    = dht::Endpoint{ stale.ip, stale.port };
    d.advertised_ip = stale.ip;
    node.store(onion::make_onion_descriptor_record(stale.kp, d, now - onion::kOnionDescriptorTtlMs - 1'000));
    publish_relay(node, fresh, now);

    onion::GuardStore              store;
    const std::vector<dht::NodeId> known = { stale.id, fresh.id };
    const auto guards = onion::ensure_guards(node, known, store, 1, onion::kDefaultGuardTtlMs, now);
    ASSERT_EQ(guards.size(), 1u);
    EXPECT_EQ(guards[0].node_id, fresh.id);
}

TEST(EnsureGuards, PersistsThroughFile)
{
    const uint64_t  now  = 5'000'000;
    dht::DhtNode    node = make_node(now);
    const RelaySpec r1   = make_relay("203.0.113.1", 4205);
    const RelaySpec r3   = make_relay("198.51.100.1", 4205);
    publish_relay(node, r1, now);
    publish_relay(node, r3, now);

    onion::GuardStore              store;
    const std::vector<dht::NodeId> known = { r1.id, r3.id };
    onion::ensure_guards(node, known, store, 2, onion::kDefaultGuardTtlMs, now);
    const std::string path = temp_path("persist");
    ASSERT_TRUE(store.save(path));

    onion::GuardStore loaded;
    ASSERT_TRUE(loaded.load(path));
    ASSERT_EQ(loaded.size(), 2u);
    EXPECT_EQ(loaded.guards()[0].node_id, r1.id);
    EXPECT_EQ(loaded.guards()[0].pub, r1.kp.pub_raw());
    EXPECT_EQ(loaded.guards()[0].selected_ms, now);
    EXPECT_EQ(loaded.guards()[1].node_id, r3.id);
    std::filesystem::remove(path);
}