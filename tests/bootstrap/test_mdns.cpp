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

// Tests for the mDNS/LAN multicast beacon. The packet format is pure and
// tested offline. The end-to-end tests run a real MdnsBeacon / mdns_discover
// over loopback multicast (the sandbox has no multicast interface except the
// loopback, so the tests pin the interface to 127.0.0.1); live LAN multicast
// is verified on a real host later.
//
// Concurrency note: MdnsBeacon runs its own thread; the test thread only
// touches it through its public (thread-safe) API and joins it via stop() /
// the destructor before asserting on peers(). Run: ./test_mdns
#include "bootstrap/mdns.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace bootstrap = p33r0x::bootstrap;
namespace dht       = p33r0x::dht;
using testutil::bytes;

namespace
{

dht::NodeContact make_contact(const std::string& id_seed, const std::string& host, uint16_t port)
{
    dht::NodeContact contact;
    contact.id            = dht::NodeId::from_data(bytes(id_seed));
    contact.endpoint.host = host;
    contact.endpoint.port = port;
    return contact;
}

// Find a contact by node id in a discovered list; nullptr if absent.
const dht::NodeContact* find_by_id(const std::vector<dht::NodeContact>& contacts, const dht::NodeId& id)
{
    for (const dht::NodeContact& c : contacts)
        if (c.id == id)
            return &c;
    return nullptr;
}

void sleep_ms(int ms)
{ std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

} // namespace

// --- Packet format (offline) ---

TEST(MdnsFormat, AnnounceRoundTrip)
{
    const dht::NodeContact     contact = make_contact("mdns-node", "192.0.2.10", 4321);
    const std::vector<uint8_t> pkt     = bootstrap::encode_announce(contact);
    bootstrap::MdnsMessage     msg;
    ASSERT_TRUE(bootstrap::decode_mdns_message(pkt, msg));
    EXPECT_EQ(msg.type, bootstrap::MdnsType::Announce);
    EXPECT_EQ(msg.contact.id, contact.id);
    EXPECT_EQ(msg.contact.endpoint.host, "192.0.2.10");
    EXPECT_EQ(msg.contact.endpoint.port, 4321);
}

TEST(MdnsFormat, QueryRoundTrip)
{
    const std::vector<uint8_t> pkt = bootstrap::encode_query();
    ASSERT_EQ(pkt.size(), 6u); // magic(4) + version(1) + type(1)
    bootstrap::MdnsMessage msg;
    ASSERT_TRUE(bootstrap::decode_mdns_message(pkt, msg));
    EXPECT_EQ(msg.type, bootstrap::MdnsType::Query);
}

TEST(MdnsFormat, Ipv6HostRoundTrip)
{
    const dht::NodeContact     contact = make_contact("mdns-v6", "2001:db8::1", 6000);
    const std::vector<uint8_t> pkt     = bootstrap::encode_announce(contact);
    bootstrap::MdnsMessage     msg;
    ASSERT_TRUE(bootstrap::decode_mdns_message(pkt, msg));
    EXPECT_EQ(msg.contact.endpoint.host, "2001:db8::1");
    EXPECT_EQ(msg.contact.endpoint.port, 6000);
}

TEST(MdnsFormat, EmptyHostRejected)
{
    // An empty host is not a valid token (audit M4 model, shared validator):
    // the announce is rejected instead of echoing a useless contact.
    const dht::NodeContact     contact = make_contact("mdns-nohost", "", 1);
    const std::vector<uint8_t> pkt     = bootstrap::encode_announce(contact);
    bootstrap::MdnsMessage     msg;
    EXPECT_FALSE(bootstrap::decode_mdns_message(pkt, msg));
}

TEST(MdnsFormat, ControlCharHostRejected)
{
    const dht::NodeContact     contact = make_contact("mdns-esc", "\x1b[0m", 1);
    const std::vector<uint8_t> pkt     = bootstrap::encode_announce(contact);
    bootstrap::MdnsMessage     msg;
    EXPECT_FALSE(bootstrap::decode_mdns_message(pkt, msg));
}

TEST(MdnsFormat, RejectsBadMagic)
{
    const dht::NodeContact contact = make_contact("mdns-bad", "h", 1);
    auto                   pkt     = bootstrap::encode_announce(contact);
    pkt[0] ^= 0xff; // corrupt the magic
    bootstrap::MdnsMessage msg;
    EXPECT_FALSE(bootstrap::decode_mdns_message(pkt, msg));
}

TEST(MdnsFormat, RejectsBadVersion)
{
    const dht::NodeContact contact = make_contact("mdns-ver", "h", 1);
    auto                   pkt     = bootstrap::encode_announce(contact);
    pkt[4]                         = 99; // wrong version
    bootstrap::MdnsMessage msg;
    EXPECT_FALSE(bootstrap::decode_mdns_message(pkt, msg));
}

TEST(MdnsFormat, RejectsUnknownType)
{
    const dht::NodeContact contact = make_contact("mdns-type", "h", 1);
    auto                   pkt     = bootstrap::encode_announce(contact);
    pkt[5]                         = 99; // unknown type
    bootstrap::MdnsMessage msg;
    EXPECT_FALSE(bootstrap::decode_mdns_message(pkt, msg));
}

TEST(MdnsFormat, RejectsTruncatedAndEmpty)
{
    const dht::NodeContact     contact = make_contact("mdns-trunc", "somehost", 1);
    const std::vector<uint8_t> pkt     = bootstrap::encode_announce(contact);
    bootstrap::MdnsMessage     msg;
    EXPECT_FALSE(bootstrap::decode_mdns_message({}, msg));
    EXPECT_FALSE(bootstrap::decode_mdns_message({ pkt.begin(), pkt.begin() + 3 }, msg));
    // Truncate the announce payload (drop the port).
    EXPECT_FALSE(bootstrap::decode_mdns_message({ pkt.begin(), pkt.end() - 1 }, msg));
}

// --- End-to-end over loopback multicast ---

TEST(MdnsDiscover, FindsBeaconOnLoopback)
{
    const dht::NodeContact beacon_contact = make_contact("mdns-test-beacon", "192.0.2.10", 4321);
    bootstrap::MdnsBeacon  beacon(beacon_contact.id,
                                  beacon_contact.endpoint,
                                  /*interface=*/"127.0.0.1",
                                  /*announce_interval_ms=*/300,
                                  /*peer_ttl_ms=*/5000);
    beacon.start();
    sleep_ms(150); // let the beacon thread start and announce

    const std::vector<dht::NodeContact> found =
            bootstrap::mdns_discover(/*interface=*/"127.0.0.1", /*timeout_ms=*/2000);
    beacon.stop();

    const dht::NodeContact* hit = find_by_id(found, beacon_contact.id);
    ASSERT_TRUE(hit != nullptr) << "beacon was not discovered on loopback multicast";
    EXPECT_EQ(hit->endpoint.host, "192.0.2.10");
    EXPECT_EQ(hit->endpoint.port, 4321);
}

TEST(MdnsBeacon, TwoBeaconsHearEachOther)
{
    const dht::NodeContact a = make_contact("mdns-beacon-a", "192.0.2.11", 4401);
    const dht::NodeContact b = make_contact("mdns-beacon-b", "192.0.2.12", 4402);
    bootstrap::MdnsBeacon  beacon_a(a.id,
                                    a.endpoint,
                                    /*interface=*/"127.0.0.1",
                                    /*announce_interval_ms=*/200,
                                    /*peer_ttl_ms=*/5000);
    bootstrap::MdnsBeacon  beacon_b(b.id,
                                    b.endpoint,
                                    /*interface=*/"127.0.0.1",
                                    /*announce_interval_ms=*/200,
                                    /*peer_ttl_ms=*/5000);
    beacon_a.start();
    beacon_b.start();
    sleep_ms(700); // long enough for a periodic re-announce to cross over

    const std::vector<dht::NodeContact> peers_a = beacon_a.peers();
    const std::vector<dht::NodeContact> peers_b = beacon_b.peers();
    beacon_a.stop();
    beacon_b.stop();

    EXPECT_TRUE(find_by_id(peers_b, a.id) != nullptr) << "beacon B did not hear beacon A";
    EXPECT_TRUE(find_by_id(peers_a, b.id) != nullptr) << "beacon A did not hear beacon B";
}

// Audit L5: a LAN flood of announces with unique node ids must not grow the
// beacon's peer table beyond kMaxPeers (new entries beyond the cap are
// rejected; the table stays bounded).
TEST(MdnsBeacon, PeerTableIsCappedUnderFlood)
{
    const dht::NodeContact beacon_contact = make_contact("mdns-cap-beacon", "192.0.2.20", 4500);
    bootstrap::MdnsBeacon  beacon(beacon_contact.id,
                                  beacon_contact.endpoint,
                                  /*interface=*/"127.0.0.1",
                                  /*announce_interval_ms=*/300,
                                  /*peer_ttl_ms=*/30000);
    beacon.start();
    sleep_ms(100);

    // A raw sender flooding the group with unique announces over loopback.
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    ASSERT_GE(fd, 0);
    struct in_addr iface{};
    iface.s_addr = htonl(0x7f000001); // 127.0.0.1: send over loopback
    ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &iface, sizeof(iface));
    const int ttl = 1;
    ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
    struct sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port   = htons(bootstrap::kMdnsMulticastPort);
    const std::string group(bootstrap::kMdnsMulticastGroup);
    ASSERT_EQ(1, ::inet_pton(AF_INET, group.c_str(), &dst.sin_addr));

    // Flood in rounds with unique ids: the kernel may drop datagrams when
    // the beacon's receive queue overflows (they are accounted at ~800 B
    // each), so several rounds guarantee the table reaches the cap. The cap
    // itself must never be exceeded.
    constexpr std::size_t kPerRound = bootstrap::kMaxPeers + 64;
    std::size_t           sent      = 0;
    for (int round = 0; round < 3; round++)
    {
        for (std::size_t i = 0; i < kPerRound; i++)
        {
            const dht::NodeContact flood =
                    make_contact("flood-" + std::to_string(sent++), "192.0.2.30", 4501);
            const std::vector<uint8_t> pkt = bootstrap::encode_announce(flood);
            const ssize_t              n   = ::sendto(
                    fd, pkt.data(), pkt.size(), 0, reinterpret_cast<const struct sockaddr*>(&dst), sizeof(dst));
            ASSERT_EQ(n, static_cast<ssize_t>(pkt.size()));
        }
        sleep_ms(700); // let the beacon drain the queue
    }
    ::close(fd);

    const std::vector<dht::NodeContact> peers = beacon.peers();
    beacon.stop();
    EXPECT_EQ(peers.size(), bootstrap::kMaxPeers); // bounded AND the cap is reached
}

TEST(MdnsDiscover, InvalidInterfaceYieldsEmpty)
{
    // An invalid interface address makes the socket setup fail; discover must
    // return empty rather than throw or hang. Parallel-safe: it never joins
    // the multicast group, so it cannot pick up other tests' beacons (ctest
    // runs discovered tests concurrently and the group/port are shared).
    const std::vector<dht::NodeContact> found =
            bootstrap::mdns_discover(/*interface=*/"not-a-valid-ipv4", /*timeout_ms=*/200);
    EXPECT_TRUE(found.empty());
}