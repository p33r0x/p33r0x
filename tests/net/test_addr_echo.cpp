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

// Tests for the addr-echo service (STUN-like observed-address, PLAN §5.2)
// and the NAT probe: loopback server/client round trip (the server sees the
// client's real source), malformed requests ignored, the wire format, host
// parsing, and the cone/symmetric classification (two echo endpoints on one
// socket). All servers bind ephemeral ports — the tests are parallel-safe.
// Run: ./test_addr_echo
#include "net/addr_echo.h"
#include "net/nat_probe.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"
#include "protocol/protocol.h"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace net      = p33r0x::net;
namespace protocol = p33r0x::protocol;
using testutil::bytes;

TEST(AddrEcho, QueryRoundTrip)
{
    const net::AddrEchoServer server("127.0.0.1", 0);
    const net::UdpSocket      client = net::UdpSocket::bind("127.0.0.1", 0);
    net::ObservedAddr         observed;
    ASSERT_TRUE(net::query_observed_addr_on(client, "127.0.0.1", server.port(), 2000, observed));
    // The answer is the client's observed address: what the server saw.
    EXPECT_EQ(observed.family, 4);
    EXPECT_EQ(observed.host, "127.0.0.1");
    EXPECT_EQ(observed.port, client.local_port());
    EXPECT_EQ(observed.addr[0], 127);
    EXPECT_EQ(observed.addr[1], 0);
    EXPECT_EQ(observed.addr[2], 0);
    EXPECT_EQ(observed.addr[3], 1);
    EXPECT_EQ(server.echo_count(), 1u);
}

TEST(AddrEcho, ConvenienceQueryUsesOwnSocket)
{
    const net::AddrEchoServer server("127.0.0.1", 0);
    net::ObservedAddr         observed;
    ASSERT_TRUE(net::query_observed_addr("127.0.0.1", 0, "127.0.0.1", server.port(), 2000, observed));
    EXPECT_EQ(observed.family, 4);
    EXPECT_EQ(observed.host, "127.0.0.1");
    EXPECT_GT(observed.port, 0); // the ephemeral client port
    EXPECT_EQ(server.echo_count(), 1u);
}

TEST(AddrEcho, MalformedRequestIgnored)
{
    const net::AddrEchoServer server("127.0.0.1", 0);
    const net::UdpSocket      client = net::UdpSocket::bind("127.0.0.1", 0);
    // Garbage that is not our magic: the server must ignore it.
    const std::vector<uint8_t> garbage = bytes("not-a-p33r0x-echo-request");
    client.send_to("127.0.0.1", server.port(), garbage);
    client.set_timeouts(0, 300);
    std::vector<uint8_t> data;
    std::string          host;
    uint16_t             port = 0;
    EXPECT_FALSE(client.recv_from(data, host, port)); // no answer to garbage
    EXPECT_EQ(server.echo_count(), 0u);
    // The server is still alive: a valid query works right after.
    net::ObservedAddr observed;
    ASSERT_TRUE(net::query_observed_addr_on(client, "127.0.0.1", server.port(), 2000, observed));
    EXPECT_EQ(server.echo_count(), 1u);
}

TEST(AddrEcho, UnsupportedVersionIgnored)
{
    const net::AddrEchoServer server("127.0.0.1", 0);
    const net::UdpSocket      client = net::UdpSocket::bind("127.0.0.1", 0);
    // A well-formed request whose version is not supported: the server must
    // ignore it (VERSIONING §2.1).
    std::vector<uint8_t> req;
    req.push_back(0x45); // magic 0x50335245, little-endian
    req.push_back(0x52);
    req.push_back(0x33);
    req.push_back(0x50);
    req.push_back(static_cast<uint8_t>(protocol::kProtocolVersion + 1)); // too new
    req.insert(req.end(), 8, 0);                                         // txid
    client.send_to("127.0.0.1", server.port(), req);
    client.set_timeouts(0, 300);
    std::vector<uint8_t> data;
    std::string          host;
    uint16_t             port = 0;
    EXPECT_FALSE(client.recv_from(data, host, port)); // no answer
    EXPECT_EQ(server.echo_count(), 0u);
    // The server is still alive: a valid query works right after.
    net::ObservedAddr observed;
    ASSERT_TRUE(net::query_observed_addr_on(client, "127.0.0.1", server.port(), 2000, observed));
    EXPECT_EQ(server.echo_count(), 1u);
}

TEST(AddrEcho, NoServerTimesOut)
{
    uint16_t dead_port = 0;
    {
        const net::UdpSocket tmp = net::UdpSocket::bind("127.0.0.1", 0);
        dead_port                = tmp.local_port();
    } // closed: nothing listens
    const net::UdpSocket client = net::UdpSocket::bind("127.0.0.1", 0);
    net::ObservedAddr    observed;
    EXPECT_FALSE(net::query_observed_addr_on(client, "127.0.0.1", dead_port, 200, observed));
}

TEST(AddrEcho, ForgedResponseRejected)
{
    // A fake server that answers with the WRONG txid: the client must reject
    // it (audit M1 — response-forgery protection). The client sends a random
    // txid; the fake echoes zeros, so the txid check fails and the query
    // reports no answer.
    const net::UdpSocket fake = net::UdpSocket::bind("127.0.0.1", 0);
    fake.set_timeouts(0, 2000);
    std::thread responder(
            [&fake]
            {
                std::vector<uint8_t> req;
                std::string          h;
                uint16_t             p = 0;
                if (fake.recv_from(req, h, p))
                {
                    net::ObservedAddr forged;
                    forged.family  = 4;
                    forged.addr[0] = 10;
                    forged.addr[3] = 1;
                    forged.port    = 4200;
                    std::vector<uint8_t> address;
                    net::encode_observed_addr(forged, address);
                    std::vector<uint8_t> resp;
                    resp.assign(net::kAddrEchoTxIdSize, 0); // WRONG txid
                    resp.insert(resp.end(), address.begin(), address.end());
                    fake.send_to(h, p, resp);
                }
            });
    net::ObservedAddr out;
    EXPECT_FALSE(net::query_observed_addr("127.0.0.1", 0, "127.0.0.1", fake.local_port(), 1000, out));
    responder.join();
}

TEST(ObservedAddr, EncodeDecodeRoundTrip)
{
    net::ObservedAddr in;
    in.host   = "ignored-on-the-wire";
    in.family = 6;
    in.port   = 4201;
    for (std::size_t i = 0; i < in.addr.size(); ++i)
        in.addr[i] = static_cast<uint8_t>((i * 3) + 1);
    std::vector<uint8_t> wire;
    ASSERT_TRUE(net::encode_observed_addr(in, wire));
    ASSERT_EQ(wire.size(), net::kAddrEchoAddressSize);
    net::ObservedAddr out;
    ASSERT_TRUE(net::decode_observed_addr(wire, out));
    EXPECT_TRUE(out.host.empty()); // the wire carries no host
    EXPECT_EQ(out.family, 6);
    EXPECT_EQ(out.port, 4201);
    EXPECT_EQ(out.addr, in.addr);
}

TEST(ObservedAddr, EncodeRejectsBadFamily)
{
    net::ObservedAddr in;
    in.family = 7;
    std::vector<uint8_t> wire{ 1, 2, 3 };
    EXPECT_FALSE(net::encode_observed_addr(in, wire));
    EXPECT_EQ(wire.size(), 3u); // unchanged on failure
}

TEST(ObservedAddr, DecodeRejectsMalformed)
{
    net::ObservedAddr out;
    // Too short.
    EXPECT_FALSE(net::decode_observed_addr(std::vector<uint8_t>(10, 4), out));
    // Right size, bad family.
    std::vector<uint8_t> bad_family(net::kAddrEchoAddressSize, 0);
    bad_family[0] = 5;
    EXPECT_FALSE(net::decode_observed_addr(bad_family, out));
}

TEST(ParseHost, V4AndV6AndGarbage)
{
    std::array<uint8_t, 16> addr{};
    uint8_t                 family = 0;
    ASSERT_TRUE(net::parse_host_to_bytes("127.0.0.1", family, addr));
    EXPECT_EQ(family, 4);
    EXPECT_EQ(addr[0], 127);
    EXPECT_EQ(addr[1], 0);
    EXPECT_EQ(addr[2], 0);
    EXPECT_EQ(addr[3], 1);
    EXPECT_EQ(addr[4], 0); // the rest is zeroed
    ASSERT_TRUE(net::parse_host_to_bytes("::1", family, addr));
    EXPECT_EQ(family, 6);
    EXPECT_EQ(addr[15], 1);
    EXPECT_FALSE(net::parse_host_to_bytes("not-an-ip", family, addr));
    EXPECT_EQ(family, 0);
}

TEST(NatProbe, ClassifyMapping)
{
    net::ObservedAddr a;
    a.port = 4000;
    net::ObservedAddr b;
    b.port = 4000;
    EXPECT_EQ(net::classify_mapping(a, b), net::NatMapping::Cone);
    b.port = 4001;
    EXPECT_EQ(net::classify_mapping(a, b), net::NatMapping::Symmetric);
    const net::ObservedAddr zero{}; // never answered
    EXPECT_EQ(net::classify_mapping(a, zero), net::NatMapping::Unknown);
}

TEST(NatProbe, ConeOnLoopbackTwoServers)
{
    // Two echo endpoints (two ports); one socket queries both: on loopback
    // the observed port is the same for both -> Cone (endpoint-independent
    // mapping, as a cone NAT behaves).
    const net::AddrEchoServer s1("127.0.0.1", 0);
    const net::AddrEchoServer s2("127.0.0.1", 0);
    const net::UdpSocket      client = net::UdpSocket::bind("127.0.0.1", 0);
    const net::NatMapping     m =
            net::probe_nat_mapping(client, "127.0.0.1", s1.port(), "127.0.0.1", s2.port(), 2000);
    EXPECT_EQ(m, net::NatMapping::Cone);
    EXPECT_EQ(s1.echo_count(), 1u);
    EXPECT_EQ(s2.echo_count(), 1u);
}

TEST(NatProbe, DeadEndpointIsUnknown)
{
    const net::AddrEchoServer s1("127.0.0.1", 0);
    uint16_t                  dead_port = 0;
    {
        const net::UdpSocket tmp = net::UdpSocket::bind("127.0.0.1", 0);
        dead_port                = tmp.local_port();
    } // closed: nothing listens
    const net::UdpSocket client = net::UdpSocket::bind("127.0.0.1", 0);
    EXPECT_EQ(net::probe_nat_mapping(client, "127.0.0.1", s1.port(), "127.0.0.1", dead_port, 200),
              net::NatMapping::Unknown);
}