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

// Tests for the UDP datagram layer: loopback send/recv round trip (with the
// source address), receive timeout, ephemeral port, the closed-socket error
// path, and a datagram at the typical MTU. Raw datagrams only — reliability
// (numbering/acks/retransmission) is the job of the layer built on top.
// Run: ./test_udp
#include "net/udp.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

namespace net = p33r0x::net;
using testutil::bytes;

TEST(UdpSocket, SendRecvRoundTrip)
{
    const net::UdpSocket receiver = net::UdpSocket::bind("127.0.0.1", 0);
    const net::UdpSocket sender   = net::UdpSocket::bind("127.0.0.1", 0);
    receiver.set_timeouts(0, 2000); // never hang the test if a datagram is lost

    const std::vector<uint8_t> msg = bytes("hello udp");
    sender.send_to("127.0.0.1", receiver.local_port(), msg);

    std::vector<uint8_t> data;
    std::string          host;
    uint16_t             port = 0;
    ASSERT_TRUE(receiver.recv_from(data, host, port));
    EXPECT_EQ(data, msg);
    EXPECT_EQ(host, "127.0.0.1");
    EXPECT_EQ(port, sender.local_port()); // the source address is the sender's
}

TEST(UdpSocket, LargeDatagramRoundTrip)
{
    const net::UdpSocket receiver = net::UdpSocket::bind("127.0.0.1", 0);
    const net::UdpSocket sender   = net::UdpSocket::bind("127.0.0.1", 0);
    receiver.set_timeouts(0, 2000);

    // A datagram at the typical Ethernet MTU (fits without IP fragmentation).
    std::vector<uint8_t> msg(1400);
    for (std::size_t i = 0; i < msg.size(); ++i)
        msg[i] = static_cast<uint8_t>((i * 31) + 7);
    sender.send_to("127.0.0.1", receiver.local_port(), msg);

    std::vector<uint8_t> data;
    std::string          host;
    uint16_t             port = 0;
    ASSERT_TRUE(receiver.recv_from(data, host, port));
    EXPECT_EQ(data, msg);
}

TEST(UdpSocket, RecvTimeoutReturnsFalse)
{
    const net::UdpSocket socket = net::UdpSocket::bind("127.0.0.1", 0);
    socket.set_timeouts(0, 100); // 100 ms receive timeout
    std::vector<uint8_t> data;
    std::string          host;
    uint16_t             port = 0;
    // Nothing is sent: recv_from must time out (false), not throw or hang.
    EXPECT_FALSE(socket.recv_from(data, host, port));
}

TEST(UdpSocket, EphemeralPortAssigned)
{
    const net::UdpSocket socket = net::UdpSocket::bind("127.0.0.1", 0);
    EXPECT_GE(socket.fd(), 0);
    EXPECT_NE(socket.local_port(), 0);
}

TEST(UdpSocket, ClosedSocketThrows)
{
    net::UdpSocket socket = net::UdpSocket::bind("127.0.0.1", 0);
    socket.close();
    EXPECT_THROW(socket.send_to("127.0.0.1", 1234, bytes("x")), net::NetError);
    std::vector<uint8_t> data;
    std::string          host;
    uint16_t             port = 0;
    EXPECT_THROW(socket.recv_from(data, host, port), net::NetError);
}