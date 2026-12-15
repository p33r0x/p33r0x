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

// Tests for the reliable-UDP core: the packet format (encode/decode round
// trip, malformed rejection) and the ARQ state machine driven with crafted
// packets and controlled time — in-order delivery, out-of-order reordering,
// duplicate dropping, selective-repeat retransmission after the RTO, and ack
// clearing the unacked set. No sockets here (the connection is tested
// separately over loopback). Run: ./test_udp_reliable
#include "net/udp_reliable.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace net = p33r0x::net;
using testutil::bytes;

namespace
{

// Build a Data packet descriptor for the ARQ (crafted, no wire encoding).
net::ReliablePacket data_pkt(uint32_t seq, const std::string& payload)
{
    net::ReliablePacket pkt;
    pkt.type    = net::ReliableType::Data;
    pkt.seq     = seq;
    pkt.payload = bytes(payload);
    return pkt;
}

} // namespace

// --- Packet format ---

TEST(ReliablePacket, DataRoundTrip)
{
    const std::vector<uint8_t> pkt = net::encode_reliable_data(42, bytes("hello"));
    net::ReliablePacket        out;
    ASSERT_TRUE(net::decode_reliable_packet(pkt, out));
    EXPECT_EQ(out.type, net::ReliableType::Data);
    EXPECT_EQ(out.seq, 42u);
    EXPECT_EQ(out.payload, bytes("hello"));
}

TEST(ReliablePacket, AckRoundTrip)
{
    const std::vector<uint8_t> pkt = net::encode_reliable_ack(7);
    net::ReliablePacket        out;
    ASSERT_TRUE(net::decode_reliable_packet(pkt, out));
    EXPECT_EQ(out.type, net::ReliableType::Ack);
    EXPECT_EQ(out.ack, 7u);
}

TEST(ReliablePacket, KeepaliveRoundTrip)
{
    const std::vector<uint8_t> pkt = net::encode_reliable_keepalive();
    net::ReliablePacket        out;
    ASSERT_TRUE(net::decode_reliable_packet(pkt, out));
    EXPECT_EQ(out.type, net::ReliableType::Keepalive);
}

TEST(ReliablePacket, EmptyPayloadRoundTrip)
{
    const std::vector<uint8_t> pkt = net::encode_reliable_data(5, {});
    net::ReliablePacket        out;
    ASSERT_TRUE(net::decode_reliable_packet(pkt, out));
    EXPECT_EQ(out.type, net::ReliableType::Data);
    EXPECT_EQ(out.seq, 5u);
    EXPECT_TRUE(out.payload.empty());
}

TEST(ReliablePacket, RejectsShortAndUnknownType)
{
    net::ReliablePacket        out;
    const std::vector<uint8_t> empty;
    EXPECT_FALSE(net::decode_reliable_packet(empty, out));
    const std::vector<uint8_t> tiny{ 1, 2, 3 }; // < header size
    EXPECT_FALSE(net::decode_reliable_packet(tiny, out));
    auto pkt = net::encode_reliable_data(1, bytes("x"));
    pkt[0]   = 99; // unknown type
    EXPECT_FALSE(net::decode_reliable_packet(pkt, out));
}

// --- ARQ state machine ---

TEST(ReliableArq, PrepareSendIncrementsSeq)
{
    net::ReliableArq    arq(100);
    const auto          p1 = arq.prepare_send(bytes("a"), /*now_ms=*/0);
    const auto          p2 = arq.prepare_send(bytes("b"), /*now_ms=*/10);
    net::ReliablePacket d1;
    net::ReliablePacket d2;
    ASSERT_TRUE(net::decode_reliable_packet(p1, d1));
    ASSERT_TRUE(net::decode_reliable_packet(p2, d2));
    EXPECT_EQ(d1.seq, 1u);
    EXPECT_EQ(d2.seq, 2u);
    EXPECT_EQ(arq.unacked_count(), 2u);
}

TEST(ReliableArq, InOrderDelivery)
{
    net::ReliableArq arq(100);
    const auto       r1 = arq.process_received(data_pkt(1, "one"));
    const auto       r2 = arq.process_received(data_pkt(2, "two"));

    // Each Data is acknowledged.
    net::ReliablePacket a1;
    net::ReliablePacket a2;
    ASSERT_TRUE(net::decode_reliable_packet(r1, a1));
    ASSERT_TRUE(net::decode_reliable_packet(r2, a2));
    EXPECT_EQ(a1.type, net::ReliableType::Ack);
    EXPECT_EQ(a1.ack, 1u);
    EXPECT_EQ(a2.ack, 2u);

    std::vector<uint8_t> msg;
    ASSERT_TRUE(arq.pop_delivered(msg));
    EXPECT_EQ(msg, bytes("one"));
    ASSERT_TRUE(arq.pop_delivered(msg));
    EXPECT_EQ(msg, bytes("two"));
    EXPECT_FALSE(arq.has_delivered());
}

TEST(ReliableArq, OutOfOrderIsReordered)
{
    net::ReliableArq arq(100);
    // 2 and 3 arrive before 1: buffered, nothing delivered yet.
    arq.process_received(data_pkt(2, "two"));
    arq.process_received(data_pkt(3, "three"));
    EXPECT_EQ(arq.out_of_order_count(), 2u);
    EXPECT_FALSE(arq.has_delivered());

    // 1 arrives: delivers 1, then releases the contiguous 2 and 3.
    arq.process_received(data_pkt(1, "one"));
    EXPECT_EQ(arq.out_of_order_count(), 0u);
    EXPECT_TRUE(arq.has_delivered());

    std::vector<uint8_t> msg;
    ASSERT_TRUE(arq.pop_delivered(msg));
    EXPECT_EQ(msg, bytes("one"));
    ASSERT_TRUE(arq.pop_delivered(msg));
    EXPECT_EQ(msg, bytes("two"));
    ASSERT_TRUE(arq.pop_delivered(msg));
    EXPECT_EQ(msg, bytes("three"));
    EXPECT_FALSE(arq.has_delivered());
}

TEST(ReliableArq, DuplicateIsDeliveredOnce)
{
    net::ReliableArq arq(100);
    arq.process_received(data_pkt(1, "one"));
    arq.process_received(data_pkt(1, "one")); // duplicate
    arq.process_received(data_pkt(1, "one")); // duplicate
    EXPECT_TRUE(arq.has_delivered());
    std::vector<uint8_t> msg;
    ASSERT_TRUE(arq.pop_delivered(msg));
    EXPECT_EQ(msg, bytes("one"));
    EXPECT_FALSE(arq.has_delivered()); // delivered exactly once
}

TEST(ReliableArq, RetransmitAfterRto)
{
    net::ReliableArq arq(/*rto_ms=*/100);
    arq.prepare_send(bytes("msg"), /*now_ms=*/0);
    EXPECT_EQ(arq.unacked_count(), 1u);

    // Before the RTO elapses: nothing retransmitted.
    std::vector<std::vector<uint8_t>> out;
    arq.retransmit_due(/*now_ms=*/50, out);
    EXPECT_TRUE(out.empty());
    EXPECT_EQ(arq.unacked_count(), 1u);

    // At the RTO: the DATA is retransmitted (still unacked — no ack yet).
    arq.retransmit_due(/*now_ms=*/100, out);
    ASSERT_EQ(out.size(), 1u);
    net::ReliablePacket decoded;
    ASSERT_TRUE(net::decode_reliable_packet(out[0], decoded));
    EXPECT_EQ(decoded.type, net::ReliableType::Data);
    EXPECT_EQ(decoded.seq, 1u);
    EXPECT_EQ(decoded.payload, bytes("msg"));
    EXPECT_EQ(arq.unacked_count(), 1u);
}

TEST(ReliableArq, AckClearsUnacked)
{
    net::ReliableArq arq(100);
    arq.prepare_send(bytes("msg"), /*now_ms=*/0);
    EXPECT_EQ(arq.unacked_count(), 1u);

    net::ReliablePacket ack;
    ack.type = net::ReliableType::Ack;
    ack.ack  = 1;
    arq.process_received(ack);
    EXPECT_EQ(arq.unacked_count(), 0u);

    // Nothing left to retransmit.
    std::vector<std::vector<uint8_t>> out;
    arq.retransmit_due(/*now_ms=*/1000, out);
    EXPECT_TRUE(out.empty());
}

// --- Connection (loopback integration) ---

TEST(ReliableUdpConnection, LoopbackExchange)
{
    net::ReliableUdpConnection b("127.0.0.1", 0);
    net::ReliableUdpConnection a("127.0.0.1", 0);
    a.connect("127.0.0.1", b.local_port());
    b.connect("127.0.0.1", a.local_port());

    // A -> B.
    a.send(bytes("hello from a"));
    std::vector<uint8_t> msg;
    ASSERT_TRUE(b.recv(msg, 2000));
    EXPECT_EQ(msg, bytes("hello from a"));

    // B -> A.
    b.send(bytes("hello from b"));
    ASSERT_TRUE(a.recv(msg, 2000));
    EXPECT_EQ(msg, bytes("hello from b"));

    // Several messages arrive in order.
    a.send(bytes("msg1"));
    a.send(bytes("msg2"));
    a.send(bytes("msg3"));
    ASSERT_TRUE(b.recv(msg, 2000));
    EXPECT_EQ(msg, bytes("msg1"));
    ASSERT_TRUE(b.recv(msg, 2000));
    EXPECT_EQ(msg, bytes("msg2"));
    ASSERT_TRUE(b.recv(msg, 2000));
    EXPECT_EQ(msg, bytes("msg3"));
}

TEST(ReliableUdpConnection, RecvTimeoutReturnsFalse)
{
    net::ReliableUdpConnection a("127.0.0.1", 0);
    net::ReliableUdpConnection b("127.0.0.1", 0);
    a.connect("127.0.0.1", b.local_port());
    b.connect("127.0.0.1", a.local_port());
    std::vector<uint8_t> msg;
    EXPECT_FALSE(a.recv(msg, 100)); // nothing is sent
}

TEST(ReliableUdpConnection, SendBeforeConnectThrows)
{
    net::ReliableUdpConnection a("127.0.0.1", 0);
    EXPECT_THROW(a.send(bytes("x")), std::logic_error);
}

TEST(ReliableUdpConnection, PayloadTooLargeThrows)
{
    net::ReliableUdpConnection a("127.0.0.1", 0);
    net::ReliableUdpConnection b("127.0.0.1", 0);
    a.connect("127.0.0.1", b.local_port());
    b.connect("127.0.0.1", a.local_port());
    const std::vector<uint8_t> big(net::kMaxReliablePayload + 1, 0);
    EXPECT_THROW(a.send(big), std::invalid_argument);
}

TEST(ReliableUdpConnection, ConnectTwiceThrows)
{
    net::ReliableUdpConnection       a("127.0.0.1", 0);
    const net::ReliableUdpConnection b("127.0.0.1", 0);
    a.connect("127.0.0.1", b.local_port());
    EXPECT_THROW(a.connect("127.0.0.1", b.local_port()), std::logic_error);
}