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
// trip, malformed rejection), the ARQ state machine driven with crafted
// packets and controlled time — in-order delivery, out-of-order reordering,
// duplicate dropping, selective-repeat retransmission after the RTO, and ack
// clearing the unacked set — and hole punching over loopback (PLAN §5.2:
// both sides punch, the fingerprint filter, the rate limit, the failure
// paths). Run: ./test_udp_reliable
#include "net/udp_reliable.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"
#include "protocol/protocol.h"

#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace net      = p33r0x::net;
namespace protocol = p33r0x::protocol;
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
    pkt[1]   = 99; // unknown type
    EXPECT_FALSE(net::decode_reliable_packet(pkt, out));
    // Unsupported version (too new): rejected even with a valid type.
    auto too_new = net::encode_reliable_data(1, bytes("x"));
    too_new[0]   = static_cast<uint8_t>(protocol::kProtocolVersion + 1);
    EXPECT_FALSE(net::decode_reliable_packet(too_new, out));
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

TEST(ReliableArq, OversizedDataIsRejected)
{
    net::ReliableArq arq(100);
    // In-order seq but an oversized payload: rejected (invalid / attack),
    // not delivered, no ack.
    net::ReliablePacket big;
    big.type    = net::ReliableType::Data;
    big.seq     = 1;
    big.payload = std::vector<uint8_t>(net::kMaxReliablePayload + 1, 0x41);
    EXPECT_TRUE(arq.process_received(big).empty());
    EXPECT_FALSE(arq.has_delivered());
    EXPECT_EQ(arq.out_of_order_count(), 0u);
    // Out-of-order oversized: rejected, not buffered.
    big.seq = 5;
    EXPECT_TRUE(arq.process_received(big).empty());
    EXPECT_EQ(arq.out_of_order_count(), 0u);
    // A normal-size packet still works afterwards.
    arq.process_received(data_pkt(1, "ok"));
    EXPECT_TRUE(arq.has_delivered());
}

TEST(ReliableArq, OooBufferIsCapped)
{
    net::ReliableArq arq(100);
    // Flood out-of-order packets (seq 2..) without ever sending seq 1:
    // ooo_ must not grow beyond kMaxOooEntries (memory-exhaustion guard).
    for (uint32_t seq = 2; seq < 2 + net::kMaxOooEntries + 100; ++seq)
        arq.process_received(data_pkt(seq, "x"));
    EXPECT_EQ(arq.out_of_order_count(), net::kMaxOooEntries);
    EXPECT_FALSE(arq.has_delivered()); // seq 1 never arrived
    // A re-send of an already-buffered seq does not grow the buffer.
    arq.process_received(data_pkt(2, "x"));
    EXPECT_EQ(arq.out_of_order_count(), net::kMaxOooEntries);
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

TEST(ReliableArq, DeliveredQueueIsCapped)
{
    net::ReliableArq arq(100);
    // Feed the cap worth of in-order DATA packets: all delivered and acked.
    for (uint32_t seq = 1; seq <= static_cast<uint32_t>(net::kMaxDeliveredEntries); seq++)
    {
        net::ReliablePacket rp;
        ASSERT_TRUE(net::decode_reliable_packet(net::encode_reliable_data(seq, bytes("x")), rp));
        EXPECT_FALSE(arq.process_received(rp).empty()); // acked
    }
    // Queue full: the next in-order packet is dropped WITHOUT an ack — the
    // peer retransmits once the application drains the queue (audit).
    net::ReliablePacket rp;
    ASSERT_TRUE(net::decode_reliable_packet(
            net::encode_reliable_data(static_cast<uint32_t>(net::kMaxDeliveredEntries) + 1, bytes("x")), rp));
    EXPECT_TRUE(arq.process_received(rp).empty());
    // Draining one slot accepts it again.
    std::vector<uint8_t> out;
    ASSERT_TRUE(arq.pop_delivered(out));
    EXPECT_FALSE(arq.process_received(rp).empty());
}

TEST(ReliableArq, RetransmitsAreCapped)
{
    // Audit L4: a peer that never acks must not hold the unacked entry (and
    // the bandwidth) forever — after kMaxRetransmitAttempts the message is
    // given up on and the slot freed.
    net::ReliableArq           arq(500); // RTO 500 ms
    const std::vector<uint8_t> pkt = arq.prepare_send(bytes("msg"), /*now_ms=*/0);
    ASSERT_FALSE(pkt.empty());
    std::vector<std::vector<uint8_t>> out;
    uint64_t                          now = 500;
    for (int i = 0; i < 50; i++)
    {
        out.clear();
        arq.retransmit_due(now, out);
        now += 500;
    }
    // After many RTO expiries the entry is gone: no more retransmissions.
    EXPECT_TRUE(out.empty());
}

// --- Hole punching (PLAN §5.2) ---

namespace
{

// Punch options for the loopback tests: a short window and a tight interval
// keep the tests fast; the fingerprints are arbitrary fixed patterns.
net::PunchOptions punch_opts(const std::array<uint8_t, 32>& own, const std::array<uint8_t, 32>& peer)
{
    net::PunchOptions o;
    o.own_fp      = own;
    o.peer_fp     = peer;
    o.window_ms   = 600;
    o.interval_ms = 50;
    return o;
}

std::array<uint8_t, 32> fp_pattern(uint8_t value)
{
    std::array<uint8_t, 32> fp{};
    fp.fill(value);
    return fp;
}

} // namespace

TEST(PunchPacket, EncodeDecodeRoundTrip)
{
    const std::array<uint8_t, 32> fp  = fp_pattern(0xa7);
    const std::vector<uint8_t>    pkt = net::encode_punch(fp, 0x0102030405060708ULL);
    ASSERT_EQ(pkt.size(), net::kPunchPacketSize);
    EXPECT_EQ(pkt[0], protocol::kProtocolVersion);
    EXPECT_EQ(pkt[1], static_cast<uint8_t>(net::ReliableType::Punch));
    net::PunchPacket out;
    ASSERT_TRUE(net::decode_punch(pkt, out));
    EXPECT_EQ(out.fp, fp);
    EXPECT_EQ(out.nonce, 0x0102030405060708ULL);
}

TEST(PunchPacket, DecodeRejectsMalformed)
{
    net::PunchPacket out;
    // Too short.
    EXPECT_FALSE(net::decode_punch(std::vector<uint8_t>(10, 4), out));
    // Right size, wrong type: not a punch.
    std::vector<uint8_t> wrong_type(net::kPunchPacketSize, 0);
    wrong_type[0] = protocol::kProtocolVersion;
    wrong_type[1] = 1;
    EXPECT_FALSE(net::decode_punch(wrong_type, out));
    // Right size, unsupported version (too new).
    std::vector<uint8_t> too_new(net::kPunchPacketSize, 0);
    too_new[0] = static_cast<uint8_t>(protocol::kProtocolVersion + 1);
    too_new[1] = static_cast<uint8_t>(net::ReliableType::Punch);
    EXPECT_FALSE(net::decode_punch(too_new, out));
    // An actual punch datagram must never fall into the ARQ.
    const std::vector<uint8_t> punch_pkt = net::encode_punch(fp_pattern(0xaa), 7);
    net::ReliablePacket        rp;
    EXPECT_FALSE(net::decode_reliable_packet(punch_pkt, rp));
}

TEST(ReliableUdpConnection, PunchBothSidesLoopback)
{
    const std::array<uint8_t, 32> fp_a = fp_pattern(0xaa);
    const std::array<uint8_t, 32> fp_b = fp_pattern(0xbb);
    net::ReliableUdpConnection    a("127.0.0.1", 0);
    net::ReliableUdpConnection    b("127.0.0.1", 0);
    const net::PunchOptions       pa = punch_opts(fp_a, fp_b);
    const net::PunchOptions       pb = punch_opts(fp_b, fp_a);
    a.connect("127.0.0.1", b.local_port(), &pa);
    b.connect("127.0.0.1", a.local_port(), &pb);
    // Both sides punch each other: both holes open, both confirm.
    EXPECT_EQ(a.wait_punched(5000), net::PunchState::Punched);
    EXPECT_EQ(b.wait_punched(5000), net::PunchState::Punched);
    const net::PunchStats sa = a.punch_stats();
    EXPECT_GT(sa.punches_sent, 0u);
    EXPECT_GE(sa.punches_received, 1u);
    EXPECT_GE(sa.responses_sent, 1u);
    EXPECT_EQ(sa.ignored_wrong_fp, 0u);
    // The reliable channel works over the punched path.
    const std::vector<uint8_t> msg = bytes("after punch");
    a.send(msg);
    std::vector<uint8_t> got;
    ASSERT_TRUE(b.recv(got, 2000));
    EXPECT_EQ(got, msg);
}

TEST(ReliableUdpConnection, PunchAgainstPlainPeerFails)
{
    // A punches; B is a plain connection (no punch options): B ignores the
    // punches (alien fingerprint) and never answers -> A fails after the
    // window; B stays NotStarted.
    const std::array<uint8_t, 32> fp_a = fp_pattern(0xaa);
    const std::array<uint8_t, 32> fp_b = fp_pattern(0xbb);
    net::ReliableUdpConnection    a("127.0.0.1", 0);
    net::ReliableUdpConnection    b("127.0.0.1", 0);
    net::PunchOptions             pa = punch_opts(fp_a, fp_b);
    pa.window_ms                     = 400;
    a.connect("127.0.0.1", b.local_port(), &pa);
    b.connect("127.0.0.1", a.local_port());
    EXPECT_EQ(a.wait_punched(3000), net::PunchState::Failed);
    EXPECT_EQ(b.punch_state(), net::PunchState::NotStarted);
    EXPECT_GE(b.punch_stats().ignored_wrong_fp, 1u);
    EXPECT_EQ(b.punch_stats().punches_received, 0u);
}

TEST(ReliableUdpConnection, PunchAlienFpDoesNotPunchBack)
{
    // B expects fp_c: A's punches (fp_a) are alien -> ignored, no reply. B's
    // punches (fp_b) match A's filter -> A confirms. B never gets an answer
    // -> Failed after the window.
    const std::array<uint8_t, 32> fp_a = fp_pattern(0xaa);
    const std::array<uint8_t, 32> fp_b = fp_pattern(0xbb);
    const std::array<uint8_t, 32> fp_c = fp_pattern(0xcc);
    net::ReliableUdpConnection    a("127.0.0.1", 0);
    net::ReliableUdpConnection    b("127.0.0.1", 0);
    net::PunchOptions             pa = punch_opts(fp_a, fp_b);
    net::PunchOptions             pb = punch_opts(fp_b, fp_c);
    pa.window_ms                     = 500;
    pb.window_ms                     = 500;
    a.connect("127.0.0.1", b.local_port(), &pa);
    b.connect("127.0.0.1", a.local_port(), &pb);
    EXPECT_EQ(a.wait_punched(3000), net::PunchState::Punched);
    EXPECT_EQ(b.wait_punched(3000), net::PunchState::Failed);
    EXPECT_GE(b.punch_stats().ignored_wrong_fp, 1u);
    EXPECT_EQ(b.punch_stats().responses_sent, 0u);
}

TEST(ReliableUdpConnection, PunchNoResponderFails)
{
    // Punch towards a dead port: nothing answers -> Failed after the window.
    uint16_t dead_port = 0;
    {
        const net::UdpSocket tmp = net::UdpSocket::bind("127.0.0.1", 0);
        dead_port                = tmp.local_port();
    } // closed: nothing listens on this port
    net::ReliableUdpConnection a("127.0.0.1", 0);
    net::PunchOptions          pa = punch_opts(fp_pattern(0xaa), fp_pattern(0xbb));
    pa.window_ms                  = 300;
    a.connect("127.0.0.1", dead_port, &pa);
    EXPECT_EQ(a.wait_punched(3000), net::PunchState::Failed);
    EXPECT_GT(a.punch_stats().punches_sent, 0u);
}

TEST(ReliableUdpConnection, PunchResponsesRateLimited)
{
    // A punches fast (~20/s); B answers at most 2/s: the excess replies are
    // dropped (the flood protection of the fingerprint filter).
    const std::array<uint8_t, 32> fp_a = fp_pattern(0xaa);
    const std::array<uint8_t, 32> fp_b = fp_pattern(0xbb);
    net::ReliableUdpConnection    a("127.0.0.1", 0);
    net::ReliableUdpConnection    b("127.0.0.1", 0);
    net::PunchOptions             pa = punch_opts(fp_a, fp_b);
    pa.window_ms                     = 500;
    pa.interval_ms                   = 20;
    net::PunchOptions pb             = punch_opts(fp_b, fp_a);
    pb.window_ms                     = 500;
    pb.interval_ms                   = 20;
    pb.max_responses_per_sec         = 2;
    a.connect("127.0.0.1", b.local_port(), &pa);
    b.connect("127.0.0.1", a.local_port(), &pb);
    EXPECT_EQ(a.wait_punched(3000), net::PunchState::Punched);
    EXPECT_EQ(b.wait_punched(3000), net::PunchState::Punched);
    // Let A's window run to the end: B receives the whole punch storm and
    // must drop the replies beyond 2/s.
    std::this_thread::sleep_for(std::chrono::milliseconds(700));
    EXPECT_GE(b.punch_stats().responses_dropped, 1u);
    EXPECT_LE(b.punch_stats().responses_sent, 4u); // at most ~2 per second
}

TEST(ReliableUdpConnection, PunchNotStartedWithoutOptions)
{
    net::ReliableUdpConnection       a("127.0.0.1", 0);
    const net::ReliableUdpConnection b("127.0.0.1", 0);
    a.connect("127.0.0.1", b.local_port());
    EXPECT_EQ(a.punch_state(), net::PunchState::NotStarted);
    EXPECT_EQ(a.wait_punched(100), net::PunchState::NotStarted);
}