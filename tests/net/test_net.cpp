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

// Integration test for core/net + core/protocol: two nodes over loopback TCP.
// Run: ./test_net
#include "common/test_util.h"
#include "net/tcp.h"
#include "protocol/handshake.h"
#include "protocol/session.h"

#include <gtest/gtest.h>

#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace p33r0x::crypto;
using namespace p33r0x::net;
using namespace p33r0x::protocol;
using testutil::bytes;
using enum p33r0x::protocol::MessageType; // kMsgText without qualification

namespace
{

// Timeouts so the test fails fast instead of hanging on an error.
constexpr int kTimeoutMs = 10000;

// JOIN GUARANTEE: if the test body throws or returns early (ASSERT_*),
// a joinable thread would otherwise be destroyed -> std::terminate. We hold
// a reference to the thread; the guard always joins it in its destructor.
// Declare it right after the thread.
class ThreadJoiner
{
public:
    explicit ThreadJoiner(std::thread& t) : t_(t) {}
    ~ThreadJoiner()
    {
        if (t_.joinable())
            t_.join();
    }
    ThreadJoiner(const ThreadJoiner&)            = delete;
    ThreadJoiner& operator=(const ThreadJoiner&) = delete;

private:
    std::thread& t_;
};

TEST(Net, FrameRoundtrip)
{
    const TcpListener listener = TcpListener::listen_on("127.0.0.1", 0);
    ASSERT_GT(listener.port(), 0);

    std::exception_ptr server_error;
    std::thread        server(
            [&]
            {
                try
                {
                    const TcpConnection conn = listener.accept_one();
                    conn.set_timeouts(kTimeoutMs, kTimeoutMs);
                    const auto got = conn.recv_frame();
                    conn.send_frame(got);                 // echo of a large frame
                    const auto empty = conn.recv_frame(); // echo of an empty frame
                    conn.send_frame(empty);
                }
                catch (...)
                {
                    server_error = std::current_exception();
                }
            });
    const ThreadJoiner guard(server);

    const TcpConnection conn = TcpConnection::connect_to("127.0.0.1", listener.port());
    conn.set_timeouts(kTimeoutMs, kTimeoutMs);

    // Large frame (several send/recv iterations inside).
    std::vector<uint8_t> big(1u << 20); // 1 MiB
    for (size_t i = 0; i < big.size(); i++)
        big[i] = static_cast<uint8_t>(i & 0xff);
    conn.send_frame(big);
    EXPECT_EQ(conn.recv_frame(), big);

    // Empty frame.
    conn.send_frame({});
    EXPECT_TRUE(conn.recv_frame().empty());

    server.join(); // explicit join before reading server_error (happens-before)
    if (server_error)
        std::rethrow_exception(server_error);
}

// Write raw bytes to a socket fd. send_frame refuses oversized frames, so
// the frame-limit tests must write their hostile headers by hand.
void write_all(int fd, const uint8_t* p, size_t n)
{
    size_t sent = 0;
    while (sent < n)
    {
        const ssize_t w = ::send(fd, p + sent, n - sent, MSG_NOSIGNAL);
        if (w <= 0)
            throw std::runtime_error("write_all: send failed");
        sent += static_cast<size_t>(w);
    }
}

// Audit M2: a declared length above kMaxFrameSize must be rejected before any
// payload is read - the peer sends only the header and closes.
TEST(Net, OversizedFrameRejected)
{
    const TcpListener listener = TcpListener::listen_on("127.0.0.1", 0);
    ASSERT_GT(listener.port(), 0);

    std::thread server(
            [&]
            {
                TcpConnection                conn = listener.accept_one();
                const uint32_t               len  = static_cast<uint32_t>(kMaxFrameSize) + 1;
                const std::array<uint8_t, 4> hdr  = { static_cast<uint8_t>(len & 0xff),
                                                      static_cast<uint8_t>((len >> 8) & 0xff),
                                                      static_cast<uint8_t>((len >> 16) & 0xff),
                                                      static_cast<uint8_t>((len >> 24) & 0xff) };
                write_all(conn.fd(), hdr.data(), hdr.size());
                conn.close();
            });
    const ThreadJoiner guard(server);

    const TcpConnection conn = TcpConnection::connect_to("127.0.0.1", listener.port());
    conn.set_timeouts(kTimeoutMs, kTimeoutMs);
    EXPECT_THROW(conn.recv_frame(), NetError);
}

// Audit M2: a frame declaring more bytes than are actually sent must throw on
// EOF during the incremental read (the buffer is not returned short).
TEST(Net, PartialFrameThenEofThrows)
{
    const TcpListener listener = TcpListener::listen_on("127.0.0.1", 0);
    ASSERT_GT(listener.port(), 0);

    std::thread server(
            [&]
            {
                TcpConnection                 conn = listener.accept_one();
                const std::array<uint8_t, 4>  hdr  = { 100, 0, 0, 0 }; // declares a 100-byte frame
                const std::array<uint8_t, 10> part = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
                write_all(conn.fd(), hdr.data(), hdr.size());
                write_all(conn.fd(), part.data(), part.size());
                conn.close(); // EOF after 10 of 100 bytes
            });
    const ThreadJoiner guard(server);

    const TcpConnection conn = TcpConnection::connect_to("127.0.0.1", listener.port());
    conn.set_timeouts(kTimeoutMs, kTimeoutMs);
    EXPECT_THROW(conn.recv_frame(), NetError);
}

// Stalled-peer fixture: accept one connection and hold it without reading
// for hold_ms, then close it.
void hold_connection_without_reading(const TcpListener& listener, int hold_ms)
{
    TcpConnection conn = listener.accept_one();
    std::this_thread::sleep_for(std::chrono::milliseconds(hold_ms));
    conn.close();
}

// Sends payload with the connection's send timeout; returns the elapsed
// milliseconds if send_frame threw NetError, or -1 if it did not throw.
long send_frame_throws_after_ms(const TcpConnection& conn, std::span<const uint8_t> payload)
{
    const auto t0 = std::chrono::steady_clock::now();
    try
    {
        conn.send_frame(payload);
        return -1;
    }
    catch (const NetError&)
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
                .count();
    }
}

// Audit M5 mechanism: a bounded send timeout must make send_frame throw
// when the peer stops reading, instead of blocking forever. The server
// accepts, shrinks the receive buffer so the window fills quickly, and
// then holds the connection without reading.
TEST(Net, SendTimeoutThrowsOnStalledPeer)
{
    const TcpListener listener = TcpListener::listen_on("127.0.0.1", 0);
    // Shrink the receive window before any accept: accepted sockets inherit
    // it, and a user-set SO_RCVBUF disables the loopback auto-tuning that
    // would otherwise absorb the whole payload without the peer reading.
    const int rcvbuf = 4096;
    ::setsockopt(listener.fd(), SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    std::thread        server([&] { hold_connection_without_reading(listener, 2500); });
    const ThreadJoiner guard(server);

    const TcpConnection conn = TcpConnection::connect_to("127.0.0.1", listener.port());
    // Bound the send buffer too: auto-tuning would otherwise grow it to the
    // tcp_wmem maximum (~4 MiB) and swallow the payload without blocking.
    const int sndbuf = 4096;
    ::setsockopt(conn.fd(), SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    conn.set_timeouts(300, 0);                      // bounded send, unbounded receive
    conn.set_timeouts(300, 0);                      // bounded send, unbounded receive
    const std::vector<uint8_t> big(1u << 20, 0xab); // 1 MiB: far beyond the tiny window
    const long                 elapsed_ms = send_frame_throws_after_ms(conn, big);
    // With the timeout the throw comes at ~300 ms; without it send would
    // block until the server closes (~2.5 s), or not throw at all.
    EXPECT_GE(elapsed_ms, 0);
    EXPECT_LT(elapsed_ms, 1500);
}

TEST(Net, HandshakeAndExchangeOverTcp)
{
    const TcpListener listener = TcpListener::listen_on("127.0.0.1", 0);
    ASSERT_GT(listener.port(), 0);
    const uint16_t port = listener.port();

    const KeyPair id_a  = KeyPair::generate();
    const KeyPair id_b  = KeyPair::generate();
    const KeyPair epk_a = KeyPair::generate();
    const KeyPair epk_b = KeyPair::generate();

    const std::string msg_a_to_b = "привет, Боб! это по TCP";
    const std::string msg_b_to_a = "привет, Алиса! ответ по TCP";

    std::vector<uint8_t> b_received;
    MessageType          b_received_type = kMsgText;
    std::exception_ptr   b_error;

    // Node B (handshake responder) runs in a thread; errors go to b_error.
    std::thread b_thread(
            [&]
            {
                try
                {
                    const TcpConnection conn = listener.accept_one();
                    conn.set_timeouts(kTimeoutMs, kTimeoutMs);

                    HandshakeInitMsg init;
                    if (!parse_init(conn.recv_frame(), init))
                        throw std::runtime_error("B: не удалось разобрать hs_init");
                    HandshakeRespMsg  resp;
                    const SessionKeys keys_b = responder_finish(init, id_b, epk_b, resp);
                    conn.send_frame(serialize_resp(resp));

                    Session sess_b(keys_b, id_b.fingerprint(), id_a.fingerprint());
                    b_received = sess_b.open(conn.recv_frame(), b_received_type);
                    conn.send_frame(sess_b.seal(kMsgText, 0, bytes(msg_b_to_a)));
                }
                catch (...)
                {
                    b_error = std::current_exception();
                }
            });
    const ThreadJoiner guard(b_thread);

    // Node A (initiator).
    const TcpConnection conn = TcpConnection::connect_to("127.0.0.1", port);
    conn.set_timeouts(kTimeoutMs, kTimeoutMs);

    const HandshakeInitMsg init = create_hs_init(id_a, epk_a);
    conn.send_frame(serialize_init(init));

    HandshakeRespMsg resp;
    ASSERT_TRUE(parse_resp(conn.recv_frame(), resp));
    // Fingerprint check against the known key B (MITM protection).
    const auto        b_fp   = id_b.fingerprint();
    const SessionKeys keys_a = initiator_finish(init, resp, id_a, epk_a, &b_fp);

    Session sess_a(keys_a, id_a.fingerprint(), id_b.fingerprint());
    conn.send_frame(sess_a.seal(kMsgText, 0, bytes(msg_a_to_b)));

    MessageType type  = kMsgText;
    const auto  reply = sess_a.open(conn.recv_frame(), type);

    b_thread.join(); // explicit join before reading b_error (happens-before)
    if (b_error)
        std::rethrow_exception(b_error);
    EXPECT_EQ(testutil::bytes(msg_a_to_b), b_received);
    EXPECT_EQ(b_received_type, kMsgText);
    EXPECT_EQ(testutil::bytes(msg_b_to_a), reply);
    EXPECT_EQ(type, kMsgText);
}

TEST(Net, WrongPeerFingerprintRejectedOverTcp)
{
    // A expects B's key, but the other end is a MITM (C) — the handshake is
    // rejected by the fingerprint check.
    const TcpListener listener = TcpListener::listen_on("127.0.0.1", 0);
    const uint16_t    port     = listener.port();

    const KeyPair id_a  = KeyPair::generate();
    const KeyPair id_b  = KeyPair::generate(); // the expected peer
    const KeyPair id_c  = KeyPair::generate(); // MITM
    const KeyPair epk_a = KeyPair::generate();
    const KeyPair epk_c = KeyPair::generate();

    std::thread mitm_thread(
            [&]
            {
                const TcpConnection conn = listener.accept_one();
                conn.set_timeouts(kTimeoutMs, kTimeoutMs);
                HandshakeInitMsg init;
                if (!parse_init(conn.recv_frame(), init))
                    return;
                HandshakeRespMsg resp;
                responder_finish(init, id_c, epk_c, resp); // the MITM responds in its own name
                conn.send_frame(serialize_resp(resp));
            });
    const ThreadJoiner guard(mitm_thread);

    const TcpConnection conn = TcpConnection::connect_to("127.0.0.1", port);
    conn.set_timeouts(kTimeoutMs, kTimeoutMs);
    const HandshakeInitMsg init = create_hs_init(id_a, epk_a);
    conn.send_frame(serialize_init(init));

    HandshakeRespMsg resp;
    ASSERT_TRUE(parse_resp(conn.recv_frame(), resp));
    const auto b_fp = id_b.fingerprint();
    EXPECT_THROW(initiator_finish(init, resp, id_a, epk_a, &b_fp), ProtocolError);
}

TEST(Net, HostnameResolutionLoopback)
{
    // "localhost" resolves via getaddrinfo (possibly to both families); the
    // connect must iterate addresses and reach the IPv4 listener.
    const TcpListener listener = TcpListener::listen_on("127.0.0.1", 0);
    ASSERT_GT(listener.port(), 0);

    std::exception_ptr server_error;
    std::thread        server(
            [&]
            {
                try
                {
                    const TcpConnection conn = listener.accept_one();
                    conn.set_timeouts(kTimeoutMs, kTimeoutMs);
                    const auto got = conn.recv_frame();
                    conn.send_frame(got);
                }
                catch (...)
                {
                    server_error = std::current_exception();
                }
            });
    const ThreadJoiner guard(server);

    const TcpConnection conn = TcpConnection::connect_to("localhost", listener.port());
    conn.set_timeouts(kTimeoutMs, kTimeoutMs);
    conn.send_frame(testutil::bytes("via-hostname"));
    EXPECT_EQ(conn.recv_frame(), testutil::bytes("via-hostname"));

    server.join();
    if (server_error)
        std::rethrow_exception(server_error);
}

TEST(Net, IPv6Loopback)
{
    // IPv6 loopback ("::1"); skipped when the environment has no IPv6.
    std::optional<TcpListener> listener;
    bool                       available = true;
    try
    {
        listener.emplace(TcpListener::listen_on("::1", 0));
    }
    catch (const NetError&)
    {
        available = false;
    }
    if (!available)
        GTEST_SKIP() << "IPv6 loopback unavailable";
    ASSERT_GT(listener->port(), 0);

    std::exception_ptr server_error;
    std::thread        server(
            [&]
            {
                try
                {
                    const TcpConnection conn = listener->accept_one();
                    conn.set_timeouts(kTimeoutMs, kTimeoutMs);
                    const auto got = conn.recv_frame();
                    conn.send_frame(got);
                }
                catch (...)
                {
                    server_error = std::current_exception();
                }
            });
    const ThreadJoiner guard(server);

    const TcpConnection conn = TcpConnection::connect_to("::1", listener->port());
    conn.set_timeouts(kTimeoutMs, kTimeoutMs);
    conn.send_frame(testutil::bytes("via-ipv6"));
    EXPECT_EQ(conn.recv_frame(), testutil::bytes("via-ipv6"));

    server.join();
    if (server_error)
        std::rethrow_exception(server_error);
}

} // namespace