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

// Tests for OnionConnection (ONION.md sec. 13, step 8d): a reliable message
// channel over an onion chain. Two connections (A + peer) over loopback with
// one stateless relay hop; messages are delivered reliably and in order in both
// directions. The ARQ loss/reordering/retransmission logic itself is unit-tested
// in test_udp_reliable; this proves the onion + ARQ wiring (the ARQ drives the
// connection: acks flow back, retransmissions would fire on loss). Run:
// ./test_onion_connection
//
// TSAN note: the OpenSSL caches (provider + kuz_ctr + EVP_MD) are initialised
// on the main thread (the warm-up below + the relay keygen) before the relay /
// connection threads are created, so those threads only read the write-once
// caches.
#include "common/test_util.h"
#include "onion/onion_connection.h"
#include "onion/onion_relay.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace crypto = p33r0x::crypto;
namespace dht    = p33r0x::dht;
namespace net    = p33r0x::net;
namespace onion  = p33r0x::onion;
using testutil::bytes;

namespace
{

// Reserve a free loopback UDP port (bind ephemeral, note, close).
std::uint16_t reserve_udp_port()
{
    const net::UdpSocket tmp = net::UdpSocket::bind("127.0.0.1", 0);
    return tmp.local_port();
}

// Wait until pred() holds or the timeout passes.
template<typename Pred>
bool wait_for(Pred pred, int timeout_ms = 3000)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline)
    {
        if (pred())
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return pred();
}

// Initialise every onion crypto path on the main thread before any relay /
// connection thread is created: build one onion packet and peel it back. This
// exercises the layer-key derivation (ECDH + kdf) and the AEAD seal/open —
// OpenSSL lazily initialises some global state on the first use of each path,
// and the thread-creation HB edge orders that initialisation before the threads
// (so the threads' concurrent crypto is read-only; TSAN). A bare aead_seal is
// not enough: it does not touch the ECDH derivation path.
void warm_up_crypto()
{
    const crypto::KeyPair              hop    = crypto::KeyPair::generate();
    const dht::NodeId                  hop_id = dht::node_id_from_public_key(hop);
    const std::vector<onion::OnionHop> hops{
        { hop_id, hop.pub_raw(), dht::Endpoint{ "127.0.0.1", 1 }, "1.2.3.4" },
    };
    const auto payload = bytes("warmup");
    const auto packet  = onion::build_onion_packet(hops, payload, dht::Endpoint{ "127.0.0.1", 2 });
    dht::Endpoint        next_hop;
    std::vector<uint8_t> inner;
    static_cast<void>(onion::peel(hop, hop_id, packet, next_hop, inner));
}

} // namespace

TEST(OnionConnection, ReliableBidirectionalDelivery)
{
    warm_up_crypto();

    // One stateless relay hop, used for both directions.
    const crypto::KeyPair       h1      = crypto::KeyPair::generate();
    const dht::NodeId           h1_id   = dht::node_id_from_public_key(h1);
    const std::uint16_t         h1_port = reserve_udp_port();
    const onion::OnionHopServer relay1("127.0.0.1", h1_port, h1, h1_id);

    const std::vector<onion::OnionHop> hops{
        { h1_id, h1.pub_raw(), dht::Endpoint{ "127.0.0.1", h1_port }, "198.51.100.1" },
    };

    // Reserve the peer's port; A binds an ephemeral one.
    const std::uint16_t peer_port = reserve_udp_port();

    // A's connection: the chain -> the peer's socket. The peer's connection:
    // the chain -> A's socket.
    onion::OnionConnection conn_a("127.0.0.1", 0, hops, dht::Endpoint{ "127.0.0.1", peer_port });
    onion::OnionConnection conn_peer(
            "127.0.0.1", peer_port, hops, dht::Endpoint{ "127.0.0.1", conn_a.local_port() });

    // A -> peer: two messages, delivered reliably and in order.
    const std::vector<uint8_t> msg1 = bytes("hello-from-A-1");
    const std::vector<uint8_t> msg2 = bytes("hello-from-A-2");
    conn_a.send(msg1);
    conn_a.send(msg2);

    std::vector<uint8_t> got1;
    std::vector<uint8_t> got2;
    ASSERT_TRUE(conn_peer.recv(got1, 3000));
    EXPECT_EQ(got1, msg1);
    ASSERT_TRUE(conn_peer.recv(got2, 3000));
    EXPECT_EQ(got2, msg2);

    // peer -> A: a reply, delivered reliably.
    const std::vector<uint8_t> msg3 = bytes("reply-from-peer");
    conn_peer.send(msg3);
    std::vector<uint8_t> got3;
    ASSERT_TRUE(conn_a.recv(got3, 3000));
    EXPECT_EQ(got3, msg3);

    // The ARQ tracked the sends: once the peer's ack came back, A has nothing
    // unacknowledged left (retransmissions would fire on loss; here all acked).
    ASSERT_TRUE(wait_for([&] { return conn_a.unacked_count() == 0; }));
    // The relay forwarded all three onion packets.
    EXPECT_GE(relay1.forwarded(), 3u);
}

TEST(OnionConnection, IdleKeepaliveWithJitter)
{
    warm_up_crypto();

    // The ReliableBidirectionalDelivery topology: one relay, two active
    // connections with mutual routes. A fast, jitter-free interval keeps
    // the timing deterministic (TA v1, ONION.md sec. 15).
    const crypto::KeyPair       h1      = crypto::KeyPair::generate();
    const dht::NodeId           h1_id   = dht::node_id_from_public_key(h1);
    const std::uint16_t         h1_port = reserve_udp_port();
    const onion::OnionHopServer relay1("127.0.0.1", h1_port, h1, h1_id);

    const std::vector<onion::OnionHop> hops{
        { h1_id, h1.pub_raw(), dht::Endpoint{ "127.0.0.1", h1_port }, "198.51.100.1" },
    };

    const std::uint16_t peer_port = reserve_udp_port();

    onion::OnionConnectionOptions opts;
    opts.keepalive_interval_ms = 100;
    opts.keepalive_jitter_ms   = 0;
    onion::OnionConnection conn_a("127.0.0.1", 0, hops, dht::Endpoint{ "127.0.0.1", peer_port }, opts);
    onion::OnionConnection conn_peer(
            "127.0.0.1", peer_port, hops, dht::Endpoint{ "127.0.0.1", conn_a.local_port() }, opts);

    // Both sides are idle -> both send keepalives through the relay ...
    ASSERT_TRUE(wait_for([&] { return conn_a.keepalives_sent() >= 2; }, 3000));
    ASSERT_TRUE(wait_for([&] { return conn_peer.keepalives_sent() >= 2; }, 3000));
    // ... and both receive the peer's keepalives (wait: the last one may
    // still be in flight when the sender's counter reached 2).
    ASSERT_TRUE(wait_for([&] { return conn_a.keepalives_received() >= 2; }, 3000));
    ASSERT_TRUE(wait_for([&] { return conn_peer.keepalives_received() >= 2; }, 3000));
    // Both sides received two keepalives -> the relay forwarded every one
    // of both sides' keepalives.
    EXPECT_GE(relay1.forwarded(), 4u);
}

TEST(OnionConnection, RejectsEmptyHopsAndOversizedMessage)
{
    warm_up_crypto();
    const crypto::KeyPair              h1      = crypto::KeyPair::generate();
    const dht::NodeId                  h1_id   = dht::node_id_from_public_key(h1);
    const std::uint16_t                h1_port = reserve_udp_port();
    const onion::OnionHopServer        relay1("127.0.0.1", h1_port, h1, h1_id);
    const std::vector<onion::OnionHop> hops{
        { h1_id, h1.pub_raw(), dht::Endpoint{ "127.0.0.1", h1_port }, "198.51.100.1" },
    };
    const std::uint16_t peer_port = reserve_udp_port();

    // No hops -> invalid_argument.
    EXPECT_THROW(onion::OnionConnection("127.0.0.1", 0, {}, dht::Endpoint{ "127.0.0.1", peer_port }),
                 std::invalid_argument);

    onion::OnionConnection conn("127.0.0.1", 0, hops, dht::Endpoint{ "127.0.0.1", peer_port });
    // An oversized message -> invalid_argument (before it reaches the ARQ).
    const std::vector<uint8_t> big(net::kMaxReliablePayload + 1, 0);
    EXPECT_THROW(conn.send(big), std::invalid_argument);
}