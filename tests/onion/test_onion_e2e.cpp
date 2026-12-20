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

// End-to-end acceptance test 1 (ONION.md §1/§10): "a 1-1 chat goes through the
// relays only, not a single direct packet". The recipient publishes an onion
// descriptor (its intro point) to a DHT; A resolves it, builds an onion chain
// through two relays to the intro point and sends a message. The recipient's
// intro endpoint receives the message FROM THE LAST RELAY (not from A) — so the
// path is relay-only. The payload is a placeholder for the future session
// envelope (end-to-end encrypted, step 8); here the test demonstrates the
// routing. Run: ./test_onion_e2e
//
// TSAN note: the packet is built on the main thread before the relay servers
// (threads) are created, so the OpenSSL provider cache the relays read is
// ordered after the build by thread creation (as in test_onion_relay).
#include "common/test_util.h"
#include "onion/onion_chain.h"
#include "onion/onion_descriptor.h"
#include "onion/onion_relay.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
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

// An empty in-memory transport: the descriptor DHT is the local store only.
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
dht::DhtNode make_dht(uint64_t now)
{
    static EmptyTransport transport;
    const dht::NodeId     id = dht::NodeId::from_data(bytes("dht-node"));
    return dht::DhtNode(id, transport, 3, [now] { return now; }, dht::Endpoint{ "127.0.0.1", 4300 });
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

// Reserve a free loopback UDP port (bind ephemeral, note, close).
std::uint16_t reserve_udp_port()
{
    const net::UdpSocket tmp = net::UdpSocket::bind("127.0.0.1", 0);
    return tmp.local_port();
}

} // namespace

TEST(OnionE2E, ChatOneToOneThroughRelaysOnly)
{
    const uint64_t now = 2'000'000;

    // The recipient: an identity + an intro endpoint (a UDP socket on its onion
    // address) that receives the message from the last relay.
    const crypto::KeyPair recipient = crypto::KeyPair::generate();
    const dht::NodeId     rid       = dht::node_id_from_public_key(recipient);
    const net::UdpSocket  intro     = net::UdpSocket::bind("127.0.0.1", 0);
    intro.set_timeouts(0, 3000);
    const dht::Endpoint intro_addr{ "127.0.0.1", intro.local_port() };

    // The recipient publishes its onion descriptor (intro point) to the DHT.
    dht::DhtNode           dht_node = make_dht(now);
    onion::OnionDescriptor descriptor;
    descriptor.onion_addr    = intro_addr;
    descriptor.advertised_ip = "198.51.100.9";
    dht_node.store(onion::make_onion_descriptor_record(recipient, descriptor, now));

    // A resolves the recipient's intro point from the descriptor.
    const auto found = onion::lookup_onion_descriptor(
            dht_node, rid, crypto::KeyPair::public_from_raw(recipient.pub_raw()), now);
    ASSERT_TRUE(found.has_value());
    ASSERT_EQ(found->onion_addr.port, intro.local_port());

    // Two relays of the chain.
    const crypto::KeyPair h1      = crypto::KeyPair::generate();
    const crypto::KeyPair h2      = crypto::KeyPair::generate();
    const dht::NodeId     h1_id   = dht::node_id_from_public_key(h1);
    const dht::NodeId     h2_id   = dht::node_id_from_public_key(h2);
    const std::uint16_t   h1_port = reserve_udp_port();
    const std::uint16_t   h2_port = reserve_udp_port();

    // Build the packet FIRST (all main-thread crypto), before the relay threads
    // exist — see the TSAN note at the top of the file.
    const std::vector<onion::OnionHop> hops{
        { h1_id, h1.pub_raw(), dht::Endpoint{ "127.0.0.1", h1_port }, "198.51.100.1" },
        { h2_id, h2.pub_raw(), dht::Endpoint{ "127.0.0.1", h2_port }, "198.51.100.2" },
    };
    const std::vector<uint8_t> message = bytes("hello-via-relays-only");
    const auto                 packet = onion::build_onion_packet(hops, message, found->onion_addr);
    ASSERT_EQ(packet.size(), onion::kPacketSize);

    // Start the relays on the reserved ports.
    onion::OnionHopServer relay1("127.0.0.1", h1_port, h1, h1_id);
    onion::OnionHopServer relay2("127.0.0.1", h2_port, h2, h2_id);

    // A sends to the FIRST relay only — never directly to the recipient.
    const net::UdpSocket a_sender = net::UdpSocket::bind("127.0.0.1", 0);
    a_sender.send_to("127.0.0.1", relay1.port(), packet);

    // The recipient's intro endpoint receives the message FROM THE LAST RELAY
    // (H2), not from A: the path is relay-only, not a single direct packet.
    std::vector<uint8_t> received;
    std::string          from_host;
    std::uint16_t        from_port = 0;
    ASSERT_TRUE(intro.recv_from(received, from_host, from_port));
    EXPECT_EQ(from_port, h2_port); // the last hop was the relay H2, not A
    ASSERT_GE(received.size(), message.size());
    EXPECT_EQ(std::vector<uint8_t>(received.begin(), received.begin() + message.size()), message);

    // Both relays received and forwarded.
    ASSERT_TRUE(wait_for([&] { return relay1.forwarded() >= 1 && relay2.forwarded() >= 1; }));
    EXPECT_EQ(relay1.received(), 1u);
    EXPECT_EQ(relay2.received(), 1u);
}