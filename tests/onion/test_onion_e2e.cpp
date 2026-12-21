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

// End-to-end acceptance test 1 (ONION.md §1/§10/§12): "a 1-1 chat goes through
// the relays only, not a single direct packet". The recipient publishes an
// onion descriptor (its intro point) to a DHT. A and the recipient run a
// handshake v1 in-process (pure crypto — no sockets) to derive the session
// keys; A seals a text message into a session envelope (end-to-end encrypted)
// and that envelope is the onion payload (the innermost layer). A resolves the
// recipient's intro point, builds an onion chain through two relays and sends
// the envelope. The recipient's intro endpoint receives the envelope FROM THE
// LAST RELAY (H2), not from A — so the path is relay-only — and opens the
// envelope back to the plaintext (the relays never had the session keys).
// Run: ./test_onion_e2e
//
// TSAN note: the handshake, the seal and the packet build all happen on the
// main thread before the relay servers (threads) are created, so the OpenSSL
// provider cache the relays read is ordered after the build by thread creation
// (as in test_onion_relay). The recipient's open() afterwards only reads the
// already-initialised cache (write-once), so it does not race the relays.
#include "common/test_util.h"
#include "onion/onion_chain.h"
#include "onion/onion_descriptor.h"
#include "onion/onion_relay.h"
#include "protocol/handshake.h"
#include "protocol/session.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace crypto   = p33r0x::crypto;
namespace dht      = p33r0x::dht;
namespace net      = p33r0x::net;
namespace onion    = p33r0x::onion;
namespace protocol = p33r0x::protocol;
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

    // The two peers: A (the sender) and the recipient. The recipient binds an
    // intro endpoint (a UDP socket on its onion address).
    const crypto::KeyPair a         = crypto::KeyPair::generate();
    const crypto::KeyPair recipient = crypto::KeyPair::generate();
    const dht::NodeId     rid       = dht::node_id_from_public_key(recipient);
    const net::UdpSocket  intro     = net::UdpSocket::bind("127.0.0.1", 0);
    intro.set_timeouts(0, 3000);
    const dht::Endpoint intro_addr{ "127.0.0.1", intro.local_port() };

    // Handshake v1, in-process (pure crypto — no sockets): A initiates, the
    // recipient responds. The session keys are end-to-end; the relays never
    // see them (ONION §12).
    const crypto::KeyPair            epk_a = crypto::KeyPair::generate();
    const crypto::KeyPair            epk_b = crypto::KeyPair::generate();
    const protocol::HandshakeInitMsg init  = protocol::create_hs_init(a, epk_a);
    protocol::HandshakeRespMsg       resp;
    const std::vector<uint8_t>       a_fp = a.fingerprint();
    const std::vector<uint8_t>       r_fp = recipient.fingerprint();
    const protocol::SessionKeys keys_b = protocol::responder_finish(init, recipient, epk_b, resp, &a_fp);
    const protocol::SessionKeys keys_a = protocol::initiator_finish(init, resp, a, epk_a, &r_fp);
    protocol::Session           session_a(keys_a, a_fp, r_fp);
    protocol::Session           session_b(keys_b, r_fp, a_fp);

    // A seals a text message into a session envelope — the onion payload
    // (the innermost layer). It is end-to-end encrypted: the relays see only
    // the onion layers, never the envelope.
    const std::vector<uint8_t> text     = bytes("hello-via-relays-only");
    const std::vector<uint8_t> envelope = session_a.seal(
            protocol::MessageType::kMsgText, 0, std::span<const uint8_t>(text.data(), text.size()));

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

    // Build the packet FIRST (all main-thread crypto — the handshake, the seal
    // and the wrap), before the relay threads exist — see the TSAN note above.
    const std::vector<onion::OnionHop> hops{
        { h1_id, h1.pub_raw(), dht::Endpoint{ "127.0.0.1", h1_port }, "198.51.100.1" },
        { h2_id, h2.pub_raw(), dht::Endpoint{ "127.0.0.1", h2_port }, "198.51.100.2" },
    };
    const auto packet = onion::build_onion_packet(hops, envelope, found->onion_addr);
    ASSERT_EQ(packet.size(), onion::kPacketSize);

    // Start the relays on the reserved ports.
    onion::OnionHopServer relay1("127.0.0.1", h1_port, h1, h1_id);
    onion::OnionHopServer relay2("127.0.0.1", h2_port, h2, h2_id);

    // A sends to the FIRST relay only — never directly to the recipient.
    const net::UdpSocket a_sender = net::UdpSocket::bind("127.0.0.1", 0);
    a_sender.send_to("127.0.0.1", relay1.port(), packet);

    // The recipient's intro endpoint receives the envelope FROM THE LAST RELAY
    // (H2), not from A: the path is relay-only, not a single direct packet.
    std::vector<uint8_t> received;
    std::string          from_host;
    std::uint16_t        from_port = 0;
    ASSERT_TRUE(intro.recv_from(received, from_host, from_port));
    EXPECT_EQ(from_port, h2_port); // the last hop was the relay H2, not A

    // The recipient opens the session envelope back to the plaintext
    // (end-to-end decryption; the relays never had the session keys).
    protocol::MessageType      type = protocol::MessageType::kMsgText;
    const std::vector<uint8_t> body = session_b.open(received, type);
    EXPECT_EQ(type, protocol::MessageType::kMsgText);
    EXPECT_EQ(body, text);

    // Both relays received and forwarded.
    ASSERT_TRUE(wait_for([&] { return relay1.forwarded() >= 1 && relay2.forwarded() >= 1; }));
    EXPECT_EQ(relay1.received(), 1u);
    EXPECT_EQ(relay2.received(), 1u);
}