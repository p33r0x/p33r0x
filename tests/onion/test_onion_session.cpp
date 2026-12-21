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

// End-to-end test for the onion session with DYNAMIC reply-path discovery
// (ONION.md sec. 11, step 8e-2a; symmetric p2p nodes). A starts the chat: it
// resolves the peer's onion descriptor, builds a chain to the peer's intro
// point and sends the handshake init over the onion connection. B does NOT know
// A in advance -- B's passive OnionConnection discovers A's route from the init
// itself (ikpub -> node_id -> A's onion descriptor -> intro point) via the
// PeerRouteResolver, then replies. After the handshake both sides exchange
// sealed session messages in both directions; each receives FROM a relay (never
// directly from the peer). (Resolving A to B by NAME is the name service,
// step 8e-1 / wired into ctl in 8e-2b; here A uses B's node_id directly to keep
// the test on the onion-session mechanism.) Run: ./test_onion_session
//
// TSAN note: every crypto op that initialises an OpenSSL cache (the warm-up
// build+peel, the keygens) runs on the main thread BEFORE the relay / connection
// threads are created, so those threads only read the write-once caches. The
// peer route resolver runs on B's connection thread but only reads those caches.
#include "common/test_util.h"
#include "onion/onion_connection.h"
#include "onion/onion_descriptor.h"
#include "onion/onion_relay.h"
#include "protocol/handshake.h"
#include "protocol/session.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <optional>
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

// An empty in-memory transport: the DHT is the local store only.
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

// Initialise every onion crypto path on the main thread before any relay /
// connection thread is created: build one onion packet and peel it back. This
// exercises the layer-key derivation (ECDH + kdf) and the AEAD seal/open, so
// the threads' concurrent crypto is read-only (TSAN).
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

// B's route resolver: discover A's onion route from A's handshake init (the
// first datagram B receives). ikpub -> node_id -> A's onion descriptor -> intro
// point; the chain is the single relay hop.
onion::PeerRouteResolver make_b_resolver(dht::DhtNode* dht_node, const onion::OnionHop& h1_hop, uint64_t now)
{
    return [dht_node, h1_hop, now](std::span<const uint8_t> payload) -> std::optional<onion::OnionPeerRoute>
    {
        protocol::HandshakeInitMsg init;
        if (!protocol::parse_init(payload, init))
            return std::nullopt; // not a handshake init
        const dht::NodeId     a_id  = dht::node_id_from_public_key(init.ikpub);
        const crypto::KeyPair a_pub = crypto::KeyPair::public_from_raw(init.ikpub);
        const auto            desc  = onion::lookup_onion_descriptor(*dht_node, a_id, a_pub, now);
        if (!desc)
            return std::nullopt; // A published no descriptor
        onion::OnionPeerRoute route;
        route.onion_addr = desc->onion_addr;
        route.hops       = { h1_hop };
        return route;
    };
}

// Seal `text` on `from_session`, send it over `from`, receive on `to` and check
// `to_session` opens it back to `text`.
void exchange_message(onion::OnionConnection&     from,
                      protocol::Session&          from_session,
                      onion::OnionConnection&     to,
                      protocol::Session&          to_session,
                      const std::vector<uint8_t>& text)
{
    from.send(from_session.seal(
            protocol::MessageType::kMsgText, 0, std::span<const uint8_t>(text.data(), text.size())));
    std::vector<uint8_t> got;
    ASSERT_TRUE(to.recv(got, 5000));
    protocol::MessageType type = protocol::MessageType::kMsgText;
    EXPECT_EQ(to_session.open(got, type), text);
}

} // namespace

TEST(OnionSession, BidirectionalWithDynamicDiscovery)
{
    warm_up_crypto();

    const uint64_t             now  = 5'000'000;
    const crypto::KeyPair      a    = crypto::KeyPair::generate();
    const crypto::KeyPair      b    = crypto::KeyPair::generate();
    const std::vector<uint8_t> a_fp = a.fingerprint();
    const std::vector<uint8_t> b_fp = b.fingerprint();

    // One stateless relay hop, used for both directions.
    const crypto::KeyPair h1      = crypto::KeyPair::generate();
    const dht::NodeId     h1_id   = dht::node_id_from_public_key(h1);
    const std::uint16_t   h1_port = reserve_udp_port();
    onion::OnionHopServer relay1("127.0.0.1", h1_port, h1, h1_id);
    const onion::OnionHop h1_hop{
        h1_id, h1.pub_raw(), dht::Endpoint{ "127.0.0.1", h1_port }, "198.51.100.1"
    };

    // The DHT (local store): holds B's and A's onion descriptors.
    dht::DhtNode dht_node = make_dht(now);

    // B's PASSIVE connection: it does not know A; the resolver discovers A's
    // route from A's handshake init (the first datagram B receives).
    onion::OnionConnection conn_b("127.0.0.1", 0, make_b_resolver(&dht_node, h1_hop, now));
    const std::uint16_t    b_port = conn_b.local_port();

    // B publishes its onion descriptor (intro = its connection socket).
    onion::OnionDescriptor b_desc;
    b_desc.onion_addr    = dht::Endpoint{ "127.0.0.1", b_port };
    b_desc.advertised_ip = "198.51.100.2";
    dht_node.store(onion::make_onion_descriptor_record(b, b_desc, now));

    // A resolves B's onion descriptor (by node_id) -> B's intro point.
    const dht::NodeId b_id       = dht::node_id_from_public_key(b);
    const auto        b_desc_opt = onion::lookup_onion_descriptor(
            dht_node, b_id, crypto::KeyPair::public_from_raw(b.pub_raw()), now);
    ASSERT_TRUE(b_desc_opt.has_value());

    // A's ACTIVE connection: the known route to B.
    onion::OnionConnection conn_a(
            "127.0.0.1", 0, std::vector<onion::OnionHop>{ h1_hop }, b_desc_opt->onion_addr);
    const std::uint16_t a_port = conn_a.local_port();

    // A publishes its onion descriptor (intro = its connection socket) -- B's
    // resolver needs it to discover A.
    onion::OnionDescriptor a_desc;
    a_desc.onion_addr    = dht::Endpoint{ "127.0.0.1", a_port };
    a_desc.advertised_ip = "198.51.100.1";
    dht_node.store(onion::make_onion_descriptor_record(a, a_desc, now));

    // Handshake: A initiates, sending the init over the onion connection.
    const crypto::KeyPair            epk_a = crypto::KeyPair::generate();
    const crypto::KeyPair            epk_b = crypto::KeyPair::generate();
    const protocol::HandshakeInitMsg init  = protocol::create_hs_init(a, epk_a);
    conn_a.send(protocol::serialize_init(init));

    // B receives the init (its resolver discovers A inside the connection) and
    // responds.
    std::vector<uint8_t> got_init;
    ASSERT_TRUE(conn_b.recv(got_init, 5000));
    protocol::HandshakeInitMsg init_parsed;
    ASSERT_TRUE(protocol::parse_init(got_init, init_parsed));
    protocol::HandshakeRespMsg resp;
    const protocol::SessionKeys keys_b = protocol::responder_finish(init_parsed, b, epk_b, resp, &a_fp);
    conn_b.send(protocol::serialize_resp(resp));

    // A receives the response and completes the handshake.
    std::vector<uint8_t> got_resp;
    ASSERT_TRUE(conn_a.recv(got_resp, 5000));
    protocol::HandshakeRespMsg resp_parsed;
    ASSERT_TRUE(protocol::parse_resp(got_resp, resp_parsed));
    const protocol::SessionKeys keys_a = protocol::initiator_finish(init, resp_parsed, a, epk_a, &b_fp);

    // The session (end-to-end; the relay and B's discovery never see it).
    protocol::Session session_a(keys_a, a_fp, b_fp);
    protocol::Session session_b(keys_b, b_fp, a_fp);

    // A -> B, then B -> A: sealed messages, each received FROM a relay.
    exchange_message(conn_a, session_a, conn_b, session_b, bytes("A-to-B"));
    exchange_message(conn_b, session_b, conn_a, session_a, bytes("B-to-A"));

    // The relay forwarded the messages (init, resp, msg1, msg2 -- plus acks).
    ASSERT_TRUE(wait_for([&] { return relay1.forwarded() >= 4; }));
}