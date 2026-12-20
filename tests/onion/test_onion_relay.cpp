// Integration tests for the onion-hop relay server (OnionHopServer), GoogleTest.
// Real UDP servers on loopback: a built onion packet is sent to a relay, which
// peels its layer and forwards the inner to the next hop. Covers end-to-end
// forwarding, the "a relay does not see the payload" property, and the silent
// drops (wrong size / a packet built for another relay). Run: ./test_onion_relay
//
// TSAN note: the packet is built on the main thread BEFORE the relay servers
// (threads) are created, so the OpenSSL provider cache the relays later read
// (kuz_ctr -> EVP_CIPHER_fetch) is ordered after the build by thread creation —
// TSAN-clean. The relay-to-relay forwarding is socket-ordered (invisible to
// TSAN), but both relays only READ the cache the build populated, so there is
// no write-read race between them. In production kuz_ctr runs only in the
// single onion thread, so this ordering is a test concern only.
#include "common/test_util.h"
#include "onion/onion_chain.h"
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

// Wait until pred() holds or the timeout passes; returns whether it held.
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

// Reserve a free loopback UDP port: bind an ephemeral socket, note its port,
// close it. A relay then binds that port. The tiny TOCTOU window (the port
// taken in between) is acceptable for loopback tests.
std::uint16_t reserve_udp_port()
{
    const net::UdpSocket tmp = net::UdpSocket::bind("127.0.0.1", 0);
    return tmp.local_port();
}

} // namespace

TEST(OnionRelay, ForwardsThroughTwoRelaysToEndToEnd)
{
    const crypto::KeyPair k1      = crypto::KeyPair::generate();
    const crypto::KeyPair k2      = crypto::KeyPair::generate();
    const dht::NodeId     id1     = dht::node_id_from_public_key(k1);
    const dht::NodeId     id2     = dht::node_id_from_public_key(k2);
    const std::uint16_t   r1_port = reserve_udp_port();
    const std::uint16_t   r2_port = reserve_udp_port();
    const net::UdpSocket  sink    = net::UdpSocket::bind("127.0.0.1", 0);
    sink.set_timeouts(0, 3000);

    // Build the packet first (all main-thread crypto), before the relay threads
    // exist — see the TSAN note at the top of the file.
    const std::vector<onion::OnionHop> hops{
        { id1, k1.pub_raw(), dht::Endpoint{ "127.0.0.1", r1_port }, "127.0.0.1" },
        { id2, k2.pub_raw(), dht::Endpoint{ "127.0.0.1", r2_port }, "127.0.0.1" },
    };
    const dht::Endpoint        final_dest{ "127.0.0.1", sink.local_port() };
    const std::vector<uint8_t> payload = bytes("e2e-session-envelope-blob");
    const auto                 packet  = onion::build_onion_packet(hops, payload, final_dest);
    ASSERT_EQ(packet.size(), onion::kPacketSize);

    // Now start the relays on the reserved ports.
    onion::OnionHopServer r1("127.0.0.1", r1_port, k1, id1);
    onion::OnionHopServer r2("127.0.0.1", r2_port, k2, id2);

    const net::UdpSocket sender = net::UdpSocket::bind("127.0.0.1", 0);
    sender.send_to("127.0.0.1", r1.port(), packet);

    // The sink (the final destination) receives the payload at the front.
    std::vector<uint8_t> inner;
    std::string          host;
    std::uint16_t        port = 0;
    ASSERT_TRUE(sink.recv_from(inner, host, port));
    EXPECT_EQ(inner.size(), onion::kPacketSize);
    EXPECT_EQ(std::vector<uint8_t>(inner.begin(), inner.begin() + payload.size()), payload);
    ASSERT_TRUE(wait_for([&] { return r1.forwarded() >= 1 && r2.forwarded() >= 1; }));
    EXPECT_EQ(r1.received(), 1u);
}

TEST(OnionRelay, MiddleRelayForwardsWithoutSeeingPayload)
{
    // R1 is a middle relay; the payload sits inside R2's (encrypted) layer.
    // R1 forwards the inner to its next hop — here a sink standing in for R2 —
    // so we can check the payload's plaintext is NOT in what R1 forwards.
    const crypto::KeyPair k1      = crypto::KeyPair::generate();
    const crypto::KeyPair k2      = crypto::KeyPair::generate(); // R2's key (no real R2)
    const dht::NodeId     id1     = dht::node_id_from_public_key(k1);
    const dht::NodeId     id2     = dht::node_id_from_public_key(k2);
    const std::uint16_t   r1_port = reserve_udp_port();
    const net::UdpSocket  sink    = net::UdpSocket::bind("127.0.0.1", 0); // stands in for R2
    sink.set_timeouts(0, 3000);

    const std::vector<onion::OnionHop> hops{
        { id1, k1.pub_raw(), dht::Endpoint{ "127.0.0.1", r1_port }, "127.0.0.1" },
        { id2, k2.pub_raw(), dht::Endpoint{ "127.0.0.1", sink.local_port() }, "127.0.0.1" },
    };
    const dht::Endpoint        final_dest{ "127.0.0.1", sink.local_port() };
    const std::vector<uint8_t> payload = bytes("SECRET-e2e-payload-not-for-relays");
    const auto                 packet  = onion::build_onion_packet(hops, payload, final_dest);

    onion::OnionHopServer r1("127.0.0.1", r1_port, k1, id1);
    const net::UdpSocket  sender = net::UdpSocket::bind("127.0.0.1", 0);
    sender.send_to("127.0.0.1", r1.port(), packet);

    std::vector<uint8_t> inner;
    std::string          host;
    std::uint16_t        port = 0;
    ASSERT_TRUE(sink.recv_from(inner, host, port));
    // What R1 forwarded is R2's layer (the payload inside it, encrypted): the
    // plaintext bytes are absent (ONION §9 — "a relay does not see plaintext").
    EXPECT_EQ(std::search(inner.begin(), inner.end(), payload.begin(), payload.end()), inner.end());
    ASSERT_TRUE(wait_for([&] { return r1.forwarded() >= 1; }));
}

TEST(OnionRelay, DropsWrongSizeDatagram)
{
    const crypto::KeyPair k1 = crypto::KeyPair::generate();
    onion::OnionHopServer r1("127.0.0.1", 0, k1, dht::node_id_from_public_key(k1));

    const net::UdpSocket       sender = net::UdpSocket::bind("127.0.0.1", 0);
    const std::vector<uint8_t> garbage(10, 0xab); // not kPacketSize
    sender.send_to("127.0.0.1", r1.port(), garbage);

    ASSERT_TRUE(wait_for([&] { return r1.dropped() >= 1; }));
    EXPECT_EQ(r1.received(), 1u);
    EXPECT_EQ(r1.forwarded(), 0u);
}

TEST(OnionRelay, DropsPacketBuiltForAnotherRelay)
{
    const crypto::KeyPair kx     = crypto::KeyPair::generate(); // the packet is for X
    const crypto::KeyPair kr     = crypto::KeyPair::generate(); // but R receives it
    const std::uint16_t   r_port = reserve_udp_port();

    // Build for X (kx), then start R (kr) on the reserved port.
    const std::vector<onion::OnionHop> hops{
        { dht::node_id_from_public_key(kx),
          kx.pub_raw(),
          dht::Endpoint{ "127.0.0.1", r_port },
          "127.0.0.1" },
    };
    const dht::Endpoint        final_dest{ "127.0.0.1", 9999 };
    const std::vector<uint8_t> payload = bytes("payload");
    const auto                 packet  = onion::build_onion_packet(hops, payload, final_dest);

    onion::OnionHopServer r("127.0.0.1", r_port, kr, dht::node_id_from_public_key(kr));
    const net::UdpSocket  sender = net::UdpSocket::bind("127.0.0.1", 0);
    sender.send_to("127.0.0.1", r.port(), packet);

    // R cannot peel a packet built for X's key/node_id -> a silent drop.
    ASSERT_TRUE(wait_for([&] { return r.dropped() >= 1; }));
    EXPECT_EQ(r.forwarded(), 0u);
}