// Integration tests for the onion packet framing (peel / wrap_layer), GoogleTest.
// Exercises the wire layer layout, the relay peel, the re-pad to the fixed size
// and the "a hop sees only the next hop" property. Run: ./test_onion_packet
#include "common/test_util.h"
#include "onion/onion_packet.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <string>
#include <vector>

namespace crypto   = p33r0x::crypto;
namespace dht      = p33r0x::dht;
namespace onion    = p33r0x::onion;
namespace protocol = p33r0x::protocol;
using testutil::bytes;

namespace
{

// The outermost layer's block fills the packet: 1232 - header(148) - tag(32).
constexpr std::size_t kOuterBlockLen =
        onion::kPacketSize - onion::kLayerHeaderSize - protocol::kTagSize; // 1052

// A relay identity: a long-term key + its node_id.
struct Relay
{
    crypto::KeyPair key = crypto::KeyPair::generate();
    dht::NodeId     id  = dht::node_id_from_public_key(key);
};

} // namespace

TEST(OnionPacket, CircuitSaltIsFixedAndSized)
{
    const auto& s1 = onion::circuit_salt();
    const auto& s2 = onion::circuit_salt();
    EXPECT_EQ(s1.size(), onion::kCircuitSaltSize);
    EXPECT_EQ(s1, s2); // a fixed protocol salt
}

TEST(OnionPacket, SingleLayerRoundTrip)
{
    const Relay                target;
    const dht::Endpoint        next_hop{ "10.0.0.2", 4203 };
    const std::vector<uint8_t> payload = bytes("session-envelope-fragment");

    const auto layer = onion::wrap_layer(1, target.key, target.id, next_hop, payload, kOuterBlockLen);
    EXPECT_EQ(layer.size(), onion::kPacketSize);

    dht::Endpoint        out_hop;
    std::vector<uint8_t> inner;
    ASSERT_TRUE(onion::peel(target.key, target.id, layer, out_hop, inner));
    EXPECT_EQ(inner.size(), onion::kPacketSize); // re-padded to the fixed size
    EXPECT_EQ(out_hop.host, "10.0.0.2");
    EXPECT_EQ(out_hop.port, 4203);
    // The payload is recovered at the front of the peeled inner.
    EXPECT_EQ(std::vector<uint8_t>(inner.begin(), inner.begin() + payload.size()), payload);
}

TEST(OnionPacket, WrongRelayCannotPeel)
{
    const Relay                target;
    const Relay                intruder; // a different relay
    const dht::Endpoint        next_hop{ "10.0.0.2", 4203 };
    const std::vector<uint8_t> payload = bytes("the-payload");

    const auto layer = onion::wrap_layer(1, target.key, target.id, next_hop, payload, kOuterBlockLen);
    dht::Endpoint        out_hop;
    std::vector<uint8_t> inner;
    // The intruder's private key gives a wrong ECDH -> a wrong K -> tag mismatch.
    EXPECT_FALSE(onion::peel(intruder.key, intruder.id, layer, out_hop, inner));
}

TEST(OnionPacket, TamperedPacketIsRejected)
{
    const Relay                target;
    const dht::Endpoint        next_hop{ "10.0.0.2", 4203 };
    const std::vector<uint8_t> payload = bytes("the-payload");
    auto layer = onion::wrap_layer(1, target.key, target.id, next_hop, payload, kOuterBlockLen);

    // Tamper with a ciphertext byte (in the sealed region) -> the tag fails.
    layer[onion::kLayerHeaderSize + 10] ^= 0x01;
    dht::Endpoint        out_hop;
    std::vector<uint8_t> inner;
    EXPECT_FALSE(onion::peel(target.key, target.id, layer, out_hop, inner));
}

TEST(OnionPacket, MalformedPacketIsRejected)
{
    const Relay          target;
    std::vector<uint8_t> short_packet(10, 0); // far too short
    dht::Endpoint        out_hop;
    std::vector<uint8_t> inner;
    EXPECT_FALSE(onion::peel(target.key, target.id, short_packet, out_hop, inner));
}

TEST(OnionPacket, TwoHopsEachSeesOnlyNextHop)
{
    const Relay                h1;
    const Relay                h2;
    const dht::Endpoint        h2_ep{ "10.0.0.2", 4203 };
    const dht::Endpoint        intro_ep{ "10.0.0.3", 4204 };
    const std::vector<uint8_t> payload = bytes("session-envelope-fragment");

    // layer_2 (for H2): next_hop = intro, inner = payload.
    const std::size_t block2 = 200;
    const auto        layer2 = onion::wrap_layer(2, h2.key, h2.id, intro_ep, payload, block2);
    // layer_1 (for H1): next_hop = H2, inner = layer_2 (the cumulative wrap).
    const auto layer1 = onion::wrap_layer(1, h1.key, h1.id, h2_ep, layer2, kOuterBlockLen);
    ASSERT_EQ(layer1.size(), onion::kPacketSize);

    // H1 peels: it sees next_hop = H2, but NOT the payload (inside layer_2).
    dht::Endpoint        h1_next;
    std::vector<uint8_t> h1_inner;
    ASSERT_TRUE(onion::peel(h1.key, h1.id, layer1, h1_next, h1_inner));
    EXPECT_EQ(h1_inner.size(), onion::kPacketSize);
    EXPECT_EQ(h1_next.host, "10.0.0.2");
    EXPECT_EQ(h1_next.port, 4203);
    EXPECT_EQ(std::search(h1_inner.begin(), h1_inner.end(), payload.begin(), payload.end()),
              h1_inner.end()); // H1 does not see the payload

    // H2 peels H1's output: it sees next_hop = intro, and the payload at the front.
    dht::Endpoint        h2_next;
    std::vector<uint8_t> h2_inner;
    ASSERT_TRUE(onion::peel(h2.key, h2.id, h1_inner, h2_next, h2_inner));
    EXPECT_EQ(h2_inner.size(), onion::kPacketSize);
    EXPECT_EQ(h2_next.host, "10.0.0.3");
    EXPECT_EQ(h2_next.port, 4204);
    EXPECT_EQ(std::vector<uint8_t>(h2_inner.begin(), h2_inner.begin() + payload.size()), payload);
}