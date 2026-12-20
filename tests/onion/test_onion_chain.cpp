// Integration tests for the onion chain construction (build_onion_packet /
// select_onion_hops), GoogleTest. Builds a real multi-hop packet and peels it
// hop by hop: each hop sees only the next hop, the final destination recovers
// the payload. Run: ./test_onion_chain
#include "common/test_util.h"
#include "onion/onion_chain.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <stdexcept>
#include <string>
#include <vector>

namespace crypto = p33r0x::crypto;
namespace dht    = p33r0x::dht;
namespace onion  = p33r0x::onion;
using testutil::bytes;

namespace
{

// A test hop: the public descriptor (for the builder) + the private key (for
// the test to peel at that hop).
struct TestHop
{
    onion::OnionHop hop;
    crypto::KeyPair priv;
};

TestHop make_hop(const std::string& ip, uint16_t port)
{
    TestHop t;
    t.priv              = crypto::KeyPair::generate();
    t.hop.node_id       = dht::node_id_from_public_key(t.priv);
    t.hop.pub           = t.priv.pub_raw();
    t.hop.onion_addr    = dht::Endpoint{ ip, port };
    t.hop.advertised_ip = ip;
    return t;
}

} // namespace

TEST(OnionChain, SingleHopRoundTrip)
{
    const TestHop              h1 = make_hop("10.0.0.1", 4205);
    const dht::Endpoint        final_dest{ "10.0.0.3", 4206 };
    const std::vector<uint8_t> payload = bytes("session-envelope-fragment");

    const std::vector<onion::OnionHop> hops{ h1.hop };
    const auto packet = onion::build_onion_packet(hops, payload, final_dest);
    EXPECT_EQ(packet.size(), onion::kPacketSize);

    dht::Endpoint        next;
    std::vector<uint8_t> inner;
    ASSERT_TRUE(onion::peel(h1.priv, h1.hop.node_id, packet, next, inner));
    EXPECT_EQ(next.host, "10.0.0.3");
    EXPECT_EQ(next.port, 4206);
    EXPECT_EQ(std::vector<uint8_t>(inner.begin(), inner.begin() + payload.size()), payload);
}

TEST(OnionChain, TwoHopsEachSeesOnlyNextHop)
{
    const TestHop              h1 = make_hop("10.0.0.1", 4205);
    const TestHop              h2 = make_hop("10.0.0.2", 4205);
    const dht::Endpoint        final_dest{ "10.0.0.3", 4206 };
    const std::vector<uint8_t> payload = bytes("session-envelope-fragment-payload");

    const std::vector<onion::OnionHop> hops{ h1.hop, h2.hop };
    const auto packet = onion::build_onion_packet(hops, payload, final_dest);
    EXPECT_EQ(packet.size(), onion::kPacketSize);

    // H1 peels: the next hop is H2, the payload is NOT visible to it.
    dht::Endpoint        next1;
    std::vector<uint8_t> inner1;
    ASSERT_TRUE(onion::peel(h1.priv, h1.hop.node_id, packet, next1, inner1));
    EXPECT_EQ(next1.host, "10.0.0.2");
    EXPECT_EQ(inner1.size(), onion::kPacketSize);
    EXPECT_EQ(std::search(inner1.begin(), inner1.end(), payload.begin(), payload.end()), inner1.end());

    // H2 peels: the next hop is final_dest, the payload is at the front.
    dht::Endpoint        next2;
    std::vector<uint8_t> inner2;
    ASSERT_TRUE(onion::peel(h2.priv, h2.hop.node_id, inner1, next2, inner2));
    EXPECT_EQ(next2.host, "10.0.0.3");
    EXPECT_EQ(next2.port, 4206);
    EXPECT_EQ(std::vector<uint8_t>(inner2.begin(), inner2.begin() + payload.size()), payload);
}

TEST(OnionChain, ThreeHopsRoundTrip)
{
    const TestHop              h1 = make_hop("10.0.0.1", 4205);
    const TestHop              h2 = make_hop("10.0.1.2", 4205);
    const TestHop              h3 = make_hop("10.0.2.3", 4205);
    const dht::Endpoint        final_dest{ "10.0.3.4", 4206 };
    const std::vector<uint8_t> payload = bytes("a-payload-for-a-three-hop-chain");

    const std::vector<onion::OnionHop> hops{ h1.hop, h2.hop, h3.hop };
    const auto packet = onion::build_onion_packet(hops, payload, final_dest);
    ASSERT_EQ(packet.size(), onion::kPacketSize);

    // Peel H1 -> H2 -> H3, each seeing only the next hop; H3 sees final_dest.
    dht::Endpoint        next;
    std::vector<uint8_t> cur(packet);
    ASSERT_TRUE(onion::peel(h1.priv, h1.hop.node_id, cur, next, cur));
    EXPECT_EQ(next.host, "10.0.1.2");
    ASSERT_TRUE(onion::peel(h2.priv, h2.hop.node_id, cur, next, cur));
    EXPECT_EQ(next.host, "10.0.2.3");
    ASSERT_TRUE(onion::peel(h3.priv, h3.hop.node_id, cur, next, cur));
    EXPECT_EQ(next.host, "10.0.3.4");
    EXPECT_EQ(std::vector<uint8_t>(cur.begin(), cur.begin() + payload.size()), payload);
}

TEST(OnionChain, PayloadTooLargeThrows)
{
    const TestHop                      h1 = make_hop("10.0.0.1", 4205);
    const dht::Endpoint                final_dest{ "10.0.0.3", 4206 };
    const std::vector<uint8_t>         huge(onion::kPacketSize + 100, 0xab);
    const std::vector<onion::OnionHop> hops{ h1.hop };
    EXPECT_THROW(onion::build_onion_packet(hops, huge, final_dest), std::invalid_argument);
}

TEST(OnionChain, NoHopsThrows)
{
    const dht::Endpoint                final_dest{ "10.0.0.3", 4206 };
    const std::vector<uint8_t>         payload = bytes("x");
    const std::vector<onion::OnionHop> hops; // empty
    EXPECT_THROW(onion::build_onion_packet(hops, payload, final_dest), std::invalid_argument);
}

TEST(OnionChain, SelectHopsAre24Diverse)
{
    // Two candidates share 10.0.0.0/24; two more are in distinct /24s.
    std::vector<onion::OnionHop> cands;
    for (const std::string ip : { "10.0.0.5", "10.0.0.9", "10.0.1.7", "10.0.2.3" })
    {
        onion::OnionHop h;
        h.advertised_ip = ip;
        cands.push_back(h);
    }
    // n=2: the first distinct /24 (10.0.0.5), then the next distinct one (10.0.1.7).
    const auto sel = onion::select_onion_hops(cands, 2);
    ASSERT_EQ(sel.size(), 2u);
    EXPECT_EQ(sel[0].advertised_ip, "10.0.0.5");
    EXPECT_EQ(sel[1].advertised_ip, "10.0.1.7");

    // n=4 with only 3 distinct /24s: best effort fills up with the duplicate.
    const auto all = onion::select_onion_hops(cands, 4);
    EXPECT_EQ(all.size(), 4u);
}