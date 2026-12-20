// Unit tests for the onion routing crypto core (layer key derivation, nonce),
// GoogleTest. The shuffle / AEAD / peel tests come with the later steps.
// Run: ./test_onion_crypto
#include "common/test_util.h"
#include "onion/onion_crypto.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <set>
#include <utility>
#include <vector>

namespace crypto   = p33r0x::crypto;
namespace dht      = p33r0x::dht;
namespace onion    = p33r0x::onion;
namespace protocol = p33r0x::protocol;
using testutil::bytes;

namespace
{

// A fixed 32-byte circuit salt for the tests.
std::vector<uint8_t> test_salt()
{ return std::vector<uint8_t>(onion::kCircuitSaltSize, 0xab); }

// Random layer keys for the shuffle tests.
onion::LayerKeys make_test_keys()
{
    onion::LayerKeys           keys;
    const std::vector<uint8_t> r = crypto::random_bytes(96);
    for (std::size_t i = 0; i < 32; ++i)
        keys.K[i] = r[i];
    for (std::size_t i = 0; i < 32; ++i)
        keys.MAC[i] = r[32 + i];
    for (std::size_t i = 0; i < 32; ++i)
        keys.shift[i] = r[64 + i];
    return keys;
}

// A single onion layer built by A for the target hop B, on the wire:
// header(eph_pub||ver||nonce) || ct_tag. The test re-derives B's keys from
// the wire and peels it; a third party must not be able to.
struct BuiltLayer
{
    std::vector<uint8_t> wire;      // header || ct_tag
    std::vector<uint8_t> pt;        // the original layer plaintext
    crypto::KeyPair      b;         // the target hop's long-term key
    std::vector<uint8_t> eph_a_pub; // the layer's ephemeral public key
    std::vector<uint8_t> salt;      // the circuit salt
};

BuiltLayer build_layer()
{
    BuiltLayer            L;
    const crypto::KeyPair eph_a = crypto::KeyPair::generate();
    L.b                         = crypto::KeyPair::generate();
    const dht::NodeId b_id      = dht::node_id_from_public_key(L.b);
    L.salt                      = test_salt();
    L.eph_a_pub                 = eph_a.pub_raw();
    L.pt                        = bytes("relay-data-and-inner-payload");
    const auto           nonce  = onion::random_nonce();
    std::vector<uint8_t> header;
    header.insert(header.end(), L.eph_a_pub.begin(), L.eph_a_pub.end());
    header.push_back(onion::kLayerVersion);
    header.insert(header.end(), nonce.begin(), nonce.end());
    const std::span<const uint8_t> aad(header.data(), header.size());
    const auto keys_a = onion::derive_layer_keys(eph_a, L.b, 1, b_id, L.eph_a_pub, L.salt);
    const auto ct_tag = onion::seal_layer(keys_a, nonce, aad, L.pt);
    L.wire            = std::move(header);
    L.wire.insert(L.wire.end(), ct_tag.begin(), ct_tag.end());
    return L;
}

// The wire layer's clear parts: the nonce, the aad (the whole header) and the
// sealed ct||tag. Spans point into the wire bytes.
struct ParsedLayer
{
    std::span<const uint8_t> nonce;
    std::span<const uint8_t> aad;
    std::span<const uint8_t> ct_tag;
};

ParsedLayer parse_layer(std::span<const uint8_t> wire)
{
    return ParsedLayer{ wire.subspan(protocol::kPublicKeySize + 1, protocol::kNonceSize),
                        wire.first(onion::kLayerHeaderSize),
                        wire.subspan(onion::kLayerHeaderSize) };
}

// The target hop B's layer keys, re-derived from the wire parts as B does it.
onion::LayerKeys target_hop_keys(const BuiltLayer& L)
{
    const auto eph_a_public = crypto::KeyPair::public_from_raw(L.eph_a_pub);
    const auto b_id         = dht::node_id_from_public_key(L.b);
    return onion::derive_layer_keys(L.b, eph_a_public, 1, b_id, L.eph_a_pub, L.salt);
}

} // namespace

TEST(OnionCrypto, RandomNonceIsSizedAndVaries)
{
    const auto n1 = onion::random_nonce();
    const auto n2 = onion::random_nonce();
    EXPECT_EQ(n1.size(), protocol::kNonceSize);
    EXPECT_EQ(n2.size(), protocol::kNonceSize);
    EXPECT_NE(n1, n2); // random per call
}

TEST(OnionCrypto, DeriveLayerKeysIsEcdhSymmetric)
{
    // A builds a layer to B: A's ephemeral pair, B's long-term key.
    const crypto::KeyPair eph_a     = crypto::KeyPair::generate();
    const crypto::KeyPair b         = crypto::KeyPair::generate();
    const dht::NodeId     b_id      = dht::node_id_from_public_key(b);
    const auto            salt      = test_salt();
    const auto            eph_a_pub = eph_a.pub_raw();

    // Builder side: local = eph_a (private), peer = pub(B).
    const auto keys_a = onion::derive_layer_keys(eph_a, b, 1, b_id, eph_a_pub, salt);

    // Peeler side: local = priv(B), peer = eph_a_pub (public-only). ECDH is
    // symmetric and the info is identical, so both sides derive the same keys.
    const crypto::KeyPair eph_a_public = crypto::KeyPair::public_from_raw(eph_a_pub);
    const auto keys_b = onion::derive_layer_keys(b, eph_a_public, 1, b_id, eph_a_pub, salt);

    EXPECT_EQ(keys_a.K, keys_b.K);
    EXPECT_EQ(keys_a.MAC, keys_b.MAC);
    EXPECT_EQ(keys_a.shift, keys_b.shift);
}

TEST(OnionCrypto, DeriveLayerKeysIsDomainSeparated)
{
    const crypto::KeyPair eph  = crypto::KeyPair::generate();
    const crypto::KeyPair peer = crypto::KeyPair::generate();
    const dht::NodeId     id   = dht::node_id_from_public_key(peer);
    const auto            salt = test_salt();
    const auto            pub  = eph.pub_raw();

    const auto base = onion::derive_layer_keys(eph, peer, 1, id, pub, salt);

    // A different hop index derives different keys.
    const auto diff_index = onion::derive_layer_keys(eph, peer, 2, id, pub, salt);
    EXPECT_NE(base.K, diff_index.K);
    EXPECT_NE(base.shift, diff_index.shift);

    // A different circuit salt derives different keys.
    const std::vector<uint8_t> salt2(32, 0xcd);
    const auto                 diff_salt = onion::derive_layer_keys(eph, peer, 1, id, pub, salt2);
    EXPECT_NE(base.K, diff_salt.K);

    // A different target node_id derives different keys.
    const dht::NodeId id2     = dht::NodeId::from_data(bytes("other-node"));
    const auto        diff_id = onion::derive_layer_keys(eph, peer, 1, id2, pub, salt);
    EXPECT_NE(base.K, diff_id.K);
}

TEST(OnionCrypto, DeriveLayerKeysRejectsBadSizes)
{
    const crypto::KeyPair eph  = crypto::KeyPair::generate();
    const crypto::KeyPair peer = crypto::KeyPair::generate();
    const dht::NodeId     id   = dht::node_id_from_public_key(peer);
    const auto            salt = test_salt();
    const auto            pub  = eph.pub_raw();

    // eph_pub must be 128 bytes.
    EXPECT_THROW(onion::derive_layer_keys(eph, peer, 1, id, std::vector<uint8_t>(10), salt),
                 crypto::CryptoError);
    // circuit_salt must be 32 bytes.
    EXPECT_THROW(onion::derive_layer_keys(eph, peer, 1, id, pub, std::vector<uint8_t>(10)),
                 crypto::CryptoError);
}

TEST(OnionCrypto, ShuffleIsInvertible)
{
    for (int trial = 0; trial < 20; ++trial)
    {
        const onion::LayerKeys keys = make_test_keys();
        std::vector<uint8_t>   block(64);
        for (std::size_t i = 0; i < block.size(); ++i)
            block[i] = static_cast<uint8_t>((i * 7) + trial);
        const std::vector<uint8_t> orig = block;
        onion::shuffle(block, keys);
        onion::unshuffle(block, keys);
        EXPECT_EQ(block, orig); // unshuffle(shuffle(x)) == x
    }
}

TEST(OnionCrypto, ShufflePreservesSizeAndByteMultiset)
{
    const onion::LayerKeys keys = make_test_keys();
    std::vector<uint8_t>   block(100);
    for (std::size_t i = 0; i < block.size(); ++i)
        block[i] = static_cast<uint8_t>(i % 251);
    std::vector<uint8_t> orig = block;
    onion::shuffle(block, keys);
    EXPECT_EQ(block.size(), orig.size());
    std::sort(block.begin(), block.end());
    std::sort(orig.begin(), orig.end());
    EXPECT_EQ(block, orig); // a bijection on positions: the same bytes
}

TEST(OnionCrypto, ShufflePermutesAndDependsOnKey)
{
    const auto           keys1 = make_test_keys();
    const auto           keys2 = make_test_keys();
    std::vector<uint8_t> block(64);
    for (std::size_t i = 0; i < block.size(); ++i)
        block[i] = static_cast<uint8_t>(i);
    auto b1 = block;
    auto b2 = block;
    onion::shuffle(b1, keys1);
    onion::shuffle(b2, keys2);
    EXPECT_NE(b1, block); // the permutation actually moves bytes
    EXPECT_NE(b1, b2);    // different keys -> different permutation
}

TEST(OnionCrypto, ShuffleDistributionVariesWithKey)
{
    // Over many random keys the permutation varies: value 0 lands at several
    // positions (a constant/broken shuffle would always land it at one).
    constexpr std::size_t kN = 64;
    std::vector<uint8_t>  block(kN);
    for (std::size_t i = 0; i < kN; ++i)
        block[i] = static_cast<uint8_t>(i);
    std::set<std::size_t> positions;
    for (int t = 0; t < 500; ++t)
    {
        const onion::LayerKeys keys = make_test_keys();
        auto                   b    = block;
        onion::shuffle(b, keys);
        for (std::size_t i = 0; i < kN; ++i)
            if (b[i] == 0)
            {
                positions.insert(i);
                break;
            }
    }
    EXPECT_GT(positions.size(), 16u); // well spread, not constant
}

TEST(OnionCrypto, TargetHopPeelsItsOwnLayer)
{
    const auto                     L = build_layer();
    const std::span<const uint8_t> wire(L.wire.data(), L.wire.size());
    const auto                     parsed = parse_layer(wire);
    const auto                     keys_b = target_hop_keys(L);
    const auto opened = onion::open_layer(keys_b, parsed.nonce, parsed.aad, parsed.ct_tag);
    EXPECT_EQ(opened, L.pt); // B recovers the plaintext
}

TEST(OnionCrypto, WrongHopCannotPeel)
{
    const auto                     L = build_layer();
    const std::span<const uint8_t> wire(L.wire.data(), L.wire.size());
    const auto                     parsed = parse_layer(wire);
    // A third party C peels with its own private key: a wrong ECDH gives a
    // wrong K, so the AEAD tag does not match (self-authentication, ONION §5).
    const auto c            = crypto::KeyPair::generate();
    const auto eph_a_public = crypto::KeyPair::public_from_raw(L.eph_a_pub);
    const auto b_id         = dht::node_id_from_public_key(L.b);
    const auto keys_c = onion::derive_layer_keys(c, eph_a_public, 1, b_id, L.eph_a_pub, L.salt);
    EXPECT_THROW(onion::open_layer(keys_c, parsed.nonce, parsed.aad, parsed.ct_tag), crypto::CryptoError);
}

TEST(OnionCrypto, LayerTamperingIsDetected)
{
    const auto                     L = build_layer();
    const std::span<const uint8_t> wire(L.wire.data(), L.wire.size());
    const auto                     parsed = parse_layer(wire);
    const auto                     keys_b = target_hop_keys(L);
    EXPECT_NO_THROW(onion::open_layer(keys_b, parsed.nonce, parsed.aad, parsed.ct_tag));

    // A tampered ciphertext.
    std::vector<uint8_t> bad_ct(parsed.ct_tag.begin(), parsed.ct_tag.end());
    bad_ct[bad_ct.size() / 2] ^= 0x01;
    EXPECT_THROW(onion::open_layer(keys_b, parsed.nonce, parsed.aad, bad_ct), crypto::CryptoError);

    // A wrong nonce (it is covered by the MAC).
    std::vector<uint8_t> bad_nonce(parsed.nonce.begin(), parsed.nonce.end());
    bad_nonce[0] ^= 0x01;
    EXPECT_THROW(onion::open_layer(keys_b, bad_nonce, parsed.aad, parsed.ct_tag), crypto::CryptoError);

    // A tampered AAD.
    std::vector<uint8_t> bad_aad(parsed.aad.begin(), parsed.aad.end());
    bad_aad[0] ^= 0x01;
    EXPECT_THROW(onion::open_layer(keys_b, parsed.nonce, bad_aad, parsed.ct_tag), crypto::CryptoError);
}

TEST(OnionCrypto, RepadToPadsToFixedSize)
{
    std::vector<uint8_t> inner{ 1, 2, 3 };
    onion::repad_to(inner, onion::kPacketSize);
    EXPECT_EQ(inner.size(), onion::kPacketSize);
    // The original content is preserved at the front.
    EXPECT_EQ(inner[0], 1);
    EXPECT_EQ(inner[1], 2);
    EXPECT_EQ(inner[2], 3);
    // The appended padding is zeros.
    EXPECT_TRUE(std::all_of(inner.begin() + 3, inner.end(), [](uint8_t b) { return b == 0; }));
}

TEST(OnionCrypto, RepadToNeverTruncatesAndIsIdempotent)
{
    std::vector<uint8_t> inner(100, 7);
    onion::repad_to(inner, 50); // inner is already above total: no truncation
    EXPECT_EQ(inner.size(), 100u);
    onion::repad_to(inner, 100); // already exactly total: a no-op
    EXPECT_EQ(inner.size(), 100u);
    EXPECT_TRUE(std::all_of(inner.begin(), inner.end(), [](uint8_t b) { return b == 7; }));
}

TEST(OnionCrypto, ShuffleTestVector)
{
    // Freeze the shuffle format (ONION §7): fixed keys + fixed block -> the
    // fixed output below. Regenerating these bytes means the algorithm changed.
    onion::LayerKeys k;
    for (int i = 0; i < 32; ++i)
    {
        k.K[i]     = static_cast<uint8_t>(i);
        k.MAC[i]   = static_cast<uint8_t>(32 + i);
        k.shift[i] = static_cast<uint8_t>(64 + i);
    }
    std::vector<uint8_t> block(64);
    for (int i = 0; i < 64; ++i)
        block[i] = static_cast<uint8_t>(i);
    onion::shuffle(block, k);
    EXPECT_EQ(testutil::hex(block),
              "1b3815330b11161c3b39020a03040c213a072b2c35010f36132a09341d1a2306311e27280822193d"
              "2d103f121814290d170e263c32373e2f3024002e201f0525");
    // And it inverts back to the original block.
    onion::unshuffle(block, k);
    for (int i = 0; i < 64; ++i)
        EXPECT_EQ(block[i], static_cast<uint8_t>(i));
}

TEST(OnionCrypto, SealLayerTestVector)
{
    // Freeze the seal composition (shuffle + AEAD): fixed inputs -> the fixed
    // ct||tag below; it also opens back to the plaintext.
    onion::LayerKeys k;
    for (int i = 0; i < 32; ++i)
    {
        k.K[i]     = static_cast<uint8_t>(i);
        k.MAC[i]   = static_cast<uint8_t>(32 + i);
        k.shift[i] = static_cast<uint8_t>(64 + i);
    }
    const std::vector<uint8_t> nonce(16, 0xaa);
    const std::vector<uint8_t> aad  = bytes("test-aad");
    const std::vector<uint8_t> pt   = bytes("the-payload");
    const auto                 seal = onion::seal_layer(k, nonce, aad, pt);
    EXPECT_EQ(testutil::hex(seal),
              "a5da6803450fd584182c2b8336353fe8d1f678ff99a17b40d3808162c888a91178264e2129e751eb"
              "2d8316");
    const auto opened = onion::open_layer(k, nonce, aad, seal);
    EXPECT_EQ(opened, pt);
}