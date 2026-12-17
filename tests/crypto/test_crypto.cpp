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

// Unit tests for core/crypto (the GOST provider wrapper), GoogleTest.
// Run: ./test_crypto [--gtest_filter=Aead.*]
#include "common/test_util.h"
#include "crypto/gost.h"

#include <gtest/gtest.h>

#include <random>
#include <string>
#include <vector>

using namespace p33r0x;
using namespace p33r0x::crypto;
using testutil::bytes;
using testutil::hex;

TEST(CryptoInit, ProvidersLoad)
{
    // Idempotent; throws CryptoError if gostprov is unavailable.
    EXPECT_NO_THROW(crypto::init());
}

TEST(Streebog, KnownAnswer512)
{
    // Known answer: Streebog-512("test"), verified against openssl dgst
    // (md_gost12_512) on this machine, 2026-12-09.
    const auto h = streebog512(bytes("test"));
    EXPECT_EQ(h.size(), 64u);
    EXPECT_EQ(hex(h),
              "7200bf5dea560f0d7960d07fdc8874ad9f3b86ece2e45f5502ae2e176f2c928e0"
              "e581152281f5aee818318bed7cbe6aa69999589234723ceb33175598365b5c8");
}

TEST(Streebog, DeterminismAndSizes)
{
    const auto h    = streebog512(bytes("test"));
    const auto h256 = streebog256(bytes("test"));
    EXPECT_EQ(h256.size(), 32u);
    EXPECT_EQ(streebog256(bytes("test")), h256); // determinism
    EXPECT_EQ(streebog512(bytes("test")), h);
    EXPECT_EQ(streebog512(bytes("")).size(), 64u);
    EXPECT_NE(streebog512(bytes("test2")), h); // different data -> different hashes
    EXPECT_NE(streebog256(bytes("")), h256);
}

TEST(Hmac, Properties)
{
    const auto key = bytes("0123456789abcdef0123456789abcdef");
    const auto m1  = hmac_streebog512(key, bytes("message"));
    ASSERT_EQ(m1.size(), 64u);
    EXPECT_EQ(hmac_streebog512(key, bytes("message")), m1); // determinism
    EXPECT_NE(hmac_streebog512(key, bytes("messagf")), m1); // different data
    EXPECT_NE(hmac_streebog512(bytes("fedcba9876543210fedcba9876543210"), bytes("message")), m1); // different key
    // key longer than the block (64) — must be hashed
    const std::vector<uint8_t> longkey(100, 0xab);
    EXPECT_EQ(hmac_streebog512(longkey, bytes("message")).size(), 64u);
    // empty data
    EXPECT_EQ(hmac_streebog512(key, {}).size(), 64u);
}

TEST(Kdf, Properties)
{
    const auto ikm  = bytes("shared secret material here!!");
    const auto salt = bytes("nonce-anoncebnoncecnonced");
    const auto info = bytes("p33r0x session v1");
    const auto k1   = kdf(ikm, salt, info, 64);
    ASSERT_EQ(k1.size(), 64u);
    EXPECT_EQ(kdf(ikm, salt, info, 64), k1);                               // determinism
    EXPECT_NE(kdf(ikm, salt, bytes("p33r0x session v2"), 64), k1);         // different info
    EXPECT_NE(kdf(ikm, bytes("othersalt0000000000000000"), info, 64), k1); // different salt
    EXPECT_EQ(kdf(ikm, {}, info, 64).size(), 64u);                         // empty salt = zeros
    EXPECT_EQ(kdf(ikm, salt, info, 1).size(), 1u);
    // HKDF property: the first 32 bytes do not depend on the full output length
    EXPECT_EQ(kdf(ikm, salt, info, 32), std::vector<uint8_t>(k1.begin(), k1.begin() + 32));
}

TEST(Kdf, RejectsZeroOutlen)
{ EXPECT_THROW(kdf(bytes("ikm"), bytes("salt"), bytes("info"), 0), CryptoError); }

TEST(KeyPair, Generate)
{
    const auto a = KeyPair::generate();
    const auto b = KeyPair::generate();
    ASSERT_NE(a.handle(), nullptr);
    ASSERT_NE(b.handle(), nullptr);
    EXPECT_TRUE(a.has_private());
    EXPECT_TRUE(b.has_private());

    const auto pa = a.pub_raw();
    const auto pb = b.pub_raw();
    EXPECT_EQ(pa.size(), 128u);
    EXPECT_EQ(pb.size(), 128u);
    EXPECT_NE(pa, pb);

    const auto fa = a.fingerprint();
    ASSERT_EQ(fa.size(), 32u);
    EXPECT_EQ(a.fingerprint(), fa); // determinism
    EXPECT_NE(b.fingerprint(), fa); // different keys
}

TEST(KeyPair, PemRoundtrip)
{
    const auto a  = KeyPair::generate();
    const auto fa = a.fingerprint();
    const auto pa = a.pub_raw();

    const std::string pem = a.to_priv_pem();
    EXPECT_EQ(pem.rfind("-----BEGIN PRIVATE KEY-----", 0), 0u);
    const auto a2 = KeyPair::from_priv_pem(pem);
    EXPECT_EQ(a2.fingerprint(), fa);
    EXPECT_EQ(a2.pub_raw(), pa);
    EXPECT_TRUE(a2.has_private());
    // a signature by the imported key verifies with the original and vice versa
    const auto sig = a2.sign(bytes("roundtrip test"));
    EXPECT_TRUE(a.verify(bytes("roundtrip test"), sig));
    EXPECT_TRUE(a2.verify(bytes("roundtrip test"), sig));
}

TEST(KeyPair, SignVerify)
{
    const auto a    = KeyPair::generate();
    const auto b    = KeyPair::generate();
    const auto data = bytes("p33r0x message to sign");

    const auto sig = a.sign(data);
    ASSERT_EQ(sig.size(), 128u); // 34.10-2012, 512-bit
    EXPECT_TRUE(a.verify(data, sig));

    auto bad = data; // modified data
    bad[0] ^= 1;
    EXPECT_FALSE(a.verify(bad, sig));
    EXPECT_FALSE(b.verify(data, sig));                            // foreign key
    EXPECT_FALSE(a.verify(data, { sig.data(), sig.size() - 1 })); // truncated signature
}

TEST(KeyPair, PublicOnly)
{
    const auto a    = KeyPair::generate();
    const auto data = bytes("p33r0x message to sign");
    const auto sig  = a.sign(data);

    const auto pub = KeyPair::public_from_raw(a.pub_raw());
    EXPECT_FALSE(pub.has_private());
    EXPECT_THROW(pub.sign(data), CryptoError); // signing with a public key is impossible
    EXPECT_TRUE(pub.verify(data, sig));        // but verification with a public key works
}

TEST(KeyPair, Ecdh)
{
    const auto a = KeyPair::generate();
    const auto b = KeyPair::generate();

    const auto sab = a.ecdh(b);
    const auto sba = b.ecdh(a);
    ASSERT_EQ(sab.size(), 64u); // X-coordinate, 512-bit curve
    EXPECT_EQ(sab, sba);        // symmetry
    EXPECT_EQ(a.ecdh(b), sab);  // determinism

    // with an imported public key
    const auto b_pub = KeyPair::public_from_raw(b.pub_raw());
    EXPECT_EQ(a.ecdh(b_pub), sab);
    EXPECT_THROW(b_pub.ecdh(a), CryptoError); // the public key has no private part
}

TEST(KeyPair, EcdhKdfAeadChain)
{
    // full chain: ECDH -> KDF(transcript) -> AEAD
    const auto a   = KeyPair::generate();
    const auto b   = KeyPair::generate();
    const auto sab = a.ecdh(b);
    const auto sba = b.ecdh(a);

    const auto transcript = bytes("handshake transcript sample");
    const auto ks         = kdf(sab, transcript, bytes("p33r0x v1 keys"), 64);
    ASSERT_EQ(ks.size(), 64u);
    const std::vector<uint8_t> kenc(ks.begin(), ks.begin() + 32);
    const std::vector<uint8_t> kmac(ks.begin() + 32, ks.end());
    const std::vector<uint8_t> nonce(16, 0x5a);
    const auto                 pt     = bytes("сообщение через выведенные ключи");
    const auto                 sealed = aead_seal(kenc, kmac, nonce, transcript, pt);
    EXPECT_EQ(aead_open(kenc, kmac, nonce, transcript, sealed), pt);
    // the other side of the transcript must yield different keys
    EXPECT_NE(kdf(sba, bytes("other transcript"), bytes("p33r0x v1 keys"), 64), ks);
}

// Audit L9: a peer-supplied public key that is not a valid curve point must
// be rejected (invalid-curve / small-subgroup defense) — either at SPKI
// decode or at derive time. Corrupting x of a valid key yields a point that
// (almost certainly) does not satisfy the curve equation.
TEST(KeyPair, EcdhRejectsOffCurvePeerKey)
{
    const KeyPair        alice = KeyPair::generate();
    const KeyPair        bob   = KeyPair::generate();
    std::vector<uint8_t> xy    = bob.pub_raw();
    xy[0] ^= 0x01; // corrupt the least-significant byte of x
    EXPECT_THROW(
            {
                const KeyPair attacker = KeyPair::public_from_raw(xy);
                alice.ecdh(attacker);
            },
            CryptoError);
}

// Audit L9: the all-zero point (0,0) satisfies the curve equation but is not
// a valid public key (degenerate): decode or derive must reject it.
TEST(KeyPair, EcdhRejectsZeroPoint)
{
    const KeyPair              alice = KeyPair::generate();
    const std::vector<uint8_t> zero(128, 0);
    EXPECT_THROW(
            {
                const KeyPair attacker = KeyPair::public_from_raw(zero);
                alice.ecdh(attacker);
            },
            CryptoError);
}

// Audit L7: secure_zeroize must actually erase the buffers (OPENSSL_cleanse
// is not optimized away by the compiler).
TEST(Crypto, SecureZeroizeWipesBuffer)
{
    std::vector<uint8_t> v(64, 0xAB);
    std::string          s(32, 's');
    secure_zeroize(v.data(), v.size());
    secure_zeroize(v);
    secure_zeroize(s);
    for (const uint8_t b : v)
        EXPECT_EQ(b, 0);
    for (const char c : s)
        EXPECT_EQ(c, '\0');
}

TEST(Aead, Roundtrip)
{
    const std::vector<uint8_t> kenc(32, 0x11);
    const std::vector<uint8_t> kmac(32, 0x22);
    const std::vector<uint8_t> nonce(16, 0x33);
    const auto                 aad = bytes("header aad data");
    const auto                 pt  = bytes("secret message payload 12345");

    const auto sealed = aead_seal(kenc, kmac, nonce, aad, pt);
    EXPECT_EQ(sealed.size(), pt.size() + 32);
    EXPECT_EQ(aead_open(kenc, kmac, nonce, aad, sealed), pt);

    // empty plaintext
    const auto sealed_e = aead_seal(kenc, kmac, nonce, aad, {});
    EXPECT_EQ(sealed_e.size(), 32u);
    EXPECT_TRUE(aead_open(kenc, kmac, nonce, aad, sealed_e).empty());

    // empty aad
    const auto sealed_na = aead_seal(kenc, kmac, nonce, {}, pt);
    EXPECT_EQ(aead_open(kenc, kmac, nonce, {}, sealed_na), pt);

    // large data (several blocks)
    std::vector<uint8_t> big(10000);
    std::mt19937 rng(42); // NOLINT(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
    for (auto& b : big)
        b = static_cast<uint8_t>(rng() & 0xff);
    const auto sealed_big = aead_seal(kenc, kmac, nonce, aad, big);
    EXPECT_EQ(aead_open(kenc, kmac, nonce, aad, sealed_big), big);
}

TEST(Aead, TamperDetected)
{
    const std::vector<uint8_t> kenc(32, 0x11);
    const std::vector<uint8_t> kmac(32, 0x22);
    const std::vector<uint8_t> nonce(16, 0x33);
    const auto                 aad    = bytes("header aad data");
    const auto                 pt     = bytes("secret message payload 12345");
    const auto                 sealed = aead_seal(kenc, kmac, nonce, aad, pt);

    auto bad = sealed;
    bad[0] ^= 1; // tampering in the ciphertext
    EXPECT_THROW(aead_open(kenc, kmac, nonce, aad, bad), CryptoError);

    bad = sealed;
    bad.back() ^= 1; // tampering in the tag
    EXPECT_THROW(aead_open(kenc, kmac, nonce, aad, bad), CryptoError);
}

TEST(Aead, WrongKeysRejected)
{
    const std::vector<uint8_t> kenc(32, 0x11);
    const std::vector<uint8_t> kmac(32, 0x22);
    const std::vector<uint8_t> nonce(16, 0x33);
    const auto                 aad    = bytes("header aad data");
    const auto                 pt     = bytes("secret message payload 12345");
    const auto                 sealed = aead_seal(kenc, kmac, nonce, aad, pt);

    const std::vector<uint8_t> kenc2(32, 0x12); // different key_enc
    EXPECT_THROW(aead_open(kenc2, kmac, nonce, aad, sealed), CryptoError);
    const std::vector<uint8_t> kmac2(32, 0x23); // different key_mac
    EXPECT_THROW(aead_open(kenc, kmac2, nonce, aad, sealed), CryptoError);
    const std::vector<uint8_t> nonce2(16, 0x34); // different nonce
    EXPECT_THROW(aead_open(kenc, kmac, nonce2, aad, sealed), CryptoError);
    EXPECT_THROW(aead_open(kenc, kmac, nonce, bytes("other aad"), sealed), CryptoError);
}

TEST(Aead, BadInputsRejected)
{
    const std::vector<uint8_t> kenc(32, 0x11);
    const std::vector<uint8_t> kmac(32, 0x22);
    const std::vector<uint8_t> nonce(16, 0x33);
    const auto                 aad = bytes("header aad data");
    const auto                 pt  = bytes("secret message payload 12345");

    // short input
    const std::vector<uint8_t> tiny(3, 0);
    EXPECT_THROW(aead_open(kenc, kmac, nonce, aad, tiny), CryptoError);
    // wrong key/nonce lengths
    const std::vector<uint8_t> shortk(2, 0);
    EXPECT_THROW(aead_seal(shortk, kmac, nonce, aad, pt), CryptoError);
    EXPECT_THROW(aead_seal(kenc, shortk, nonce, aad, pt), CryptoError);
    EXPECT_THROW(aead_seal(kenc, kmac, shortk, aad, pt), CryptoError);
}

TEST(Base32, KnownAnswers)
{
    // RFC 4648 known answer (lowercase)
    EXPECT_EQ(base32_lower_nopad(bytes("foobar")), "mzxw6ytboi");
    EXPECT_EQ(base32_lower_nopad(bytes("f")), "my");
    EXPECT_EQ(base32_lower_nopad(bytes("fo")), "mzxq");
    EXPECT_TRUE(base32_lower_nopad({}).empty());
}

TEST(Base32, RoundtripRandom)
{
    std::mt19937 rng(7); // NOLINT(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
    for (const int len : { 0, 1, 2, 3, 4, 5, 31, 32, 36, 100 })
    {
        std::vector<uint8_t> d(len);
        for (auto& b : d)
            b = static_cast<uint8_t>(rng() & 0xff);
        const auto enc = base32_lower_nopad(d);
        EXPECT_EQ(base32_lower_decode(enc), d) << "len=" << len;
    }
}

TEST(Base32, InvalidChars)
{
    EXPECT_TRUE(base32_lower_decode("abc!def").empty());
    EXPECT_TRUE(base32_lower_decode("0123").empty()); // '0' and '1' are not in the alphabet
}

TEST(Fingerprint, FormatParseRoundtrip)
{
    const auto a  = KeyPair::generate();
    const auto fp = a.fingerprint();
    ASSERT_EQ(fp.size(), 32u);

    const std::string formatted = format_fingerprint(fp);
    // 36 bytes * 8 / 5 = 57.6 -> 58 characters + grouping by 4
    EXPECT_EQ(formatted.size(), 58u + 14u); // 14 dashes
    EXPECT_EQ(formatted[4], '-');

    std::vector<uint8_t> out(32, 0);
    ASSERT_TRUE(parse_fingerprint(formatted, out));
    EXPECT_EQ(out, fp);
}

TEST(Fingerprint, ParseWithoutDashes)
{
    const auto        a         = KeyPair::generate();
    const std::string formatted = format_fingerprint(a.fingerprint());
    std::string       nodashes;
    for (const char c : formatted)
        if (c != '-')
            nodashes.push_back(c);
    ASSERT_EQ(nodashes.size(), 58u);
    std::vector<uint8_t> out(32, 0);
    ASSERT_TRUE(parse_fingerprint(nodashes, out));
    EXPECT_EQ(out, a.fingerprint());
}

TEST(Fingerprint, DifferentKeysDifferentFingerprints)
{
    const auto a = KeyPair::generate();
    const auto b = KeyPair::generate();
    EXPECT_NE(format_fingerprint(a.fingerprint()), format_fingerprint(b.fingerprint()));
}

TEST(Fingerprint, CorruptedRejected)
{
    const auto        a         = KeyPair::generate();
    const std::string formatted = format_fingerprint(a.fingerprint());
    std::string       nodashes;
    for (const char c : formatted)
        if (c != '-')
            nodashes.push_back(c);

    std::vector<uint8_t> out(32, 0);
    auto                 bad = nodashes; // tampered character — the checksum must catch it
    bad[10]                  = (bad[10] == 'a' ? 'b' : 'a');
    EXPECT_FALSE(parse_fingerprint(bad, out));
    EXPECT_FALSE(parse_fingerprint(nodashes.substr(0, 57), out)); // truncated
    EXPECT_FALSE(parse_fingerprint(nodashes + "x", out));         // wrong length
}