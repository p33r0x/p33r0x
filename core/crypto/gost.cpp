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

#include "crypto/gost.h"

#include "i18n.h"

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/decoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <mutex>
#include <stdexcept>

namespace p33r0x::crypto
{
namespace
{

// --- OpenSSL errors ---

std::string openssl_errors()
{
    std::string out;
    for (unsigned long e = ERR_get_error(); e != 0; e = ERR_get_error())
    {
        std::array<char, 256> buf{};
        ERR_error_string_n(e, buf.data(), buf.size());
        if (!out.empty())
            out += "; ";
        out += buf.data();
    }
    return out;
}

[[noreturn]] void throw_ssl(const char* what)
{ throw CryptoError(std::string(what) + ": " + openssl_errors()); }

EVP_MD* fetch_md(const char* name)
{
    // pq=NULL: the "provider=gostprov" property query does not match (see
    // docs/PHASE0.en.md); GOST algorithm names are unique system-wide.
    EVP_MD* md = EVP_MD_fetch(nullptr, name, nullptr);
    if (!md)
        throw_ssl(name);
    return md;
}

void push_u64_le(std::vector<uint8_t>& v, uint64_t x)
{
    for (int i = 0; i < 8; i++)
        v.push_back((uint8_t)(x >> (8 * i)));
}

// The exact provider SPKI DER structure for 34.10-2012-512 (paramset A,
// Streebog-512). Verified against the provider's own encoder output (173
// bytes, tests/phase0/probe_import.c): AlgorithmIdentifier carries the
// parameters (paramset OID + Streebog-512 OID), the key is wrapped in an
// OCTET STRING inside a BIT STRING. The provider decoder accepts only
// this shape.
std::vector<uint8_t> build_spki(std::span<const uint8_t> xy)
{
    std::vector<uint8_t> der = {
        0x30,
        0x81,
        0xaa, // SEQUENCE (170)
        0x30,
        0x21, //   AlgorithmIdentifier (33)
        0x06,
        0x08,
        0x2a,
        0x85,
        0x03,
        0x07,
        0x01,
        0x01,
        0x01,
        0x02,
        //   OID 1.2.643.7.1.1.1.2 (gost2012_512)
        0x30,
        0x15, //   parameters (21)
        0x06,
        0x09,
        0x2a,
        0x85,
        0x03,
        0x07,
        0x01,
        0x02,
        0x01,
        0x02,
        0x01,
        //     paramset A OID
        0x06,
        0x08,
        0x2a,
        0x85,
        0x03,
        0x07,
        0x01,
        0x01,
        0x02,
        0x03,
        //     OID 1.2.643.7.1.1.2.3 (Streebog-512)
        0x03,
        0x81,
        0x84, //   BIT STRING (132)
        0x00, //     unused bits
        0x04,
        0x81,
        0x80, //     OCTET STRING (128)
    };
    der.insert(der.end(), xy.begin(), xy.end());
    return der;
}

// Kuznechik-CTR (symmetric: the same operation encrypts and decrypts).
void kuz_ctr(const uint8_t* key, const uint8_t* iv, const uint8_t* in, size_t inlen, uint8_t* out)
{
    EVP_CIPHER* c = EVP_CIPHER_fetch(nullptr, "kuznyechik-ctr", nullptr);
    if (!c)
        throw_ssl("fetch kuznyechik-ctr");
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
    {
        EVP_CIPHER_free(c);
        throw_ssl("cipher ctx new");
    }
    bool ok     = EVP_EncryptInit_ex(ctx, c, nullptr, nullptr, nullptr) > 0
                  && EVP_CIPHER_CTX_set_key_length(ctx, 32) > 0
                  && EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, iv) > 0;
    int  tmplen = 0;
    int  flen   = 0;
    ok          = ok && EVP_EncryptUpdate(ctx, out, &tmplen, in, (int)inlen) > 0;
    ok          = ok && EVP_EncryptFinal_ex(ctx, out + tmplen, &flen) > 0;
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(c);
    if (!ok)
        throw_ssl("kuznyechik-ctr");
}

} // namespace

void init()
{
    // The flag and the state are function-local statics (not globals).
    static std::once_flag init_flag;
    static bool           loaded = false;
    std::call_once(init_flag,
                   [&]
                   {
                       // 'default' must be loaded explicitly: the provider keygen pulls
                       // CTR-DRBG from it.
                       if (!OSSL_PROVIDER_load(nullptr, "default"))
                           throw_ssl("load default provider");
                       if (!OSSL_PROVIDER_load(nullptr, "gostprov"))
                           throw_ssl("load gostprov provider");
                       loaded = true;
                   });
    if (!loaded)
        throw CryptoError("crypto init failed");
}

// --- hashes ---

std::vector<uint8_t> streebog512(std::span<const uint8_t> data)
{
    init();
    EVP_MD*              md = fetch_md("md_gost12_512");
    std::vector<uint8_t> out(EVP_MD_size(md));
    unsigned int         len = 0;
    EVP_MD_CTX*          ctx = EVP_MD_CTX_new();
    if (!ctx)
    {
        EVP_MD_free(md);
        throw_ssl("MD_CTX_new");
    }
    const bool ok = EVP_DigestInit_ex(ctx, md, nullptr) > 0
                    && EVP_DigestUpdate(ctx, data.data(), data.size()) > 0
                    && EVP_DigestFinal_ex(ctx, out.data(), &len) > 0;
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    if (!ok)
        throw_ssl("streebog512");
    out.resize(len);
    return out;
}

std::vector<uint8_t> streebog256(std::span<const uint8_t> data)
{
    init();
    EVP_MD*              md = fetch_md("md_gost12_256");
    std::vector<uint8_t> out(EVP_MD_size(md));
    unsigned int         len = 0;
    EVP_MD_CTX*          ctx = EVP_MD_CTX_new();
    if (!ctx)
    {
        EVP_MD_free(md);
        throw_ssl("MD_CTX_new");
    }
    const bool ok = EVP_DigestInit_ex(ctx, md, nullptr) > 0
                    && EVP_DigestUpdate(ctx, data.data(), data.size()) > 0
                    && EVP_DigestFinal_ex(ctx, out.data(), &len) > 0;
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    if (!ok)
        throw_ssl("streebog256");
    out.resize(len);
    return out;
}

// --- HMAC-Streebog-512 (RFC 2104, 64-byte block) ---

std::vector<uint8_t> hmac_streebog512(std::span<const uint8_t> key, std::span<const uint8_t> data)
{
    init();
    constexpr size_t     B = 64;
    std::vector<uint8_t> k(B, 0);
    if (key.size() > B)
    {
        auto h = streebog512(key);
        std::copy(h.begin(), h.end(), k.begin());
    }
    else
    {
        std::copy(key.begin(), key.end(), k.begin());
    }
    std::vector<uint8_t> ipad(B);
    std::vector<uint8_t> opad(B);
    for (size_t i = 0; i < B; i++)
    {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }

    EVP_MD*              md = fetch_md("md_gost12_512");
    std::vector<uint8_t> inner(64);
    std::vector<uint8_t> out(64);
    unsigned int         len = 0;
    bool                 ok  = false;

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx)
    {
        EVP_MD_free(md);
        throw_ssl("MD_CTX_new");
    }
    ok = EVP_DigestInit_ex(ctx, md, nullptr) > 0 && EVP_DigestUpdate(ctx, ipad.data(), ipad.size()) > 0
         && EVP_DigestUpdate(ctx, data.data(), data.size()) > 0
         && EVP_DigestFinal_ex(ctx, inner.data(), &len) > 0;
    ok = ok && EVP_DigestInit_ex(ctx, md, nullptr) > 0
         && EVP_DigestUpdate(ctx, opad.data(), opad.size()) > 0
         && EVP_DigestUpdate(ctx, inner.data(), inner.size()) > 0
         && EVP_DigestFinal_ex(ctx, out.data(), &len) > 0;
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    if (!ok)
        throw_ssl("hmac_streebog512");
    return out;
}

// --- KDF (HKDF, RFC 5869, over HMAC-Streebog-512) ---

std::vector<uint8_t> kdf(std::span<const uint8_t> ikm,
                         std::span<const uint8_t> salt,
                         std::span<const uint8_t> info,
                         size_t                   outlen)
{
    init();
    if (outlen == 0 || outlen > size_t{ 255 } * 64)
        throw CryptoError(gettext("kdf: invalid output length"));

    std::vector<uint8_t> salt_buf;
    if (salt.empty())
        salt_buf.assign(64, 0); // HKDF: empty salt = zeros
    else
        salt_buf.assign(salt.begin(), salt.end());

    auto prk = hmac_streebog512(salt_buf, ikm); // extract

    std::vector<uint8_t> okm;
    okm.reserve(outlen);
    std::vector<uint8_t> t;
    for (uint8_t i = 1; okm.size() < outlen; i++)
    {
        std::vector<uint8_t> in;
        in.reserve(t.size() + info.size() + 1);
        in.insert(in.end(), t.begin(), t.end());
        in.insert(in.end(), info.begin(), info.end());
        in.push_back(i);
        t = hmac_streebog512(prk, in); // expand
        okm.insert(okm.end(), t.begin(), t.end());
    }
    okm.resize(outlen);
    return okm;
}

// --- PBKDF2 (RFC 8018) over HMAC-Streebog-512 ---

std::vector<uint8_t> pbkdf2_streebog(std::string_view         password,
                                     std::span<const uint8_t> salt,
                                     uint32_t                 iterations,
                                     size_t                   outlen)
{
    init();
    if (iterations == 0)
        throw CryptoError(gettext("pbkdf2: iterations must be > 0"));
    if (outlen == 0 || outlen > size_t{ 1 } << 32)
        throw CryptoError(gettext("pbkdf2: invalid output length"));

    const uint8_t*                 pw = reinterpret_cast<const uint8_t*>(password.data());
    const std::span<const uint8_t> pw_span{ pw, password.size() };

    std::vector<uint8_t> okm;
    okm.reserve(outlen);
    std::vector<uint8_t> u(64); // U_j
    std::vector<uint8_t> t(64); // XOR accumulator
    std::vector<uint8_t> block;
    block.reserve(salt.size() + 4);

    for (size_t l = 1; okm.size() < outlen; l++)
    {
        // U_1 = PRF(P, salt || INT_32_BE(l)); U_j = PRF(P, U_{j-1})
        block.assign(salt.begin(), salt.end());
        block.push_back((uint8_t)(l >> 24));
        block.push_back((uint8_t)(l >> 16));
        block.push_back((uint8_t)(l >> 8));
        block.push_back((uint8_t)l);
        u = hmac_streebog512(pw_span, block);
        std::fill(t.begin(), t.end(), 0);
        // j is 64-bit: iterations may be UINT32_MAX, where a 32-bit counter
        // would wrap to 0 and loop forever (audit).
        for (uint64_t j = 1; j <= iterations; j++)
        {
            if (j > 1)
                u = hmac_streebog512(pw_span, u);
            for (size_t i = 0; i < 64; i++)
                t[i] ^= u[i];
        }
        okm.insert(okm.end(), t.begin(), t.end());
    }
    okm.resize(outlen);
    // Audit: wipe the password-derived working buffers before they die by
    // normal destructor (the password itself is the caller's string_view and
    // stays the caller's responsibility).
    secure_zeroize(u);
    secure_zeroize(t);
    secure_zeroize(block);
    return okm;
}

std::vector<uint8_t> random_bytes(size_t n)
{
    init();
    std::vector<uint8_t> out(n);
    if (n > 0 && RAND_bytes(out.data(), (int)n) != 1)
        throw_ssl("RAND_bytes");
    return out;
}

void secure_zeroize(void* data, size_t len)
{ OPENSSL_cleanse(data, len); }

void secure_zeroize(std::string& s)
{ OPENSSL_cleanse(s.data(), s.size()); }

void secure_zeroize(std::vector<uint8_t>& v)
{ OPENSSL_cleanse(v.data(), v.size()); }

// --- KeyPair ---

KeyPair::KeyPair() = default;
KeyPair::KeyPair(evp_pkey_st* k) : pkey_(k) {}
KeyPair::~KeyPair()
{
    if (pkey_)
        EVP_PKEY_free(pkey_);
}
KeyPair::KeyPair(KeyPair&& o) noexcept : pkey_(o.pkey_), priv_(o.priv_)
{
    o.pkey_ = nullptr;
    o.priv_ = false;
}
KeyPair& KeyPair::operator=(KeyPair&& o) noexcept
{
    if (this != &o)
    {
        if (pkey_)
            EVP_PKEY_free(pkey_);
        pkey_   = o.pkey_;
        priv_   = o.priv_;
        o.pkey_ = nullptr;
        o.priv_ = false;
    }
    return *this;
}

KeyPair KeyPair::generate()
{
    init();
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "gost2012_512", nullptr);
    if (!ctx)
        throw_ssl("pkey ctx new (gost2012_512)");
    evp_pkey_st* key = nullptr;
    // The paramset is mandatory: without it the provider keymgmt fails
    // silently.
    const bool ok = EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_CTX_set_group_name(ctx, "A") > 0
                    && EVP_PKEY_keygen(ctx, &key) > 0;
    EVP_PKEY_CTX_free(ctx);
    if (!ok || !key)
        throw_ssl("gost2012_512 keygen (paramset A)");
    KeyPair kp(key);
    kp.priv_ = true;
    return kp;
}

KeyPair KeyPair::from_priv_pem(std::string_view pem)
{
    init();
    BIO* bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
    if (!bio)
        throw_ssl("BIO_new_mem_buf");
    evp_pkey_st* key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!key)
        throw_ssl("PEM_read_bio_PrivateKey");
    KeyPair kp(key);
    kp.priv_ = true;
    return kp;
}

KeyPair KeyPair::public_from_raw(std::span<const uint8_t> xy)
{
    init();
    if (xy.size() != 128)
        throw CryptoError(gettext("public_from_raw: need raw x||y of 128 bytes"));
    auto              der  = build_spki(xy);
    evp_pkey_st*      key  = nullptr;
    OSSL_DECODER_CTX* dctx = OSSL_DECODER_CTX_new_for_pkey(
            &key, "DER", "SubjectPublicKeyInfo", "gost2012_512", OSSL_KEYMGMT_SELECT_PUBLIC_KEY, nullptr, nullptr);
    if (!dctx)
        throw_ssl("decoder ctx new");
    BIO*       bio = BIO_new_mem_buf(der.data(), (int)der.size());
    const bool ok  = bio != nullptr && OSSL_DECODER_from_bio(dctx, bio) > 0;
    if (bio)
        BIO_free(bio);
    OSSL_DECODER_CTX_free(dctx);
    if (!ok || !key)
        throw_ssl("decode GOST public key (SPKI DER)");
    KeyPair kp(key);
    kp.priv_ = false;
    return kp;
}

std::string KeyPair::to_priv_pem() const
{
    init();
    if (!pkey_ || !priv_)
        throw CryptoError(gettext("to_priv_pem: no private key"));
    BIO* bio = BIO_new(BIO_s_mem());
    if (!bio)
        throw_ssl("BIO_new");
    const bool ok = PEM_write_bio_PrivateKey(bio, pkey_, nullptr, nullptr, 0, nullptr, nullptr) > 0;
    BUF_MEM*   bm = nullptr;
    BIO_get_mem_ptr(bio, &bm);
    std::string out;
    if (ok && bm)
        out.assign(bm->data, bm->length);
    BIO_free(bio);
    if (!ok)
        throw_ssl("PEM_write_bio_PrivateKey");
    return out;
}

std::vector<uint8_t> KeyPair::pub_raw() const
{
    init();
    if (!pkey_)
        throw CryptoError(gettext("pub_raw: no key"));
    std::vector<uint8_t> buf(256);
    size_t               len = buf.size();
    if (EVP_PKEY_get_octet_string_param(
                pkey_, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, buf.data(), buf.size(), &len)
        <= 0)
        throw_ssl("get encoded public key");
    buf.resize(len);
    return buf;
}

std::vector<uint8_t> KeyPair::fingerprint(uint16_t suite_id) const
{
    // Suite-bound fingerprint (VERSIONING.en.md §6.1): the little-endian suite
    // ID prefixes the public key so that fingerprints of different suites
    // are distinguishable and cannot collide.
    auto                 pub = pub_raw();
    std::vector<uint8_t> input;
    input.reserve(2 + pub.size());
    input.push_back(static_cast<uint8_t>(suite_id & 0xff));
    input.push_back(static_cast<uint8_t>((suite_id >> 8) & 0xff));
    input.insert(input.end(), pub.begin(), pub.end());
    auto h = streebog512(input);
    h.resize(32);
    return h;
}

bool KeyPair::has_private() const
{ return priv_; }

std::vector<uint8_t> KeyPair::sign(std::span<const uint8_t> data) const
{
    init();
    if (!pkey_ || !priv_)
        throw CryptoError(gettext("sign: no private key"));
    EVP_MD*     md  = fetch_md("md_gost12_512");
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx)
    {
        EVP_MD_free(md);
        throw_ssl("MD_CTX_new");
    }
    bool   ok     = EVP_DigestSignInit(ctx, nullptr, md, nullptr, pkey_) > 0
                    && EVP_DigestSignUpdate(ctx, data.data(), data.size()) > 0;
    size_t siglen = 0;
    ok            = ok && EVP_DigestSignFinal(ctx, nullptr, &siglen) > 0 && siglen > 0;
    std::vector<uint8_t> sig(siglen);
    ok = ok && EVP_DigestSignFinal(ctx, sig.data(), &siglen) > 0;
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    if (!ok)
        throw_ssl("sign 34.10-2012");
    sig.resize(siglen);
    return sig;
}

bool KeyPair::verify(std::span<const uint8_t> data, std::span<const uint8_t> sig) const
{
    init();
    if (!pkey_)
        return false;
    EVP_MD*     md  = fetch_md("md_gost12_512");
    bool        ok  = false;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx)
    {
        ok = EVP_DigestVerifyInit(ctx, nullptr, md, nullptr, pkey_) > 0
             && EVP_DigestVerifyUpdate(ctx, data.data(), data.size()) > 0
             && EVP_DigestVerifyFinal(ctx, sig.data(), sig.size()) > 0;
        EVP_MD_CTX_free(ctx);
    }
    EVP_MD_free(md);
    ERR_clear_error(); // a failed verification leaves errors in the queue
    return ok;
}

std::vector<uint8_t> KeyPair::ecdh(const KeyPair& peer) const
{
    init();
    if (!pkey_ || !priv_)
        throw CryptoError(gettext("ecdh: no private key"));
    if (!peer.pkey_)
        throw CryptoError(gettext("ecdh: peer has no key"));
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey_, nullptr);
    if (!ctx)
        throw_ssl("ecdh ctx new");
    bool ok = EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_derive_set_peer(ctx, peer.pkey_) > 0;
    std::vector<uint8_t> out(128);
    size_t               len = out.size();
    ok                       = ok && EVP_PKEY_derive(ctx, out.data(), &len) > 0;
    EVP_PKEY_CTX_free(ctx);
    if (!ok)
        throw_ssl("ecdh derive");
    out.resize(len); // X-coordinate: 64 bytes for the 512-bit curve
    return out;
}

// --- AEAD ---

std::vector<uint8_t> aead_seal(std::span<const uint8_t> key_enc,
                               std::span<const uint8_t> key_mac,
                               std::span<const uint8_t> nonce,
                               std::span<const uint8_t> aad,
                               std::span<const uint8_t> pt)
{
    init();
    if (key_enc.size() != 32)
        throw CryptoError(gettext("aead: key_enc must be 32 bytes"));
    if (key_mac.size() != 32)
        throw CryptoError(gettext("aead: key_mac must be 32 bytes"));
    if (nonce.size() != 16)
        throw CryptoError(gettext("aead: nonce must be 16 bytes"));

    std::vector<uint8_t> ct(pt.size());
    if (!pt.empty())
        kuz_ctr(key_enc.data(), nonce.data(), pt.data(), pt.size(), ct.data());

    // The MAC binds BOTH keys: key_enc is part of the MAC input, so a wrong
    // key_enc leads to a tag error (instead of silent garbage decryption).
    std::vector<uint8_t> macdata;
    macdata.reserve(key_enc.size() + nonce.size() + 8 + aad.size() + 8 + ct.size());
    macdata.insert(macdata.end(), key_enc.begin(), key_enc.end());
    macdata.insert(macdata.end(), nonce.begin(), nonce.end());
    push_u64_le(macdata, aad.size());
    macdata.insert(macdata.end(), aad.begin(), aad.end());
    push_u64_le(macdata, ct.size());
    macdata.insert(macdata.end(), ct.begin(), ct.end());

    auto tag = hmac_streebog512(key_mac, macdata);
    tag.resize(32);

    std::vector<uint8_t> sealed;
    sealed.reserve(ct.size() + tag.size());
    sealed.insert(sealed.end(), ct.begin(), ct.end());
    sealed.insert(sealed.end(), tag.begin(), tag.end());
    return sealed;
}

std::vector<uint8_t> aead_open(std::span<const uint8_t> key_enc,
                               std::span<const uint8_t> key_mac,
                               std::span<const uint8_t> nonce,
                               std::span<const uint8_t> aad,
                               std::span<const uint8_t> sealed)
{
    init();
    if (key_enc.size() != 32)
        throw CryptoError(gettext("aead: key_enc must be 32 bytes"));
    if (key_mac.size() != 32)
        throw CryptoError(gettext("aead: key_mac must be 32 bytes"));
    if (nonce.size() != 16)
        throw CryptoError(gettext("aead: nonce must be 16 bytes"));
    if (sealed.size() < 32)
        throw CryptoError(gettext("aead: data too short"));

    const size_t   ctlen = sealed.size() - 32;
    const uint8_t* ct    = sealed.data();
    const uint8_t* tag   = sealed.data() + ctlen;

    std::vector<uint8_t> macdata;
    macdata.reserve(key_enc.size() + nonce.size() + 8 + aad.size() + 8 + ctlen);
    macdata.insert(macdata.end(), key_enc.begin(), key_enc.end());
    macdata.insert(macdata.end(), nonce.begin(), nonce.end());
    push_u64_le(macdata, aad.size());
    macdata.insert(macdata.end(), aad.begin(), aad.end());
    push_u64_le(macdata, ctlen);
    macdata.insert(macdata.end(), ct, ct + ctlen);

    auto expected = hmac_streebog512(key_mac, macdata);
    expected.resize(32);
    // Constant-time tag comparison.
    if (CRYPTO_memcmp(expected.data(), tag, 32) != 0)
        throw CryptoError(gettext("aead: tag mismatch (data corrupted or wrong key)"));

    std::vector<uint8_t> pt(ctlen);
    if (ctlen > 0)
        kuz_ctr(key_enc.data(), nonce.data(), ct, ctlen, pt.data());
    return pt;
}

// --- base32 and fingerprints ---

std::string base32_lower_nopad(std::span<const uint8_t> data)
{
    static constexpr std::string_view ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
    std::string                       out;
    uint64_t                          acc  = 0;
    int                               bits = 0;
    for (const uint8_t b : data)
    {
        acc = (acc << 8) | b;
        bits += 8;
        while (bits >= 5)
        {
            bits -= 5;
            out.push_back(ALPHABET[(acc >> bits) & 31]);
        }
    }
    if (bits > 0)
        out.push_back(ALPHABET[(acc << (5 - bits)) & 31]);
    return out;
}

std::vector<uint8_t> base32_lower_decode(std::string_view text)
{
    const auto val = [](const char c) -> int
    {
        if (c >= 'a' && c <= 'z')
            return c - 'a';
        if (c >= '2' && c <= '7')
            return 26 + (c - '2');
        if (c >= 'A' && c <= 'Z')
            return c - 'A'; // uppercase just in case
        return -1;
    };
    std::vector<uint8_t> out;
    uint64_t             acc  = 0;
    int                  bits = 0;
    for (const char c : text)
    {
        const int v = val(c);
        if (v < 0)
            return {}; // invalid character
        acc = (acc << 5) | (uint64_t)v;
        bits += 5;
        if (bits >= 8)
        {
            bits -= 8;
            out.push_back((uint8_t)((acc >> bits) & 0xff));
        }
    }
    // leftover bits — a zero-padding tail (verified by the checksum)
    return out;
}

std::string format_fingerprint(std::span<const uint8_t> fp32)
{
    if (fp32.size() != 32)
        throw CryptoError(gettext("format_fingerprint: need 32 bytes"));
    auto                 ck = streebog256(fp32);
    std::vector<uint8_t> data;
    data.reserve(36);
    data.insert(data.end(), fp32.begin(), fp32.end());
    data.insert(data.end(), ck.begin(), ck.begin() + 4); // checksum
    std::string b32 = base32_lower_nopad(data);          // 58 characters
    std::string out;
    out.reserve(b32.size() + (b32.size() / 4));
    for (size_t i = 0; i < b32.size(); i++)
    {
        if (i > 0 && i % 4 == 0)
            out.push_back('-');
        out.push_back(b32[i]);
    }
    return out;
}

bool parse_fingerprint(std::string_view text, std::span<uint8_t> out32)
{
    if (out32.size() != 32)
        return false;
    std::string cleaned;
    cleaned.reserve(text.size());
    for (const char c : text)
    {
        if (c == '-')
            continue;
        cleaned.push_back(c);
    }
    if (cleaned.size() != 58)
        return false; // 36 bytes * 8 / 5 = 57.6 -> 58
    auto data = base32_lower_decode(cleaned);
    if (data.size() != 36)
        return false;
    auto ck = streebog256({ data.data(), 32 });
    if (std::memcmp(ck.data(), data.data() + 32, 4) != 0)
        return false;
    std::memcpy(out32.data(), data.data(), 32);
    return true;
}

} // namespace p33r0x::crypto