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

#include "onion/onion_crypto.h"

#include "crypto/gost.h"

#include <cstddef>
#include <cstdint>
#include <format>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace p33r0x::onion
{

namespace
{

// Lowercase hex of a byte span, for the key-derivation info string (the same
// format as NodeId::to_hex).
std::string to_hex(std::span<const uint8_t> v)
{
    static constexpr std::string_view kDigits = "0123456789abcdef";
    std::string                       s;
    s.reserve(v.size() * 2);
    for (const uint8_t b : v)
    {
        s.push_back(kDigits[b >> 4]);
        s.push_back(kDigits[b & 0x0f]);
    }
    return s;
}

// RAII: secure-zeroize a vector when it leaves scope (audit L7 pattern, as in
// handshake.cpp / keystore.cpp). The ephemeral ECDH secret must not survive.
template<typename T>
struct WipeOnExit
{
    T* v;
    ~WipeOnExit() { crypto::secure_zeroize(*v); }
};

// Little-endian u32 at a byte offset (for the shuffle keystream indices).
uint32_t read_u32_le(std::span<const uint8_t> v, std::size_t off)
{
    return static_cast<uint32_t>(v[off]) | (static_cast<uint32_t>(v[off + 1]) << 8)
           | (static_cast<uint32_t>(v[off + 2]) << 16) | (static_cast<uint32_t>(v[off + 3]) << 24);
}

// The shuffle keystream: domain-separated HKDF over (shift, K), 4 bytes per
// Fisher-Yates index (ONION §7). The same input gives the same keystream, so
// unshuffle reproduces shuffle's swaps exactly.
std::vector<uint8_t> shuffle_keystream(const LayerKeys& keys, std::size_t n)
{
    static constexpr std::string_view kInfo = "p33r0x onion v1 shuffle v1";
    const std::span<const uint8_t>    ikm(keys.shift.data(), keys.shift.size());
    const std::span<const uint8_t>    salt(keys.K.data(), keys.K.size());
    const std::span<const uint8_t> info(reinterpret_cast<const uint8_t*>(kInfo.data()), kInfo.size());
    return crypto::kdf(ikm, salt, info, 4 * n);
}

} // namespace

LayerKeys::~LayerKeys()
{
    // Wipe the ephemeral key material when it dies (SessionKeys pattern, L7).
    crypto::secure_zeroize(K.data(), K.size());
    crypto::secure_zeroize(MAC.data(), MAC.size());
    crypto::secure_zeroize(shift.data(), shift.size());
}

LayerKeys derive_layer_keys(const crypto::KeyPair&   local_priv,
                            const crypto::KeyPair&   peer_pub,
                            uint8_t                  hop_index,
                            const dht::NodeId&       hop_node_id,
                            std::span<const uint8_t> eph_pub,
                            std::span<const uint8_t> circuit_salt)
{
    if (eph_pub.size() != protocol::kPublicKeySize)
        throw crypto::CryptoError("onion: eph_pub must be 128 bytes (raw x||y)");
    if (circuit_salt.size() != kCircuitSaltSize)
        throw crypto::CryptoError("onion: circuit_salt must be 32 bytes");
    // Raw ECDH coordinate (64 bytes for the 512-bit curve); wiped on exit.
    std::vector<uint8_t>                   X = local_priv.ecdh(peer_pub);
    const WipeOnExit<std::vector<uint8_t>> x_wipe{ &X };
    // Domain-separated info: hop index + node_id + ephemeral pub (ONION §4).
    const std::string info = std::format("p33r0x onion v1 hop {} {} {}",
                                         static_cast<int>(hop_index),
                                         hop_node_id.to_hex(),
                                         to_hex(eph_pub));
    const std::span<const uint8_t> info_span{ reinterpret_cast<const uint8_t*>(info.data()), info.size() };
    const std::vector<uint8_t> km = crypto::kdf(X, circuit_salt, info_span, kLayerKeySize);
    LayerKeys                  keys;
    for (std::size_t i = 0; i < 32; ++i)
    {
        keys.K[i]     = km[i];
        keys.MAC[i]   = km[32 + i];
        keys.shift[i] = km[64 + i];
    }
    return keys;
}

std::vector<uint8_t> random_nonce()
{ return crypto::random_bytes(protocol::kNonceSize); }

void shuffle(std::span<uint8_t> block, const LayerKeys& keys)
{
    const std::size_t n = block.size();
    if (n < 2)
        return; // nothing to permute
    const std::vector<uint8_t> ks = shuffle_keystream(keys, n);
    // Fisher-Yates (Durstenfeld), i = n-1 .. 1; index i uses u32 #(n-1-i).
    for (std::size_t i = n - 1; i >= 1; --i)
    {
        const std::size_t j = read_u32_le(ks, (n - 1 - i) * 4) % (i + 1);
        std::swap(block[i], block[j]);
    }
}

void unshuffle(std::span<uint8_t> block, const LayerKeys& keys)
{
    const std::size_t n = block.size();
    if (n < 2)
        return;
    const std::vector<uint8_t> ks = shuffle_keystream(keys, n);
    // Reverse Fisher-Yates, i = 1 .. n-1; the same u32 #(n-1-i) per index,
    // so the swaps undo shuffle's exactly (unshuffle(shuffle(x)) == x).
    for (std::size_t i = 1; i < n; ++i)
    {
        const std::size_t j = read_u32_le(ks, (n - 1 - i) * 4) % (i + 1);
        std::swap(block[i], block[j]);
    }
}

std::vector<uint8_t> seal_layer(const LayerKeys&         keys,
                                std::span<const uint8_t> nonce,
                                std::span<const uint8_t> aad,
                                std::span<const uint8_t> pt)
{
    // Shuffle the plaintext, then AEAD-seal it (encrypt-then-MAC): the result
    // is ct||tag (ONION §5). The shuffle obscures the payload position.
    std::vector<uint8_t> buf(pt.begin(), pt.end());
    shuffle(buf, keys);
    const std::span<const uint8_t> k_enc(keys.K.data(), keys.K.size());
    const std::span<const uint8_t> k_mac(keys.MAC.data(), keys.MAC.size());
    return crypto::aead_seal(k_enc, k_mac, nonce, aad, buf);
}

std::vector<uint8_t> open_layer(const LayerKeys&         keys,
                                std::span<const uint8_t> nonce,
                                std::span<const uint8_t> aad,
                                std::span<const uint8_t> ct_tag)
{
    // AEAD-open (throws CryptoError on a tag mismatch — a wrong key or
    // tampering), then unshuffle to recover the plaintext.
    const std::span<const uint8_t> k_enc(keys.K.data(), keys.K.size());
    const std::span<const uint8_t> k_mac(keys.MAC.data(), keys.MAC.size());
    std::vector<uint8_t>           buf = crypto::aead_open(k_enc, k_mac, nonce, aad, ct_tag);
    unshuffle(buf, keys);
    return buf;
}

void repad_to(std::vector<uint8_t>& inner, std::size_t total)
{
    if (inner.size() >= total)
        return;             // already at or above the target; never truncate
    inner.resize(total, 0); // append zero padding up to the fixed size
}

} // namespace p33r0x::onion