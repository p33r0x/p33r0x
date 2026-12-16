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

#include "dht/node_id.h"

#include "crypto/gost.h"

#include <algorithm>
#include <stdexcept>

namespace p33r0x::dht
{
namespace
{

// Hex digit value (0..15) or -1 for a non-hex character.
int hex_digit(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

} // namespace

NodeId NodeId::from_data(std::span<const uint8_t> data)
{
    // Streebog-256 yields exactly kSize bytes; from_bytes validates that.
    const std::vector<uint8_t> h = crypto::streebog256(data);
    return from_bytes(std::span<const uint8_t>(h.data(), h.size()));
}

NodeId NodeId::from_bytes(std::span<const uint8_t> bytes)
{
    if (bytes.size() != kSize)
        throw std::invalid_argument("NodeId: need exactly 32 bytes");
    std::array<uint8_t, kSize> arr{};
    std::copy(bytes.begin(), bytes.end(), arr.begin());
    return NodeId(arr);
}

std::string NodeId::to_hex() const
{
    static constexpr std::string_view kHex = "0123456789abcdef";
    std::string                       out;
    out.reserve(kSize * 2);
    for (const uint8_t b : data_)
    {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0f]);
    }
    return out;
}

bool NodeId::from_hex(std::string_view hex, NodeId& out)
{
    if (hex.size() != kSize * 2)
        return false;
    std::array<uint8_t, kSize> arr{};
    for (std::size_t i = 0; i < kSize; ++i)
    {
        const int hi = hex_digit(hex[2 * i]);
        const int lo = hex_digit(hex[(2 * i) + 1]);
        if (hi < 0 || lo < 0)
            return false;
        arr[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    out = NodeId(arr);
    return true;
}

int common_prefix_bits(const NodeId& a, const NodeId& b)
{
    const auto& x = a.bytes();
    const auto& y = b.bytes();
    for (std::size_t j = 0; j < NodeId::kSize; ++j)
    {
        const uint8_t d = static_cast<uint8_t>(x[j] ^ y[j]);
        if (d != 0)
        {
            // Position of the highest set bit of d (bit 7 = most significant).
            int top = 0;
            for (int bit = 7; bit >= 0; --bit)
            {
                if ((d & (1u << bit)) != 0)
                {
                    top = bit;
                    break;
                }
            }
            return (static_cast<int>(j) * 8) + (7 - top);
        }
    }
    return static_cast<int>(NodeId::kSize) * 8; // identical -> 256
}

std::array<uint8_t, NodeId::kSize> xor_distance(const NodeId& a, const NodeId& b)
{
    std::array<uint8_t, NodeId::kSize> r{};
    const auto&                        x = a.bytes();
    const auto&                        y = b.bytes();
    for (std::size_t i = 0; i < NodeId::kSize; ++i)
        r[i] = static_cast<uint8_t>(x[i] ^ y[i]);
    return r;
}

bool closer_to(const NodeId& a, const NodeId& target, const NodeId& b)
{ return xor_distance(a, target) < xor_distance(b, target); }

namespace
{

// Domain separator for identity-derived NodeIds (PLAN §5.2). Versioned so a
// future derivation change cannot silently reinterpret existing IDs.
constexpr std::string_view kNodeIdDomain = "p33r0x/nodeid/v1";

// Raw x||y public key size: 512-bit curve -> 64 + 64 bytes (as in handshake).
constexpr std::size_t kPublicKeyXySize = 128;

} // namespace

NodeId node_id_from_public_key(std::span<const uint8_t> public_key_xy)
{
    if (public_key_xy.size() != kPublicKeyXySize)
        throw std::invalid_argument("node_id_from_public_key: need raw x||y of 128 bytes");
    std::vector<uint8_t> input;
    input.reserve(kNodeIdDomain.size() + public_key_xy.size());
    input.insert(input.end(), kNodeIdDomain.begin(), kNodeIdDomain.end());
    input.insert(input.end(), public_key_xy.begin(), public_key_xy.end());
    return NodeId::from_data(std::span<const uint8_t>(input.data(), input.size()));
}

NodeId node_id_from_public_key(const crypto::KeyPair& key)
{
    const std::vector<uint8_t> pub = key.pub_raw();
    return node_id_from_public_key(std::span<const uint8_t>(pub.data(), pub.size()));
}

} // namespace p33r0x::dht