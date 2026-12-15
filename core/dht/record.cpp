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

#include "dht/record.h"

#include <algorithm>
#include <array>
#include <utility>

namespace p33r0x::dht
{
namespace
{

// Little-endian byte helpers (local to dht; the layer does not depend on
// the protocol module).
void push_u32_le(std::vector<uint8_t>& v, uint32_t x)
{
    for (int i = 0; i < 4; ++i)
        v.push_back(static_cast<uint8_t>(x >> (8 * i)));
}

void push_u64_le(std::vector<uint8_t>& v, uint64_t x)
{
    for (int i = 0; i < 8; ++i)
        v.push_back(static_cast<uint8_t>(x >> (8 * i)));
}

uint32_t read_u32_le(const uint8_t* p)
{
    uint32_t x = 0;
    for (int i = 3; i >= 0; --i)
        x = (x << 8) | p[i];
    return x;
}

uint64_t read_u64_le(const uint8_t* p)
{
    uint64_t x = 0;
    for (int i = 7; i >= 0; --i)
        x = (x << 8) | p[i];
    return x;
}

} // namespace

std::vector<uint8_t> Record::signing_payload() const
{
    std::vector<uint8_t> p;
    const auto&          k = key.bytes();
    p.reserve(NodeId::kSize + value.size());
    p.insert(p.end(), k.begin(), k.end());
    p.insert(p.end(), value.begin(), value.end());
    return p;
}

bool Record::expired(uint64_t now_ms) const
{ return expires_at != 0 && now_ms > expires_at; }

bool Record::verify(const crypto::KeyPair& owner_pub) const
{
    try
    {
        return owner_pub.verify(signing_payload(), sig);
    }
    catch (const crypto::CryptoError&)
    {
        return false;
    }
}

std::vector<uint8_t> Record::to_wire() const
{
    const auto&          k = key.bytes();
    std::vector<uint8_t> w;
    w.reserve(NodeId::kSize + 4 + value.size() + 4 + sig.size() + 8);
    w.insert(w.end(), k.begin(), k.end());
    push_u32_le(w, static_cast<uint32_t>(value.size()));
    w.insert(w.end(), value.begin(), value.end());
    push_u32_le(w, static_cast<uint32_t>(sig.size()));
    w.insert(w.end(), sig.begin(), sig.end());
    push_u64_le(w, expires_at);
    return w;
}

bool Record::from_wire(std::span<const uint8_t> data, Record& out)
{
    // Layout: key(32) || value_len(u32 LE) || value || sig_len(u32 LE) ||
    //         sig || expires_at(u64 LE).
    constexpr std::size_t kKeyPlusVlen = NodeId::kSize + 4;
    if (data.size() < kKeyPlusVlen + 4 + 8) // minimum: empty value and sig
        return false;
    Record                             r;
    std::array<uint8_t, NodeId::kSize> karr{};
    std::copy_n(data.begin(), NodeId::kSize, karr.begin());
    r.key = NodeId::from_bytes(karr);

    const std::size_t vlen = read_u32_le(data.subspan(NodeId::kSize, 4).data());
    // value must leave room for sig_len(4) + expires(8).
    if (vlen > data.size() - (kKeyPlusVlen + 4 + 8))
        return false;
    const std::span<const uint8_t> value_view = data.subspan(kKeyPlusVlen, vlen);
    r.value.assign(value_view.begin(), value_view.end());

    const std::size_t sig_len_off = kKeyPlusVlen + vlen;
    const std::size_t slen        = read_u32_le(data.subspan(sig_len_off, 4).data());
    if (slen > data.size() - (sig_len_off + 4 + 8))
        return false;
    const std::span<const uint8_t> sig_view = data.subspan(sig_len_off + 4, slen);
    r.sig.assign(sig_view.begin(), sig_view.end());

    const std::size_t exp_off = sig_len_off + 4 + slen;
    r.expires_at              = read_u64_le(data.subspan(exp_off, 8).data());
    if (data.size() != exp_off + 8) // exact size, no trailing garbage
        return false;

    out = std::move(r);
    return true;
}

} // namespace p33r0x::dht