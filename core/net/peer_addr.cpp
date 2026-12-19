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

#include "net/peer_addr.h"

#include <arpa/inet.h> // inet_ntop

#include <algorithm>
#include <array>
#include <stdexcept>
#include <utility>

namespace p33r0x::net
{

namespace
{

// Append a 16-bit little-endian value.
void put_u16_le(std::vector<uint8_t>& out, uint16_t v)
{
    out.push_back(static_cast<uint8_t>(v & 0xff));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
}

// Append a 64-bit little-endian value.
void put_u64_le(std::vector<uint8_t>& out, uint64_t v)
{
    for (int shift = 0; shift < 64; shift += 8)
        out.push_back(static_cast<uint8_t>((v >> shift) & 0xff));
}

// Read a 16-bit little-endian value at `off` (the caller has checked bounds).
uint16_t get_u16_le(std::span<const uint8_t> data, std::size_t off)
{ return static_cast<uint16_t>(data[off]) | (static_cast<uint16_t>(data[off + 1]) << 8); }

// Read a 64-bit little-endian value at `off` (the caller has checked bounds).
uint64_t get_u64_le(std::span<const uint8_t> data, std::size_t off)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
        v |= static_cast<uint64_t>(data[off + static_cast<std::size_t>(i)]) << (i * 8);
    return v;
}

} // namespace

bool encode_peer_addr_value(const PeerAddrValue& value, std::vector<uint8_t>& out)
{
    if (value.family != 4 && value.family != 6)
        return false;
    out.clear();
    out.reserve(kPeerAddrValueSize);
    out.push_back(value.family);
    out.insert(out.end(), value.addr.begin(), value.addr.end());
    put_u16_le(out, value.port);
    put_u64_le(out, value.ts);
    return true;
}

bool decode_peer_addr_value(std::span<const uint8_t> data, PeerAddrValue& out)
{
    if (data.size() < kPeerAddrValueSize)
        return false;
    const uint8_t family = data[0];
    if (family != 4 && family != 6)
        return false;
    PeerAddrValue parsed{};
    parsed.family = family;
    std::copy(data.begin() + 1, data.begin() + 1 + 16, parsed.addr.begin());
    parsed.port = get_u16_le(data, 17);
    parsed.ts   = get_u64_le(data, 19);
    out         = parsed; // trivially copyable: no move needed
    return true;
}

std::string peer_addr_host(const PeerAddrValue& value)
{
    std::array<char, INET6_ADDRSTRLEN> buf{};
    const char*                        result = nullptr;
    if (value.family == 4)
    {
        result = ::inet_ntop(AF_INET, value.addr.data(), buf.data(), buf.size());
    }
    else if (value.family == 6)
    {
        result = ::inet_ntop(AF_INET6, value.addr.data(), buf.data(), buf.size());
    }
    if (result == nullptr)
    {
        return {};
    }
    return std::string(buf.data());
}

dht::Record make_addr_record(const crypto::KeyPair& owner, const ObservedAddr& observed, uint64_t now_ms, uint64_t ttl_ms)
{
    if (observed.family != 4 && observed.family != 6)
        throw std::invalid_argument("make_addr_record: observed address needs family 4 or 6");
    PeerAddrValue value{};
    value.family = observed.family;
    value.addr   = observed.addr;
    value.port   = observed.port;
    value.ts     = now_ms;
    dht::Record record;
    record.key = dht::node_id_from_public_key(owner);
    record.pub = owner.pub_raw();                // the owner's key travels inside the record
    encode_peer_addr_value(value, record.value); // family validated above
    record.expires_at = now_ms + ttl_ms;
    record.sig        = owner.sign(record.signing_payload()); // key||pub||value
    return record;
}

std::optional<PeerAddrValue> lookup_peer_addr(dht::DhtNode&          node,
                                              const dht::NodeId&     peer_key,
                                              const crypto::KeyPair& peer_public,
                                              uint64_t               now_ms)
{
    const std::optional<dht::Record> found = node.lookup(peer_key);
    if (!found)
        return std::nullopt;
    const dht::Record& record = *found;
    // Ownership binding (audit): the record's signature must be valid under the
    // pub it carries, that pub must be the expected contact's key (cheap raw
    // compare — no second signature check), and the key must be the node_id
    // derived from pub (self-consistency for addr records). A first-writer
    // attack under the victim's node_id fails the pub compare; an overwrite by
    // a different key is rejected at the store (rpc_store).
    if (record.pub != peer_public.pub_raw())
        return std::nullopt; // not the expected owner's record
    if (!record.verify())
        return std::nullopt; // signature does not match the carried pub
    if (record.key != dht::node_id_from_public_key(record.pub))
        return std::nullopt; // key/pub mismatch (defense in depth)
    if (record.expired(now_ms))
        return std::nullopt;
    PeerAddrValue value{};
    if (!decode_peer_addr_value(record.value, value))
        return std::nullopt;
    return value;
}

} // namespace p33r0x::net