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

#include "onion/onion_descriptor.h"

#include "crypto/gost.h"

#include <stdexcept>
#include <utility>

namespace p33r0x::onion
{

namespace
{

// The domain tag of the onion-descriptor record key namespace (the
// "p33r0x/nodeid/v1" pattern: separates key spaces so an identity node_id can
// never collide with another record's key). ONION.md sec. 10.
constexpr std::string_view kOnionKeyTag = "p33r0x/onion/v1";

// Little-endian u16 codec (local to this module, as in peer_addr.cpp).
void put_u16_le(std::vector<uint8_t>& out, uint16_t v)
{
    out.push_back(static_cast<uint8_t>(v & 0xff));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
}

uint16_t get_u16_le(std::span<const uint8_t> data, std::size_t off)
{ return static_cast<uint16_t>(data[off] | (static_cast<uint16_t>(data[off + 1]) << 8)); }

} // namespace

dht::NodeId onion_descriptor_key(const dht::NodeId& node_id)
{
    // streebog-256(tag || node_id): a separate key namespace, so a relay's
    // descriptor does not collide with its addr record (one value per key).
    std::vector<uint8_t> input;
    input.reserve(kOnionKeyTag.size() + dht::NodeId::kSize);
    input.insert(input.end(), kOnionKeyTag.begin(), kOnionKeyTag.end());
    input.insert(input.end(), node_id.bytes().begin(), node_id.bytes().end());
    return dht::NodeId::from_data(input);
}

bool encode_onion_descriptor(const OnionDescriptor& descriptor, std::vector<uint8_t>& out)
{
    if (descriptor.onion_addr.host.size() > 255 || descriptor.advertised_ip.size() > 255)
        return false;
    out.clear();
    // onion_addr: host_len(u8) || host || port(u16 LE)
    out.push_back(static_cast<uint8_t>(descriptor.onion_addr.host.size()));
    out.insert(out.end(), descriptor.onion_addr.host.begin(), descriptor.onion_addr.host.end());
    put_u16_le(out, descriptor.onion_addr.port);
    // advertised_ip: ip_len(u8) || ip
    out.push_back(static_cast<uint8_t>(descriptor.advertised_ip.size()));
    out.insert(out.end(), descriptor.advertised_ip.begin(), descriptor.advertised_ip.end());
    return true;
}

bool decode_onion_descriptor(std::span<const uint8_t> data, OnionDescriptor& out)
{
    OnionDescriptor parsed{};
    std::size_t     off = 0;
    if (off + 1 > data.size())
        return false;
    const std::size_t hlen = data[off];
    ++off;
    if (off + hlen + 2 > data.size())
        return false;
    const auto host_view = data.subspan(off, hlen);
    parsed.onion_addr.host.assign(host_view.begin(), host_view.end());
    off += hlen;
    parsed.onion_addr.port = get_u16_le(data, off);
    off += 2;
    if (off + 1 > data.size())
        return false;
    const std::size_t iplen = data[off];
    ++off;
    if (off + iplen > data.size())
        return false;
    const auto ip_view = data.subspan(off, iplen);
    parsed.advertised_ip.assign(ip_view.begin(), ip_view.end());
    out = std::move(parsed);
    return true;
}

dht::Record make_onion_descriptor_record(const crypto::KeyPair& owner,
                                         const OnionDescriptor& descriptor,
                                         uint64_t               now_ms,
                                         uint64_t               ttl_ms)
{
    dht::Record record;
    record.key = onion_descriptor_key(dht::node_id_from_public_key(owner));
    record.pub = owner.pub_raw(); // the owner's key travels inside the record
    if (!encode_onion_descriptor(descriptor, record.value))
        throw std::invalid_argument("make_onion_descriptor_record: descriptor host/ip too long");
    record.expires_at = now_ms + ttl_ms;
    record.sig        = owner.sign(record.signing_payload()); // key||pub||value
    return record;
}

std::optional<ResolvedOnionDescriptor> resolve_onion_descriptor(dht::DhtNode&      node,
                                                                const dht::NodeId& node_id,
                                                                uint64_t           now_ms)
{
    const std::optional<dht::Record> found = node.lookup(onion_descriptor_key(node_id));
    if (!found)
        return std::nullopt;
    const dht::Record& record = *found;
    // Self-contained ownership binding (no contact key): the signature must be
    // valid under the pub the record carries, and that pub must yield the
    // expected node_id. A first-writer attack under the victim's derived key
    // fails the node_id(pub) compare (the attacker cannot forge the pub's hash).
    if (!record.verify())
        return std::nullopt; // signature does not match the carried pub
    if (dht::node_id_from_public_key(record.pub) != node_id)
        return std::nullopt; // not the expected owner's record
    if (record.expired(now_ms))
        return std::nullopt;
    ResolvedOnionDescriptor resolved;
    resolved.pub = record.pub;
    if (!decode_onion_descriptor(record.value, resolved.descriptor))
        return std::nullopt;
    return resolved;
}

std::optional<OnionDescriptor> lookup_onion_descriptor(dht::DhtNode&          node,
                                                       const dht::NodeId&     peer_key,
                                                       const crypto::KeyPair& peer_public,
                                                       uint64_t               now_ms)
{
    const std::optional<ResolvedOnionDescriptor> resolved =
            resolve_onion_descriptor(node, peer_key, now_ms);
    if (!resolved)
        return std::nullopt;
    // Contact binding (as lookup_peer_addr): the resolved owner must be the
    // expected contact's key, not merely some key that hashes to peer_key.
    if (resolved->pub != peer_public.pub_raw())
        return std::nullopt;
    return resolved->descriptor;
}

} // namespace p33r0x::onion