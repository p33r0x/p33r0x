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

#include "onion/onion_packet.h"

#include "crypto/gost.h"
#include "protocol/protocol.h"

#include <string>

namespace p33r0x::onion
{

namespace
{

// The layer header layout (ONION §5, step 3):
// eph_pub(128) || ver(1) || hop(1) || block_len(u16 LE) || nonce(16).
constexpr std::size_t kVerOffset   = protocol::kPublicKeySize; // 128
constexpr std::size_t kHopOffset   = kVerOffset + 1;           // 129
constexpr std::size_t kBlockLenOff = kHopOffset + 1;           // 130
constexpr std::size_t kNonceOff    = kBlockLenOff + 2;         // 132

// The Endpoint wire format (as in DHT): host_len(u8) || host || port(u16 LE).
void push_endpoint(std::vector<uint8_t>& v, const dht::Endpoint& ep)
{
    v.push_back(static_cast<uint8_t>(ep.host.size()));
    v.insert(v.end(), ep.host.begin(), ep.host.end());
    v.push_back(static_cast<uint8_t>(ep.port & 0xff));
    v.push_back(static_cast<uint8_t>((ep.port >> 8) & 0xff));
}

bool read_endpoint(std::span<const uint8_t> data, std::size_t& off, dht::Endpoint& out)
{
    if (off + 1 > data.size())
        return false;
    const std::size_t hlen = data[off];
    ++off;
    if (off + hlen + 2 > data.size())
        return false;
    const auto host_view = data.subspan(off, hlen);
    out.host.assign(host_view.begin(), host_view.end());
    off += hlen;
    out.port = static_cast<uint16_t>(data[off] | (data[off + 1] << 8));
    off += 2;
    return true;
}

} // namespace

const std::vector<uint8_t>& circuit_salt()
{
    static const std::string          kDomain = "p33r0x onion v1 circuit salt";
    static const std::vector<uint8_t> salt    = crypto::streebog256(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(kDomain.data()), kDomain.size()));
    return salt;
}

std::vector<uint8_t> wrap_layer(uint8_t                  hop_index,
                                const crypto::KeyPair&   hop_pub,
                                const dht::NodeId&       hop_node_id,
                                const dht::Endpoint&     next_hop,
                                std::span<const uint8_t> inner,
                                std::size_t              block_len)
{
    // block = relay_data(next_hop) || inner || zero-padding up to block_len.
    std::vector<uint8_t> block;
    push_endpoint(block, next_hop);
    if (block.size() + inner.size() > block_len)
        throw crypto::CryptoError("onion: inner + relay_data does not fit in block_len");
    block.insert(block.end(), inner.begin(), inner.end());
    block.resize(block_len, 0);

    // A fresh ephemeral key pair + nonce per layer (ONION §8.3: per-packet).
    const crypto::KeyPair      eph     = crypto::KeyPair::generate();
    const std::vector<uint8_t> eph_pub = eph.pub_raw();
    const auto                 nonce   = random_nonce();

    // The header is the AAD: eph_pub || ver || hop || block_len || nonce.
    std::vector<uint8_t> header;
    header.reserve(kLayerHeaderSize);
    header.insert(header.end(), eph_pub.begin(), eph_pub.end());
    header.push_back(kLayerVersion);
    header.push_back(hop_index);
    header.push_back(static_cast<uint8_t>(block_len & 0xff));
    header.push_back(static_cast<uint8_t>((block_len >> 8) & 0xff));
    header.insert(header.end(), nonce.begin(), nonce.end());

    const LayerKeys keys =
            derive_layer_keys(eph, hop_pub, hop_index, hop_node_id, eph_pub, circuit_salt());
    const std::vector<uint8_t> ct_tag = seal_layer(keys, nonce, header, block);

    std::vector<uint8_t> layer;
    layer.reserve(header.size() + ct_tag.size());
    layer.insert(layer.end(), header.begin(), header.end());
    layer.insert(layer.end(), ct_tag.begin(), ct_tag.end());
    return layer;
}

bool peel(const crypto::KeyPair&   my_priv,
          const dht::NodeId&       my_node_id,
          std::span<const uint8_t> packet,
          dht::Endpoint&           next_hop,
          std::vector<uint8_t>&    inner_1232)
{
    // At least the header + a tag must be present.
    if (packet.size() < kLayerHeaderSize + protocol::kTagSize)
        return false;
    if (packet[kVerOffset] != kLayerVersion)
        return false; // an unknown layer version
    const std::size_t block_len =
            static_cast<std::size_t>(packet[kBlockLenOff] | (packet[kBlockLenOff + 1] << 8));
    // The sealed ct||tag must fit in the packet.
    if (kLayerHeaderSize + block_len + protocol::kTagSize > packet.size())
        return false;

    const std::span<const uint8_t> eph_pub(packet.data(), protocol::kPublicKeySize);
    const std::span<const uint8_t> nonce(packet.data() + kNonceOff, protocol::kNonceSize);
    const std::span<const uint8_t> aad(packet.data(), kLayerHeaderSize);
    const std::span<const uint8_t> ct_tag(packet.data() + kLayerHeaderSize, block_len + protocol::kTagSize);

    // Derive the layer keys (ECDH-symmetric with the builder's) and open. A
    // tag mismatch (a wrong key / tampering / corruption) -> CryptoError ->
    // false: the caller drops the packet silently (no oracle, ONION §9).
    std::vector<uint8_t> block;
    try
    {
        const crypto::KeyPair eph_pub_key = crypto::KeyPair::public_from_raw(eph_pub);
        const LayerKeys       keys        = derive_layer_keys(
                my_priv, eph_pub_key, packet[kHopOffset], my_node_id, eph_pub, circuit_salt());
        block = open_layer(keys, nonce, aad, ct_tag);
    }
    catch (const crypto::CryptoError&)
    {
        return false; // not my packet / tampered / malformed key
    }

    // relay_data (the next-hop Endpoint) at the front, then the inner.
    const std::span<const uint8_t> block_view(block);
    std::size_t                    off = 0;
    if (!read_endpoint(block_view, off, next_hop))
        return false;
    const auto inner_view = block_view.subspan(off);
    inner_1232.assign(inner_view.begin(), inner_view.end());
    repad_to(inner_1232, kPacketSize); // the fixed size along the chain
    return true;
}

} // namespace p33r0x::onion