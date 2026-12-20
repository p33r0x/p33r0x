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

#include "onion/onion_chain.h"

#include "protocol/protocol.h"

#include <algorithm>
#include <stdexcept>
#include <string>
#include <vector>

namespace p33r0x::onion
{

namespace
{

// The /24 diversity key of an advertised IP: for an IPv4 dotted-quad, the
// first three octets; otherwise the whole string (best effort, ONION §8.1).
std::string diversity_key(const std::string& ip)
{
    std::size_t dots = 0;
    for (const char c : ip)
        if (c == '.')
            ++dots;
    if (dots != 3)
        return ip; // IPv6 / hostname: no /24 dedup, best effort
    std::size_t pos = 0;
    for (int d = 0; d < 3; ++d)
        pos = ip.find('.', pos) + 1; // just after the (d+1)-th dot
    return ip.substr(0, pos - 1);    // the /24 prefix
}

} // namespace

std::vector<uint8_t> build_onion_packet(const std::vector<OnionHop>& hops,
                                        std::span<const uint8_t>     payload,
                                        const dht::Endpoint&         final_dest)
{
    const std::size_t n = hops.size();
    if (n == 0)
        throw std::invalid_argument("onion: need at least one hop");
    // A layer's on-wire overhead: the clear header + the AEAD tag.
    constexpr std::size_t kLayerOverhead = kLayerHeaderSize + protocol::kTagSize; // 180
    // The next hop of layer i (0-based): hops[i+1] for all but the innermost,
    // which forwards to final_dest (the intro point / recipient).
    const auto next_hop_of = [&](std::size_t i) -> const dht::Endpoint&
    { return (i + 1 < n) ? hops[i + 1].onion_addr : final_dest; };

    // relay_data sizes: host_len(u8) || host || port(u16 LE).
    std::vector<std::size_t> rd(n);
    std::size_t              sum_rd = 0;
    for (std::size_t i = 0; i < n; ++i)
    {
        rd[i] = 1 + next_hop_of(i).host.size() + 2;
        sum_rd += rd[i];
    }
    // The outermost block fills the packet; all the slack is the innermost
    // layer's padding. If the pieces do not fit, the payload must be
    // fragmented (the session layer, §13).
    const std::size_t outer_block = kPacketSize - kLayerHeaderSize - protocol::kTagSize; // 1052
    const std::size_t overhead    = sum_rd + (kLayerOverhead * (n - 1)) + payload.size();
    if (overhead > outer_block)
        throw std::invalid_argument("onion: payload too large for this hop count");
    const std::size_t total_padding = outer_block - overhead;

    // Block sizes inside-out: the innermost holds all the slack; block[i] =
    // relay_data + the next layer (overhead + block[i+1]).
    std::vector<std::size_t> block(n);
    block[n - 1] = rd[n - 1] + payload.size() + total_padding;
    for (std::size_t i = n - 1; i-- > 0;)
        block[i] = rd[i] + kLayerOverhead + block[i + 1];

    // Cumulative wrap, inside-out (wrap_layer: a fresh eph + nonce per layer).
    std::vector<uint8_t> inner(payload.begin(), payload.end());
    for (std::size_t i = n; i-- > 0;)
    {
        const crypto::KeyPair hop_pub = crypto::KeyPair::public_from_raw(hops[i].pub);
        inner                         = wrap_layer(
                static_cast<uint8_t>(i + 1), hop_pub, hops[i].node_id, next_hop_of(i), inner, block[i]);
    }
    return inner; // exactly kPacketSize bytes
}

std::vector<OnionHop> select_onion_hops(const std::vector<OnionHop>& candidates, std::size_t n)
{
    std::vector<OnionHop> selected;
    selected.reserve(std::min(n, candidates.size()));
    std::vector<bool>        taken(candidates.size(), false);
    std::vector<std::string> used_keys;
    // First pass: candidates with a distinct /24, in order.
    for (std::size_t i = 0; i < candidates.size() && selected.size() < n; ++i)
    {
        const std::string key = diversity_key(candidates[i].advertised_ip);
        if (std::find(used_keys.begin(), used_keys.end(), key) == used_keys.end())
        {
            used_keys.push_back(key);
            taken[i] = true;
            selected.push_back(candidates[i]);
        }
    }
    // Best effort: fill the rest with the untaken candidates (duplicates OK).
    for (std::size_t i = 0; i < candidates.size() && selected.size() < n; ++i)
    {
        if (!taken[i])
        {
            taken[i] = true;
            selected.push_back(candidates[i]);
        }
    }
    return selected;
}

} // namespace p33r0x::onion