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

#include "onion/guard_store.h"

#include "i18n.h"
#include "net/tcp.h"
#include "onion/onion_chain.h"
#include "onion/onion_descriptor.h"

#include <algorithm>
#include <charconv>
#include <fstream>
#include <map>
#include <set>
#include <span>
#include <string_view>
#include <utility>

namespace p33r0x::onion
{
namespace
{

constexpr std::size_t kPubRawSize = 128;

std::string to_hex(std::span<const uint8_t> v)
{
    static constexpr std::string_view H = "0123456789abcdef";
    std::string                       s;
    s.reserve(v.size() * 2);
    for (const uint8_t b : v)
    {
        s.push_back(H[b >> 4]);
        s.push_back(H[b & 15]);
    }
    return s;
}

std::vector<uint8_t> from_hex(std::string_view h)
{
    if (h.size() % 2 != 0)
        return {};
    const auto val = [](const char c) -> int
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F')
            return 10 + (c - 'A');
        return -1;
    };
    std::vector<uint8_t> out;
    out.reserve(h.size() / 2);
    for (std::size_t i = 0; i < h.size(); i += 2)
    {
        const int hi = val(h[i]);
        const int lo = val(h[i + 1]);
        if (hi < 0 || lo < 0)
            return {};
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

// Audit L2 pattern (as the contacts name): reject C0 control characters and
// DEL — the host/ip are printed by the UI. Tab is the field separator and a
// newline ends the line, so neither can appear in a parsed field anyway.
bool valid_field(std::string_view s)
{
    if (s.empty() || s.size() > 255)
        return false;
    return std::ranges::all_of(s,
                               [](char c)
                               {
                                   const unsigned uc = static_cast<unsigned char>(c);
                                   return uc >= 0x20 && uc != 0x7f;
                               });
}

// Parse an unsigned integer (no exceptions); false on empty/garbage/overflow.
bool parse_u64(std::string_view s, uint64_t& out)
{
    const char*                   first = s.data();
    const char*                   last  = first + s.size();
    uint64_t                      v     = 0;
    const std::from_chars_result& res   = std::from_chars(first, last, v);
    if (res.ec != std::errc() || res.ptr != last)
        return false;
    out = v;
    return true;
}

} // namespace

bool GuardStore::save(const std::string& path) const
{
    std::ofstream f(path);
    if (!f)
        return false;
    f << "# p33r0x onion guards v1\n";
    for (const auto& g : guards_)
    {
        f << g.node_id.to_hex() << '\t' << to_hex(g.pub) << '\t' << g.onion_addr.host << '\t'
          << g.onion_addr.port << '\t' << g.advertised_ip << '\t' << g.selected_ms << '\n';
    }
    return static_cast<bool>(f);
}

bool GuardStore::load(const std::string& path)
{
    std::ifstream f(path);
    if (!f)
        return false;
    std::vector<OnionGuard> loaded;
    std::string             line;
    std::size_t             lineno = 0;
    while (std::getline(f, line))
    {
        lineno++;
        if (line.empty() || line[0] == '#')
            continue;
        // Split by \t into six fields; extra tabs are an error.
        std::vector<std::string_view> fields;
        fields.reserve(6);
        std::size_t start = 0;
        while (true)
        {
            const std::size_t tab = line.find('\t', start);
            if (tab == std::string::npos)
            {
                fields.push_back(std::string_view(line).substr(start));
                break;
            }
            fields.push_back(std::string_view(line).substr(start, tab - start));
            start = tab + 1;
        }
        if (fields.size() != 6)
            throw identity::IdentityError(
                    i18n::format(gettext("guards: damaged line {0} in {1}"), lineno, path));
        OnionGuard g;
        if (!dht::NodeId::from_hex(fields[0], g.node_id))
            throw identity::IdentityError(
                    i18n::format(gettext("guards: invalid node_id in line {0}"), lineno));
        g.pub = from_hex(fields[1]);
        if (g.pub.size() != kPubRawSize)
            throw identity::IdentityError(i18n::format(gettext("guards: invalid pub in line {0}"), lineno));
        if (!valid_field(fields[2]))
            throw identity::IdentityError(
                    i18n::format(gettext("guards: invalid onion host in line {0}"), lineno));
        g.onion_addr.host.assign(fields[2]);
        uint64_t port = 0;
        if (!parse_u64(fields[3], port) || port > 65535)
            throw identity::IdentityError(
                    i18n::format(gettext("guards: invalid onion port in line {0}"), lineno));
        g.onion_addr.port = static_cast<uint16_t>(port);
        if (!valid_field(fields[4]))
            throw identity::IdentityError(
                    i18n::format(gettext("guards: invalid advertised ip in line {0}"), lineno));
        g.advertised_ip.assign(fields[4]);
        if (!parse_u64(fields[5], g.selected_ms))
            throw identity::IdentityError(
                    i18n::format(gettext("guards: invalid selected_ms in line {0}"), lineno));
        loaded.push_back(std::move(g));
    }
    guards_ = std::move(loaded);
    return true;
}

void GuardStore::drop_expired(uint64_t now_ms, uint64_t ttl_ms)
{
    std::erase_if(guards_,
                  [now_ms, ttl_ms](const OnionGuard& g)
                  {
                      // Age counts from selected_ms; a guard selected in the
                      // future (clock skew) has age 0, not an underflow.
                      const uint64_t age = now_ms >= g.selected_ms ? now_ms - g.selected_ms : 0;
                      return age > ttl_ms;
                  });
}

void GuardStore::add(OnionGuard guard)
{
    for (auto& g : guards_)
    {
        if (g.node_id == guard.node_id)
        {
            g = std::move(guard); // replace in place
            return;
        }
    }
    guards_.push_back(std::move(guard));
}

bool GuardStore::contains(const dht::NodeId& node_id) const
{
    return std::any_of(
            guards_.begin(), guards_.end(), [&](const OnionGuard& g) { return g.node_id == node_id; });
}

std::vector<OnionGuard> ensure_guards(dht::DhtNode&                   node,
                                      const std::vector<dht::NodeId>& known_relays,
                                      GuardStore&                     store,
                                      std::size_t                     n,
                                      uint64_t                        ttl_ms,
                                      uint64_t                        now_ms)
{
    store.drop_expired(now_ms, ttl_ms);
    if (n == 0 || store.size() >= n || known_relays.empty())
        return store.guards(); // a copy

    // Resolve the candidates from the DHT (self-contained: signature +
    // node_id(pub) + expiry). A damaged record or a transient transport error
    // skips just that candidate — the set is best effort.
    std::vector<OnionHop>             candidates;
    std::map<dht::NodeId, OnionGuard> resolved;
    std::set<dht::NodeId>             seen;
    for (const dht::NodeId& relay : known_relays)
    {
        if (store.contains(relay) || !seen.insert(relay).second)
            continue;
        std::optional<ResolvedOnionDescriptor> desc;
        try
        {
            desc = resolve_onion_descriptor(node, relay, now_ms);
        }
        catch (const net::NetError&)
        {
            continue; // a flaky DHT peer: skip this candidate, keep the rest
        }
        if (!desc)
            continue;
        OnionGuard guard;
        guard.node_id       = relay;
        guard.pub           = desc->pub;
        guard.onion_addr    = desc->descriptor.onion_addr;
        guard.advertised_ip = desc->descriptor.advertised_ip;
        guard.selected_ms   = now_ms;
        resolved[relay]     = guard;
        candidates.push_back(OnionHop{ relay, guard.pub, guard.onion_addr, guard.advertised_ip });
    }

    // /24-diverse selection up to the deficit (select_onion_hops keeps the
    // order and returns a subset), then map the picked hops back to guards.
    const std::vector<OnionHop> picked = select_onion_hops(candidates, n - store.size());
    for (const OnionHop& hop : picked)
        store.add(resolved.at(hop.node_id));

    return store.guards(); // a copy
}

} // namespace p33r0x::onion