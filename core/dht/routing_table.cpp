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

#include "dht/routing_table.h"

#include <algorithm>

namespace p33r0x::dht
{

RoutingTable::RoutingTable(NodeId local, std::size_t k) :
    local_(local), k_(k), buckets_(static_cast<std::size_t>(kNumBuckets))
{
}

std::size_t RoutingTable::bucket_of(const NodeId& id) const
{
    // common_prefix_bits is 0..255 for distinct nodes; 256 (identical) is
    // clamped defensively (add_node rejects the local ID before calling this).
    const int cp = common_prefix_bits(local_, id);
    return static_cast<std::size_t>(std::clamp(cp, 0, kNumBuckets - 1));
}

bool RoutingTable::add_node(const NodeId& id, const Endpoint& endpoint)
{
    if (id == local_)
        return false;
    std::vector<Entry>& bucket = buckets_[bucket_of(id)];
    for (Entry& e : bucket)
    {
        if (e.id == id)
        {
            e.last_seen = ++tick_;
            e.endpoint  = endpoint; // the address may have changed since last seen
            return true;
        }
    }
    if (bucket.size() < k_)
    {
        bucket.push_back(Entry{ id, endpoint, ++tick_ });
        ++size_;
        return true;
    }
    // Bucket full: evict the least recently seen node (simplified Kademlia —
    // the real protocol pings the oldest entry first; that needs transport).
    const auto oldest = std::min_element(bucket.begin(),
                                         bucket.end(),
                                         [](const Entry& a, const Entry& b)
                                         { return a.last_seen < b.last_seen; });
    *oldest           = Entry{ id, endpoint, ++tick_ };
    return true;
}

bool RoutingTable::remove_node(const NodeId& id)
{
    if (id == local_)
        return false;
    std::vector<Entry>& bucket = buckets_[bucket_of(id)];
    const auto          it =
            std::find_if(bucket.begin(), bucket.end(), [&id](const Entry& e) { return e.id == id; });
    if (it == bucket.end())
        return false;
    bucket.erase(it);
    --size_;
    return true;
}

bool RoutingTable::known(const NodeId& id) const
{
    if (id == local_)
        return false;
    const std::vector<Entry>& bucket = buckets_[bucket_of(id)];
    return std::any_of(bucket.begin(), bucket.end(), [&id](const Entry& e) { return e.id == id; });
}

std::vector<NodeContact> RoutingTable::all_contacts() const
{
    std::vector<NodeContact> all;
    all.reserve(size_);
    for (const std::vector<Entry>& bucket : buckets_)
        for (const Entry& e : bucket)
            all.push_back(NodeContact{ e.id, e.endpoint });
    return all;
}

std::vector<NodeContact> RoutingTable::closest_contacts(const NodeId& target, std::size_t k) const
{
    std::vector<NodeContact> all = all_contacts();
    // Sort by XOR distance to the target (array < is lexicographic big-endian).
    std::sort(all.begin(),
              all.end(),
              [&target](const NodeContact& a, const NodeContact& b)
              { return xor_distance(a.id, target) < xor_distance(b.id, target); });
    if (all.size() > k)
        all.resize(k);
    return all;
}

} // namespace p33r0x::dht