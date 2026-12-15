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

#include "dht/dht_node.h"

#include <algorithm>
#include <chrono>
#include <utility>

namespace p33r0x::dht
{

namespace
{

// Wall-clock milliseconds since the epoch — the default node clock. Record
// expiry uses absolute deadlines, so the system (not steady) clock is right.
uint64_t system_now_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

// Sort contacts by the XOR distance of their identifier to `target`, nearest
// first. The comparator matches RoutingTable::closest_contacts (lexicographic
// big-endian array <).
void sort_contacts_by_distance(std::vector<NodeContact>& contacts, const NodeId& target)
{
    std::sort(contacts.begin(),
              contacts.end(),
              [&target](const NodeContact& a, const NodeContact& b)
              { return xor_distance(a.id, target) < xor_distance(b.id, target); });
}

} // namespace

DhtNode::DhtNode(NodeId local, Transport& transport, std::size_t k, Clock clock, Endpoint local_endpoint) :
    local_(local),
    transport_(transport),
    table_(local_, k),
    k_(k),
    clock_(clock ? std::move(clock) : Clock{ system_now_ms }),
    local_endpoint_(std::move(local_endpoint))
{
}

bool DhtNode::add_neighbor(const NodeId& id, const Endpoint& endpoint)
{ return table_.add_node(id, endpoint); }

std::size_t DhtNode::join(const std::vector<NodeContact>& contacts)
{
    std::size_t added = 0;
    for (const NodeContact& c : contacts)
    {
        if (table_.add_node(c.id, c.endpoint))
            ++added;
    }
    return added;
}

const RoutingTable& DhtNode::routing_table() const
{ return table_; }

const NodeId& DhtNode::local_id() const
{ return local_; }

const Endpoint& DhtNode::local_endpoint() const
{ return local_endpoint_; }

std::size_t DhtNode::store(const Record& record)
{
    if (record.expired(clock_()))
        return 0;

    // Replication targets: the k closest among the union of {local} and known contacts. The
    // local node is a candidate too, so it keeps a copy when it is responsible.
    std::vector<NodeContact> candidates;
    candidates.push_back(NodeContact{ local_, local_endpoint_ });
    for (const NodeContact& c : table_.all_contacts())
        candidates.push_back(c);
    sort_contacts_by_distance(candidates, record.key);

    const std::size_t targets  = std::min(k_, candidates.size());
    std::size_t       accepted = 0;
    for (std::size_t i = 0; i < targets; ++i)
    {
        if (candidates[i].id == local_)
        {
            local_store_[record.key] = record;
        }
        else if (transport_.store(candidates[i], record))
        {
            ++accepted;
        }
    }
    return accepted;
}

std::optional<Record> DhtNode::lookup(const NodeId& key)
{
    const uint64_t now = clock_();

    const Record* local = find_local(key);
    if (local != nullptr && !local->expired(now))
        return *local;

    // Known contacts (id -> address), seeded from the routing table.
    std::map<NodeId, Endpoint> known;
    for (const NodeContact& c : table_.all_contacts())
        known[c.id] = c.endpoint;
    std::set<NodeId> contacted;

    discover_peers(key, known, contacted);
    return fetch_from_closest(key, known, now);
}

void DhtNode::discover_peers(const NodeId& key, std::map<NodeId, Endpoint>& known, std::set<NodeId>& contacted)
{
    for (int round = 0; round < kDefaultMaxRounds; ++round)
    {
        // The α closest not-yet-queried known contacts this round.
        std::vector<NodeContact> candidates;
        for (const auto& [id, endpoint] : known)
        {
            if (!contacted.contains(id))
                candidates.push_back(NodeContact{ id, endpoint });
        }
        if (candidates.empty())
            return;
        sort_contacts_by_distance(candidates, key);

        bool        progress = false;
        std::size_t queried  = 0;
        for (const NodeContact& c : candidates)
        {
            if (queried >= kDefaultAlpha)
                break;
            contacted.insert(c.id);
            ++queried;
            for (const NodeContact& found : transport_.find_nodes(c, key, k_))
            {
                table_.add_node(found.id, found.endpoint);
                if (!known.contains(found.id))
                {
                    known[found.id] = found.endpoint;
                    progress        = true;
                }
            }
        }
        if (!progress)
            return; // the graph stopped growing; no point in more rounds
    }
}

std::optional<Record> DhtNode::fetch_from_closest(const NodeId&                     key,
                                                  const std::map<NodeId, Endpoint>& known,
                                                  uint64_t                          now) const
{
    std::vector<NodeContact> targets;
    targets.reserve(known.size());
    for (const auto& [id, endpoint] : known)
        targets.push_back(NodeContact{ id, endpoint });
    sort_contacts_by_distance(targets, key);

    std::size_t tried = 0;
    for (const NodeContact& c : targets)
    {
        if (tried >= k_)
            break;
        ++tried;
        Record rec;
        if (transport_.get_record(c, key, rec) && rec.key == key && !rec.expired(now))
            return rec;
    }
    return std::nullopt;
}

bool DhtNode::has_local(const NodeId& key) const
{ return local_store_.contains(key); }

const Record* DhtNode::find_local(const NodeId& key) const
{
    const auto it = local_store_.find(key);
    return it == local_store_.end() ? nullptr : &it->second;
}

std::size_t DhtNode::local_record_count() const
{ return local_store_.size(); }

std::vector<NodeContact> DhtNode::rpc_find_nodes(const NodeId& target, std::size_t k) const
{ return table_.closest_contacts(target, k); }

bool DhtNode::rpc_store(const Record& record)
{
    if (record.expired(clock_()))
        return false;
    local_store_[record.key] = record;
    return true;
}

bool DhtNode::rpc_get(const NodeId& key, Record& out) const
{
    const auto it = local_store_.find(key);
    if (it == local_store_.end())
        return false;
    if (it->second.expired(clock_()))
        return false;
    out = it->second;
    return true;
}

} // namespace p33r0x::dht