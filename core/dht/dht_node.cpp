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

#include "crypto/gost.h"
#include "log.h"

#include <algorithm>
#include <chrono>
#include <format>
#include <mutex>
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
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return table_.add_node(id, endpoint);
}

std::size_t DhtNode::join(const std::vector<NodeContact>& contacts)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    std::size_t                       added = 0;
    for (const NodeContact& c : contacts)
    {
        if (table_.add_node(c.id, c.endpoint))
            ++added;
    }
    return added;
}

const RoutingTable& DhtNode::routing_table() const
{ return table_; }

bool DhtNode::has_neighbor(const NodeId& id) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return table_.known(id);
}

const NodeId& DhtNode::local_id() const
{ return local_; }

const Endpoint& DhtNode::local_endpoint() const
{ return local_endpoint_; }

std::size_t DhtNode::store(const Record& record)
{
    if (record.expired(clock_()))
        return 0;

    // Replication targets: the k closest among the union of {local} and known
    // contacts. The local node is a candidate too, so it keeps a copy when it is
    // responsible. The candidate list is snapshotted under the lock; the STORE
    // round-trips then run outside it (a slow peer must not stall RPC dispatch).
    std::vector<NodeContact> candidates;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        candidates.push_back(NodeContact{ local_, local_endpoint_ });
        for (const NodeContact& c : table_.all_contacts())
            candidates.push_back(c);
    }
    sort_contacts_by_distance(candidates, record.key);

    const std::size_t targets  = std::min(k_, candidates.size());
    std::size_t       accepted = 0;
    for (std::size_t i = 0; i < targets; ++i)
    {
        if (candidates[i].id == local_)
        {
            const std::lock_guard<std::mutex> lock(mutex_);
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

    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto                        it = local_store_.find(key);
        if (it != local_store_.end() && !it->second.expired(now))
            return it->second; // a copy, taken under the lock
    }

    // Known contacts (id -> address), seeded from the routing table (snapshot).
    std::map<NodeId, Endpoint> known;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const NodeContact& c : table_.all_contacts())
            known[c.id] = c.endpoint;
    }
    std::set<NodeId> contacted;

    discover_peers(key, known, contacted);
    return fetch_from_closest(key, known, now);
}

std::size_t DhtNode::refresh()
{
    // A random target spreads the refresh across the identifier space.
    const std::vector<uint8_t> rb     = crypto::random_bytes(NodeId::kSize);
    const NodeId               target = NodeId::from_bytes(rb);

    std::map<NodeId, Endpoint> known;
    std::size_t                size_before = 0;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        size_before = table_.size();
        for (const NodeContact& c : table_.all_contacts())
            known[c.id] = c.endpoint;
    }
    if (known.empty())
        return 0; // nothing to query

    std::set<NodeId> contacted;
    discover_peers(target, known, contacted);

    std::size_t added      = 0;
    std::size_t size_after = 0;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        size_after = table_.size();
        added      = size_after > size_before ? size_after - size_before : 0;
    }
    // Operational telemetry (plain English, outside the lock): a growing
    // table is the seed doing its job; an unchanged one is Debug detail.
    if (added > 0)
        log::info(std::format("dht: refresh: +{} neighbors (table {})", added, size_after));
    else if (log::enabled(log::Level::Debug))
        log::debug(std::format("dht: refresh: no new neighbors (table {})", size_after));
    return added;
}

std::size_t DhtNode::replicate_stored()
{
    // Snapshot the non-expired records under the lock; store() then re-replicates
    // each to the current k closest nodes with its network I/O outside the lock.
    std::vector<Record> records;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const uint64_t                    now = clock_();
        // Purge expired records while iterating: they are never served, and
        // keeping them grows the store without bound from legit traffic.
        for (auto it = local_store_.begin(); it != local_store_.end();)
        {
            if (it->second.expired(now))
            {
                it = local_store_.erase(it);
            }
            else
            {
                records.push_back(it->second);
                ++it;
            }
        }
    }
    std::size_t accepted = 0;
    for (const Record& r : records)
        accepted += store(r);
    // Operational telemetry (plain English): replication progress. A record
    // kept only locally is fine (the seed is the anchor), so zero remote
    // copies is Debug detail, not a warning.
    if (!records.empty())
    {
        if (accepted > 0)
            log::info(std::format(
                    "dht: replication: {} copies accepted ({} records)", accepted, records.size()));
        else if (log::enabled(log::Level::Debug))
            log::debug(std::format("dht: replication: no remote copies ({} records)", records.size()));
    }
    return accepted;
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
            // The FIND_NODE round-trip runs outside the lock; the discovered
            // nodes are added to the table under it. `known`/`contacted` are
            // local to this call, so they need no lock.
            const std::vector<NodeContact> found = transport_.find_nodes(c, key, k_);
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                for (const NodeContact& f : found)
                    table_.add_node(f.id, f.endpoint);
            }
            for (const NodeContact& f : found)
            {
                if (!known.contains(f.id))
                {
                    known[f.id] = f.endpoint;
                    progress    = true;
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
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return local_store_.contains(key);
}

const Record* DhtNode::find_local(const NodeId& key) const
{
    // Inspection accessor: returns a pointer into local_store_ without a lock
    // (a lock could not outlive the returned pointer). Single-threaded use only;
    // for a thread-safe read use lookup().
    const auto it = local_store_.find(key);
    return it == local_store_.end() ? nullptr : &it->second;
}

std::size_t DhtNode::local_record_count() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return local_store_.size();
}

std::vector<NodeContact> DhtNode::rpc_find_nodes(const NodeId& target, std::size_t k) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return table_.closest_contacts(target, k);
}

bool DhtNode::rpc_store(const Record& record)
{
    if (record.expired(clock_()))
        return false;
    // Untrusted-input caps (memory-exhaustion protection): the RPC Store is
    // open to any peer, so bound the value size and the record count. A
    // refresh of an existing key is always allowed.
    if (record.value.size() > kMaxRecordValueSize)
        return false;
    // Ownership (audit): the record must carry a valid signature under its own
    // pub. An existing key may only be refreshed by the same owner (same pub)
    // — first-writer-wins — so no peer can destroy or poison someone else's
    // record with a self-signature. The check runs outside the lock (crypto).
    if (!record.verify())
        return false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto                        it = local_store_.find(record.key);
        if (it != local_store_.end())
        {
            if (it->second.pub != record.pub)
                return false; // a different owner may not overwrite this key
        }
        else if (local_store_.size() >= kMaxStoredRecords)
        {
            return false; // new key, store full
        }
        local_store_[record.key] = record;
    }
    // Operational telemetry (plain English, outside the lock): the local
    // store gained a record (key prefix only).
    if (log::enabled(log::Level::Debug))
        log::debug(std::format("dht: stored record (key {})", record.key.to_hex().substr(0, 16)));
    return true;
}

bool DhtNode::rpc_get(const NodeId& key, Record& out) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto                        it = local_store_.find(key);
    if (it == local_store_.end())
        return false;
    if (it->second.expired(clock_()))
        return false;
    out = it->second;
    return true;
}

} // namespace p33r0x::dht