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

#include "onion/onion_relay.h"

#include "log.h"
#include "onion/onion_packet.h"

#include <chrono>
#include <cstdint>
#include <format>
#include <string>
#include <vector>

namespace p33r0x::onion
{

OnionHopServer::OnionHopServer(const std::string&     host,
                               std::uint16_t          port,
                               const crypto::KeyPair& identity,
                               dht::NodeId            node_id,
                               OnionHopOptions        options) :
    socket_(net::UdpSocket::bind(host, port)), identity_(&identity), node_id_(node_id), options_(options)
{
    socket_.set_timeouts(0, options_.poll_ms);
    // The thread captures `this`; the object is non-movable, so the address
    // stays valid for the whole lifetime. identity_ is borrowed: the caller
    // keeps it alive for the server's whole life (the DhtMaintParams pattern).
    thread_ = std::thread([this] { run(); });
}

OnionHopServer::~OnionHopServer()
{ stop(); }

void OnionHopServer::stop()
{
    stop_.store(true);
    if (thread_.joinable())
        thread_.join();
    socket_.close();
}

void OnionHopServer::run()
{
    // A fixed 1 s window for the rate limit; run-loop-local (single-threaded),
    // so no atomics are needed for it.
    auto          window_start = std::chrono::steady_clock::now();
    std::uint64_t window_count = 0;
    while (!stop_.load())
    {
        std::vector<uint8_t> data;
        std::string          host;
        std::uint16_t        port    = 0;
        bool                 recv_ok = false;
        try
        {
            recv_ok = socket_.recv_from(data, host, port);
        }
        catch (const net::NetError&)
        {
            break; // a receive socket error: the server is gone
        }
        if (!recv_ok)
            continue; // timeout: check stop_ again
        received_.fetch_add(1);

        // Rate limit: a fixed 1 s window; over the limit -> a silent drop.
        const auto now = std::chrono::steady_clock::now();
        if (std::chrono::duration_cast<std::chrono::milliseconds>(now - window_start).count() >= 1000)
        {
            window_start = now;
            window_count = 0;
        }
        if (options_.rate_limit_per_sec > 0 && window_count >= options_.rate_limit_per_sec)
        {
            dropped_.fetch_add(1);
            continue;
        }
        ++window_count;

        // An onion packet is exactly kPacketSize; anything else is not ours.
        if (data.size() != kPacketSize)
        {
            dropped_.fetch_add(1);
            continue;
        }
        // Peel our layer; a failure (a wrong key / tampering / corruption) ->
        // a silent drop (never answer garbage, ONION §9).
        dht::Endpoint        next_hop;
        std::vector<uint8_t> inner;
        if (!peel(*identity_, node_id_, data, next_hop, inner))
        {
            dropped_.fetch_add(1);
            continue;
        }
        // Forward the inner to the next hop (stateless, best-effort).
        try
        {
            socket_.send_to(next_hop.host, next_hop.port, inner);
        }
        catch (const net::NetError&)
        {
            dropped_.fetch_add(1);
            continue;
        }
        forwarded_.fetch_add(1);
        // Operational telemetry (plain English): receive/forward, Debug level.
        if (log::enabled(log::Level::Debug))
        {
            log::debug(std::format(
                    "onion: forwarded {} B from {}:{} to {}:{}", inner.size(), host, port, next_hop.host, next_hop.port));
        }
    }
}

} // namespace p33r0x::onion