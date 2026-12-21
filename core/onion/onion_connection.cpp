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

#include "onion/onion_connection.h"

#include "crypto/gost.h"
#include "net/udp_reliable.h"
#include "onion/onion_chain.h"

#include <chrono>
#include <stdexcept>
#include <utility>

namespace p33r0x::onion
{

namespace
{

uint64_t now_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

// The onion inner is [len u16 LE][arq_packet][padding]; recover the ARQ packet
// by the length prefix (see onion_wrap). False if the datagram is malformed.
bool extract_arq_packet(std::span<const uint8_t> data, net::ReliablePacket& pkt)
{
    if (data.size() < 2)
        return false;
    const std::size_t arq_len = data[0] | (static_cast<std::size_t>(data[1]) << 8);
    if (data.size() < 2 + arq_len)
        return false;
    return net::decode_reliable_packet(data.subspan(2, arq_len), pkt);
}

} // namespace

OnionConnection::OnionConnection(const std::string&           bind_host,
                                 std::uint16_t                bind_port,
                                 const std::vector<OnionHop>& hops,
                                 const dht::Endpoint&         peer_intro,
                                 OnionConnectionOptions       options) :
    socket_(net::UdpSocket::bind(bind_host, bind_port)),
    hops_(hops),
    peer_intro_(peer_intro),
    options_(options),
    arq_(options.rto_ms),
    next_keepalive_ms_(keepalive_delay())
{
    if (hops_.empty())
        throw std::invalid_argument("onion connection: need at least one hop");
    socket_.set_timeouts(0, options_.poll_ms);
    // The thread captures `this`; the object is non-movable, so the address
    // stays valid for the whole lifetime.
    thread_ = std::thread([this] { run(); });
}

OnionConnection::OnionConnection(const std::string&     bind_host,
                                 std::uint16_t          bind_port,
                                 PeerRouteResolver      resolver,
                                 OnionConnectionOptions options) :
    socket_(net::UdpSocket::bind(bind_host, bind_port)),
    resolver_(std::move(resolver)),
    peer_known_(false),
    options_(options),
    arq_(options.rto_ms),
    next_keepalive_ms_(keepalive_delay())
{
    // Passive side: the route is discovered from the first datagram (run()).
    socket_.set_timeouts(0, options_.poll_ms);
    thread_ = std::thread([this] { run(); });
}

OnionConnection::~OnionConnection()
{
    stop_.store(true);
    cv_.notify_all(); // wake a recv() blocked on the delivery queue
    if (thread_.joinable())
        thread_.join();
    socket_.close();
}

void OnionConnection::send(std::span<const uint8_t> message)
{
    if (message.size() > net::kMaxReliablePayload)
        throw std::invalid_argument("onion connection: message too large for ARQ");
    std::vector<uint8_t> onion_packet;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!peer_known_)
            throw std::logic_error("onion connection: passive side not yet established");
        const std::vector<uint8_t> arq_packet = arq_.prepare_send(message, now_ms());
        onion_packet                          = onion_wrap(arq_packet);
        // Any traffic refreshes the NAT mapping: push the keepalive back.
        next_keepalive_ms_ = now_ms() + keepalive_delay();
    }
    // Best-effort send (outside the mutex; the kernel serialises sendto). The
    // ARQ retransmits if it is lost.
    try
    {
        socket_.send_to(hops_[0].onion_addr.host, hops_[0].onion_addr.port, onion_packet);
    }
    catch (const net::NetError&) // NOLINT(bugprone-empty-catch)
    {
        // The ARQ retransmits; nothing else to do here.
    }
}

bool OnionConnection::recv(std::vector<uint8_t>& message, int timeout_ms)
{
    std::unique_lock<std::mutex> lock(mutex_);
    const auto                   ready = [this] { return arq_.has_delivered() || stop_.load(); };
    if (timeout_ms > 0)
        cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready);
    else
        cv_.wait(lock, ready);
    return arq_.pop_delivered(message);
}

std::size_t OnionConnection::unacked_count()
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return arq_.unacked_count();
}

std::vector<uint8_t> OnionConnection::onion_wrap(std::span<const uint8_t> arq_packet)
{
    // Frame the ARQ packet with a 2-byte length prefix: onion delivers a
    // fixed-size padded packet (re-pad to kPacketSize) and neither the onion
    // nor the ARQ format carries the payload length, so the receiver
    // recovers the ARQ packet boundary from the prefix.
    std::vector<uint8_t> payload;
    payload.reserve(2 + arq_packet.size());
    payload.push_back(static_cast<uint8_t>(arq_packet.size() & 0xff));
    payload.push_back(static_cast<uint8_t>((arq_packet.size() >> 8) & 0xff));
    payload.insert(payload.end(), arq_packet.begin(), arq_packet.end());
    return build_onion_packet(hops_, payload, peer_intro_);
}

std::uint64_t OnionConnection::keepalive_delay() const
{
    std::uint64_t jitter = 0;
    if (options_.keepalive_jitter_ms > 0)
    {
        // A uniform value in [0, jitter] per keepalive: a fixed period
        // would be a recognisable traffic-analysis pattern (TA v1).
        const std::vector<uint8_t> r = crypto::random_bytes(8);
        std::uint64_t              v = 0;
        for (std::size_t i = 0; i < r.size(); ++i)
            v |= static_cast<std::uint64_t>(r[i]) << (8 * i);
        jitter = v % (options_.keepalive_jitter_ms + 1);
    }
    return options_.keepalive_interval_ms + jitter;
}

void OnionConnection::maybe_keepalive()
{
    if (options_.keepalive_interval_ms == 0)
        return; // the keepalive is disabled
    std::vector<uint8_t> packet;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const std::uint64_t               now = now_ms();
        if (!peer_known_ || now < next_keepalive_ms_)
            return;
        // The keepalive itself counts as activity: the next one is a full
        // interval (with a fresh jitter) away.
        next_keepalive_ms_ = now + keepalive_delay();
        packet             = onion_wrap(net::encode_reliable_keepalive());
    }
    // Best-effort send (outside the mutex; the kernel serialises sendto).
    try
    {
        socket_.send_to(hops_[0].onion_addr.host, hops_[0].onion_addr.port, packet);
        ++keepalives_sent_;
    }
    catch (const net::NetError&) // NOLINT(bugprone-empty-catch)
    {
        // best-effort: the next keepalive retries
    }
}

std::vector<std::vector<uint8_t>> OnionConnection::process_datagram(const net::ReliablePacket& pkt,
                                                                    const std::optional<OnionPeerRoute>& discovered,
                                                                    bool& delivered)
{
    std::vector<std::vector<uint8_t>> to_send;
    delivered = false;
    // Apply the discovered route (if any) + ARQ processing under one mutex
    // hold (the crypto is serialised within the connection).
    const std::lock_guard<std::mutex> lock(mutex_);
    if (discovered)
    {
        hops_       = discovered->hops;
        peer_intro_ = discovered->onion_addr;
        peer_known_ = true;
    }
    // Any traffic refreshes the NAT mapping: push the keepalive back.
    next_keepalive_ms_ = now_ms() + keepalive_delay();
    try
    {
        const std::vector<uint8_t> reply = arq_.process_received(pkt);
        if (!reply.empty())
            to_send.push_back(onion_wrap(reply));
        delivered = arq_.has_delivered();
        std::vector<std::vector<uint8_t>> retransmits;
        arq_.retransmit_due(now_ms(), retransmits);
        for (const auto& p : retransmits)
            to_send.push_back(onion_wrap(p));
    }
    catch (const std::exception&)
    {
        // A wrap failure must not kill the thread: the peer
        // retransmits the DATA and the ack is retried.
        to_send.clear();
    }
    return to_send;
}

void OnionConnection::run()
{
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
            break; // a receive socket error: the connection is gone
        }
        if (!recv_ok)
        {
            maybe_keepalive(); // poll timeout: the idle keepalive check
            continue;          // check stop_ again
        }

        net::ReliablePacket pkt;
        if (!extract_arq_packet(data, pkt))
            continue; // not an ARQ packet: drop silently
        if (pkt.type == net::ReliableType::Keepalive)
            ++keepalives_received_;

        // Passive side: on the first datagram, discover the peer's route from
        // its payload (the handshake init). The resolver runs OUTSIDE the
        // mutex (it does a DHT lookup + chain building); the route is applied
        // under the mutex inside process_datagram().
        std::optional<OnionPeerRoute> discovered;
        if (!peer_known_)
        {
            try
            {
                discovered = resolver_(pkt.payload);
            }
            catch (const std::exception&)
            {
                discovered = std::nullopt;
            }
            if (!discovered)
                continue; // cannot discover the peer: drop this datagram
        }

        bool delivered = false;
        const std::vector<std::vector<uint8_t>> to_send = process_datagram(pkt, discovered, delivered);
        // Best-effort send (outside the mutex).
        for (const auto& p : to_send)
        {
            try
            {
                socket_.send_to(hops_[0].onion_addr.host, hops_[0].onion_addr.port, p);
            }
            catch (const net::NetError&) // NOLINT(bugprone-empty-catch)
            {
                // best-effort: the peer retransmits if an ack is lost
            }
        }
        if (delivered)
            cv_.notify_all();
    }
}

} // namespace p33r0x::onion