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

#include "net/udp_reliable.h"

#include <chrono>
#include <cstddef>
#include <stdexcept>
#include <utility>
#include <vector>

namespace p33r0x::net
{

namespace
{

// Append a 32-bit little-endian value.
void put_u32_le(std::vector<uint8_t>& out, uint32_t v)
{
    out.push_back(static_cast<uint8_t>(v & 0xff));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
}

// Read a 32-bit little-endian value at `off` (the caller has checked bounds).
uint32_t get_u32_le(std::span<const uint8_t> data, std::size_t off)
{
    return static_cast<uint32_t>(data[off]) | (static_cast<uint32_t>(data[off + 1]) << 8)
           | (static_cast<uint32_t>(data[off + 2]) << 16) | (static_cast<uint32_t>(data[off + 3]) << 24);
}

// Receive poll interval for the connection's background thread, ms: short
// enough to notice stop_ and run retransmissions promptly.
constexpr int kRecvPollMs = 50;

// Monotonic milliseconds (for the ARQ timers; immune to wall-clock steps).
uint64_t now_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now().time_since_epoch())
                                         .count());
}

} // namespace

std::vector<uint8_t> encode_reliable_data(uint32_t seq, std::span<const uint8_t> payload)
{
    std::vector<uint8_t> pkt;
    pkt.reserve(kReliableHeaderSize + payload.size());
    pkt.push_back(static_cast<uint8_t>(ReliableType::Data));
    put_u32_le(pkt, seq);
    put_u32_le(pkt, 0); // ack: unused for Data
    pkt.insert(pkt.end(), payload.begin(), payload.end());
    return pkt;
}

std::vector<uint8_t> encode_reliable_ack(uint32_t ack_seq)
{
    std::vector<uint8_t> pkt;
    pkt.reserve(kReliableHeaderSize);
    pkt.push_back(static_cast<uint8_t>(ReliableType::Ack));
    put_u32_le(pkt, 0); // seq: unused for Ack
    put_u32_le(pkt, ack_seq);
    return pkt;
}

std::vector<uint8_t> encode_reliable_keepalive()
{
    std::vector<uint8_t> pkt;
    pkt.reserve(kReliableHeaderSize);
    pkt.push_back(static_cast<uint8_t>(ReliableType::Keepalive));
    put_u32_le(pkt, 0);
    put_u32_le(pkt, 0);
    return pkt;
}

bool decode_reliable_packet(std::span<const uint8_t> data, ReliablePacket& out)
{
    if (data.size() < kReliableHeaderSize)
        return false;
    const uint8_t  type = data[0];
    ReliablePacket pkt;
    if (type == static_cast<uint8_t>(ReliableType::Data))
    {
        pkt.type = ReliableType::Data;
        pkt.seq  = get_u32_le(data, 1);
        pkt.ack  = get_u32_le(data, 5);
        pkt.payload.assign(data.begin() + kReliableHeaderSize, data.end());
        out = std::move(pkt);
        return true;
    }
    if (type == static_cast<uint8_t>(ReliableType::Ack))
    {
        pkt.type = ReliableType::Ack;
        pkt.seq  = get_u32_le(data, 1);
        pkt.ack  = get_u32_le(data, 5);
        out      = std::move(pkt);
        return true;
    }
    if (type == static_cast<uint8_t>(ReliableType::Keepalive))
    {
        pkt.type = ReliableType::Keepalive;
        out      = std::move(pkt);
        return true;
    }
    return false; // unknown type
}

// --- ReliableArq ---

ReliableArq::ReliableArq(uint64_t rto_ms) : rto_ms_(rto_ms) {}

std::vector<uint8_t> ReliableArq::prepare_send(std::span<const uint8_t> payload, uint64_t now_ms)
{
    const uint32_t             seq = next_send_seq_++;
    const std::vector<uint8_t> pkt = encode_reliable_data(seq, payload);
    Pending                    p;
    p.payload.assign(payload.begin(), payload.end());
    p.sent_ms     = now_ms;
    p.attempts    = 1;
    unacked_[seq] = std::move(p);
    return pkt;
}

std::vector<uint8_t> ReliableArq::process_received(const ReliablePacket& pkt)
{
    if (pkt.type == ReliableType::Data)
    {
        // Always acknowledge — even a duplicate or an out-of-order one — so the
        // peer stops retransmitting it.
        const std::vector<uint8_t> reply = encode_reliable_ack(pkt.seq);
        if (pkt.seq == next_recv_seq_)
        {
            delivered_.push_back(pkt.payload);
            ++next_recv_seq_;
            // Release the run of out-of-order DATA that is now contiguous.
            for (;;)
            {
                const auto it = ooo_.find(next_recv_seq_);
                if (it == ooo_.end())
                    break;
                delivered_.push_back(it->second);
                ooo_.erase(it);
                ++next_recv_seq_;
            }
        }
        else if (pkt.seq > next_recv_seq_)
        {
            ooo_[pkt.seq] = pkt.payload; // buffer; a re-send overwrites it
        }
        // pkt.seq < next_recv_seq_: duplicate (already delivered); ack only.
        return reply;
    }
    if (pkt.type == ReliableType::Ack)
    {
        unacked_.erase(pkt.ack);
        return {};
    }
    return {}; // Keepalive: no reply in v1.
}

void ReliableArq::retransmit_due(uint64_t now_ms, std::vector<std::vector<uint8_t>>& out)
{
    for (auto& [seq, pending] : unacked_)
    {
        if (now_ms >= pending.sent_ms + rto_ms_)
        {
            out.push_back(encode_reliable_data(seq, pending.payload));
            pending.sent_ms = now_ms;
            ++pending.attempts;
        }
    }
}

bool ReliableArq::has_delivered() const
{ return !delivered_.empty(); }

bool ReliableArq::pop_delivered(std::vector<uint8_t>& data)
{
    if (delivered_.empty())
        return false;
    data = std::move(delivered_.front());
    delivered_.pop_front();
    return true;
}

// --- ReliableUdpConnection ---

ReliableUdpConnection::ReliableUdpConnection(const std::string& local_host, uint16_t local_port, uint64_t rto_ms) :
    socket_(UdpSocket::bind(local_host, local_port)), arq_(rto_ms)
{ socket_.set_timeouts(0, kRecvPollMs); }

ReliableUdpConnection::~ReliableUdpConnection()
{ close(); }

void ReliableUdpConnection::connect(std::string peer_host, uint16_t peer_port)
{
    bool expected = false;
    if (!connected_.compare_exchange_strong(expected, true))
        throw std::logic_error("reliable UDP connection already connected");
    // Set the peer before starting the thread: thread creation happens-after
    // these writes, so run() sees them.
    peer_host_ = std::move(peer_host);
    peer_port_ = peer_port;
    thread_    = std::thread([this] { run(); });
}

void ReliableUdpConnection::send(std::span<const uint8_t> data)
{
    if (!connected_.load())
        throw std::logic_error("reliable UDP connection not connected");
    if (data.size() > kMaxReliablePayload)
        throw std::invalid_argument("reliable UDP payload too large");
    std::vector<uint8_t> packet;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        packet = arq_.prepare_send(data, now_ms());
    }
    socket_.send_to(peer_host_, peer_port_, packet);
}

bool ReliableUdpConnection::recv(std::vector<uint8_t>& data, int timeout_ms)
{
    std::unique_lock<std::mutex> lock(mutex_);
    const auto                   ready = [this] { return arq_.has_delivered() || stop_.load(); };
    if (timeout_ms > 0)
        cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready);
    else
        cv_.wait(lock, ready);
    return arq_.pop_delivered(data);
}

void ReliableUdpConnection::close()
{
    stop_.store(true);
    cv_.notify_all(); // wake a blocked recv()
    if (thread_.joinable())
        thread_.join();
    socket_.close();
}

bool ReliableUdpConnection::send_outbound(std::span<const uint8_t> data)
{
    try
    {
        socket_.send_to(peer_host_, peer_port_, data);
        return true;
    }
    catch (const NetError&)
    {
        return false;
    }
}

void ReliableUdpConnection::run()
{
    while (!stop_.load())
    {
        std::vector<uint8_t> data;
        std::string          host;
        uint16_t             port    = 0;
        bool                 recv_ok = false;
        try
        {
            recv_ok = socket_.recv_from(data, host, port);
        }
        catch (const NetError&)
        {
            break; // A receive socket error: the connection is gone.
        }
        const uint64_t now = now_ms();
        if (recv_ok)
        {
            ReliablePacket pkt;
            if (decode_reliable_packet(data, pkt))
            {
                std::vector<uint8_t> reply;
                bool                 delivered = false;
                {
                    const std::lock_guard<std::mutex> lock(mutex_);
                    reply     = arq_.process_received(pkt);
                    delivered = arq_.has_delivered();
                }
                if (!reply.empty())
                    send_outbound(reply); // best-effort ack
                if (delivered)
                    cv_.notify_one();
            }
        }
        // Best-effort retransmissions of anything past its RTO.
        std::vector<std::vector<uint8_t>> retransmits;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            arq_.retransmit_due(now, retransmits);
        }
        for (const auto& p : retransmits)
            send_outbound(p);
    }
}

} // namespace p33r0x::net