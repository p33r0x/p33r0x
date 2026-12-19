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

#include "protocol/protocol.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <random>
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
    pkt.push_back(protocol::kProtocolVersion);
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
    pkt.push_back(protocol::kProtocolVersion);
    pkt.push_back(static_cast<uint8_t>(ReliableType::Ack));
    put_u32_le(pkt, 0); // seq: unused for Ack
    put_u32_le(pkt, ack_seq);
    return pkt;
}

std::vector<uint8_t> encode_reliable_keepalive()
{
    std::vector<uint8_t> pkt;
    pkt.reserve(kReliableHeaderSize);
    pkt.push_back(protocol::kProtocolVersion);
    pkt.push_back(static_cast<uint8_t>(ReliableType::Keepalive));
    put_u32_le(pkt, 0);
    put_u32_le(pkt, 0);
    return pkt;
}

bool decode_reliable_packet(std::span<const uint8_t> data, ReliablePacket& out)
{
    if (data.size() < kReliableHeaderSize)
        return false;
    if (!protocol::is_wire_version_supported(data[0]))
        return false; // unsupported version (VERSIONING §2.1)
    const uint8_t  type = data[1];
    ReliablePacket pkt;
    if (type == static_cast<uint8_t>(ReliableType::Data))
    {
        pkt.type = ReliableType::Data;
        pkt.seq  = get_u32_le(data, 2);
        pkt.ack  = get_u32_le(data, 6);
        pkt.payload.assign(data.begin() + kReliableHeaderSize, data.end());
        out = std::move(pkt);
        return true;
    }
    if (type == static_cast<uint8_t>(ReliableType::Ack))
    {
        pkt.type = ReliableType::Ack;
        pkt.seq  = get_u32_le(data, 2);
        pkt.ack  = get_u32_le(data, 6);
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

std::vector<uint8_t> encode_punch(std::span<const uint8_t> fp32, uint64_t nonce)
{
    std::vector<uint8_t> pkt;
    pkt.reserve(kPunchPacketSize);
    pkt.push_back(protocol::kProtocolVersion);
    pkt.push_back(static_cast<uint8_t>(ReliableType::Punch));
    pkt.insert(pkt.end(), fp32.begin(), fp32.end());
    for (int shift = 0; shift < 64; shift += 8)
        pkt.push_back(static_cast<uint8_t>((nonce >> shift) & 0xff));
    return pkt;
}

bool decode_punch(std::span<const uint8_t> data, PunchPacket& out)
{
    if (data.size() != kPunchPacketSize)
        return false;
    if (!protocol::is_wire_version_supported(data[0]))
        return false; // unsupported version (VERSIONING §2.1)
    if (data[1] != static_cast<uint8_t>(ReliableType::Punch))
        return false;
    PunchPacket pp{};
    std::copy(data.begin() + 2, data.begin() + 2 + 32, pp.fp.begin());
    uint64_t nonce = 0;
    for (std::size_t i = 0; i < 8; ++i)
        nonce |= static_cast<uint64_t>(data[34 + i]) << (i * 8);
    pp.nonce = nonce;
    out      = pp; // trivially copyable: no move needed
    return true;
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
        // Reject an oversized Data packet: the sender caps the payload at
        // kMaxReliablePayload, so an oversized one is invalid or an attack
        // vector for unbounded buffering / OOM. Do not buffer, do not ack.
        if (pkt.payload.size() > kMaxReliablePayload)
            return {};
        // Cap the delivered queue (unauthenticated memory-exhaustion
        // protection, the same model as kMaxOooEntries): when full, drop the
        // packet WITHOUT an ack so the peer retransmits once the application
        // drains the queue via recv().
        if (delivered_.size() >= kMaxDeliveredEntries)
            return {};
        // Always acknowledge — even a duplicate or an out-of-order one — so the
        // peer stops retransmitting it. Non-const so `return reply;` moves it
        // (C++20 implicit move) instead of copying.
        std::vector<uint8_t> reply = encode_reliable_ack(pkt.seq);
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
            // Cap the out-of-order buffer (unauthenticated memory-exhaustion
            // protection): new entries beyond kMaxOooEntries are dropped
            // without an ack, so a legitimate peer retransmits (and gets
            // buffered once the cap frees); overwriting an already-buffered
            // seq is always allowed (no growth).
            if (ooo_.contains(pkt.seq) || ooo_.size() < kMaxOooEntries)
                ooo_[pkt.seq] = pkt.payload; // buffer; a re-send overwrites it
            else
                return {}; // over the cap: drop, no ack (the peer retransmits)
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
    for (auto it = unacked_.begin(); it != unacked_.end();)
    {
        if (now_ms >= it->second.sent_ms + rto_ms_)
        {
            // Audit L4: give up after kMaxRetransmitAttempts — a peer that
            // never acks would otherwise hold the entry (and the bandwidth)
            // for the whole connection. The message is lost; the upper layer
            // sees the lack of progress.
            if (it->second.attempts >= kMaxRetransmitAttempts)
            {
                it = unacked_.erase(it);
                continue;
            }
            out.push_back(encode_reliable_data(it->first, it->second.payload));
            it->second.sent_ms = now_ms;
            ++it->second.attempts;
            ++it;
        }
        else
        {
            ++it;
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

void ReliableUdpConnection::connect(std::string peer_host, uint16_t peer_port, const PunchOptions* punch)
{
    bool expected = false;
    if (!connected_.compare_exchange_strong(expected, true))
        throw std::logic_error("reliable UDP connection already connected");
    // Set the peer before starting the thread: thread creation happens-after
    // these writes, so run() sees them.
    peer_host_ = std::move(peer_host);
    peer_port_ = peer_port;
    if (punch != nullptr)
    {
        // Punch settings are written before the thread starts (the same
        // happens-after reasoning as above).
        punch_enabled_     = true;
        own_fp_            = punch->own_fp;
        peer_fp_           = punch->peer_fp;
        punch_interval_ms_ = punch->interval_ms;
        max_resp_per_sec_  = punch->max_responses_per_sec;
        punch_deadline_    = now_ms() + punch->window_ms;
        next_punch_ms_     = now_ms(); // first punch goes out immediately
        std::random_device rd;
        nonce_ = punch->nonce_base != 0 ? punch->nonce_base : (static_cast<uint64_t>(rd()) << 32) | rd();
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            punch_state_ = PunchState::Pending;
        }
    }
    thread_ = std::thread([this] { run(); });
}

void ReliableUdpConnection::send(std::span<const uint8_t> data)
{
    if (!connected_.load())
        throw std::logic_error("reliable UDP connection not connected");
    if (data.size() > kMaxReliablePayload)
        throw std::invalid_argument("reliable UDP payload too large");
    std::vector<uint8_t> packet;
    std::string          host;
    uint16_t             port = 0;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        packet = arq_.prepare_send(data, now_ms());
        // The path may change under punching (handle_punch updates it to the
        // source of a received punch): copy it under the same lock.
        host = peer_host_;
        port = peer_port_;
    }
    socket_.send_to(host, port, packet);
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
        // --- Punch emission window (PLAN 5.2) ---
        if (punch_enabled_)
        {
            std::vector<uint8_t> punch_pkt;
            if (punch_tick(punch_pkt))
                send_outbound(punch_pkt); // best-effort: the current path
        }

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
            if (data.size() >= 2 && protocol::is_wire_version_supported(data[0])
                && data[1] == static_cast<uint8_t>(ReliableType::Punch))
            {
                handle_punch(data, host, port);
            }
            else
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
        }
        retransmit_pending(now);
    }
}

void ReliableUdpConnection::retransmit_pending(uint64_t now)
{
    // Best-effort retransmissions of anything past its RTO.
    std::vector<std::vector<uint8_t>> retransmits;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        arq_.retransmit_due(now, retransmits);
    }
    for (const auto& p : retransmits)
        send_outbound(p);
}

void ReliableUdpConnection::handle_punch(std::span<const uint8_t> data, const std::string& src_host, uint16_t src_port)
{
    PunchPacket pp;
    if (!decode_punch(data, pp))
        return; // malformed: ignore
    if (pp.fp != peer_fp_)
    {
        // Alien fingerprint: not our peer (the pending-set filter). Do not
        // redirect the path, do not answer.
        const std::lock_guard<std::mutex> lock(mutex_);
        ++punch_stats_.ignored_wrong_fp;
        return;
    }
    const uint64_t       now = now_ms();
    std::vector<uint8_t> reply;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        ++punch_stats_.punches_received;
        // The datagram source is the authoritative path to the peer: its NAT
        // created this mapping toward us (this is what matters for symmetric
        // NATs, where the published hint maps elsewhere).
        peer_host_ = src_host;
        peer_port_ = src_port;
        if (punch_state_ != PunchState::Punched)
        {
            punch_state_ = PunchState::Punched; // hole open, path confirmed
            cv_.notify_all();
        }
        // Answer with a punch (rate-limited): keeps the peer's hole fresh.
        if (now >= resp_window_start_ + 1000)
        {
            resp_window_start_ = now;
            resp_count_        = 0;
        }
        if (resp_count_ < max_resp_per_sec_)
        {
            ++resp_count_;
            ++punch_stats_.responses_sent;
            reply = encode_punch(own_fp_, nonce_++);
        }
        else
        {
            ++punch_stats_.responses_dropped;
        }
    }
    if (!reply.empty())
        send_outbound(reply); // best-effort; the path is already updated
}

bool ReliableUdpConnection::punch_tick(std::vector<uint8_t>& pkt)
{
    const uint64_t                    now = now_ms();
    const std::lock_guard<std::mutex> lock(mutex_);
    if (now >= punch_deadline_)
    {
        // Window over: mark the failure (if still unanswered) and stop
        // punching.
        if (punch_state_ == PunchState::Pending)
        {
            punch_state_ = PunchState::Failed;
            cv_.notify_all();
        }
        return false;
    }
    if (now < next_punch_ms_)
    {
        return false; // not yet time
    }
    // Punch for the whole window, also after Punched: keeps both holes fresh
    // until the ARQ/handshake traffic takes over (the keepalive with jitter
    // is the deferred job).
    pkt            = encode_punch(own_fp_, nonce_++);
    next_punch_ms_ = now + punch_interval_ms_;
    ++punch_stats_.punches_sent;
    return true;
}

PunchState ReliableUdpConnection::punch_state() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return punch_state_;
}

PunchState ReliableUdpConnection::wait_punched(uint64_t timeout_ms)
{
    if (!punch_enabled_)
        return PunchState::NotStarted;
    std::unique_lock<std::mutex> lock(mutex_);
    const auto ready = [this] { return punch_state_ != PunchState::Pending || stop_.load(); };
    if (timeout_ms > 0)
        cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready);
    else
        cv_.wait(lock, ready);
    return punch_state_;
}

PunchStats ReliableUdpConnection::punch_stats() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return punch_stats_;
}

} // namespace p33r0x::net