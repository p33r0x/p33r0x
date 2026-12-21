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

#include "onion/onion_reply.h"

#include "crypto/gost.h"
#include "log.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <format>
#include <string>
#include <vector>

namespace p33r0x::onion
{

namespace
{

// Field sizes of the registration frame.
constexpr std::size_t kFpSize  = 32;
constexpr std::size_t kPubSize = 128;
constexpr std::size_t kSigSize = 128;
// recipient_fp offset in the session envelope AAD: ver(1) + type(1) + ttl(8) +
// sender_fp(32) (the protocol/session.h wire layout).
constexpr std::size_t kRecipientFpOffset = 42;
constexpr std::size_t kRecipientFpSize   = 32;

uint64_t now_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

void push_u16_le(std::vector<uint8_t>& out, uint16_t v)
{
    out.push_back(static_cast<uint8_t>(v & 0xff));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
}

uint16_t get_u16_le(std::span<const uint8_t> data, std::size_t off)
{ return static_cast<uint16_t>(data[off] | (static_cast<uint16_t>(data[off + 1]) << 8)); }

// The bytes the registration signature covers: fingerprint || pub || host_len
// || host || port(LE). Built identically by the signer and the verifier.
std::vector<uint8_t> registration_sig_payload(const std::array<uint8_t, kFpSize>& fp,
                                              std::span<const uint8_t>            pub,
                                              std::string_view                    host,
                                              uint16_t                            port)
{
    std::vector<uint8_t> payload;
    payload.reserve(kFpSize + pub.size() + 1 + host.size() + 2);
    payload.insert(payload.end(), fp.begin(), fp.end());
    payload.insert(payload.end(), pub.begin(), pub.end());
    payload.push_back(static_cast<uint8_t>(host.size()));
    payload.insert(payload.end(), host.begin(), host.end());
    push_u16_le(payload, port);
    return payload;
}

} // namespace

std::vector<uint8_t> make_reply_registration(const crypto::KeyPair& identity, std::string_view host, uint16_t port)
{
    if (host.size() > 255)
        throw std::invalid_argument("make_reply_registration: host too long");
    const std::vector<uint8_t> fp  = identity.fingerprint();
    const std::vector<uint8_t> pub = identity.pub_raw();
    if (fp.size() != kFpSize || pub.size() != kPubSize)
        throw std::invalid_argument("make_reply_registration: unexpected key size");
    std::array<uint8_t, kFpSize> fp_arr{};
    std::copy(fp.begin(), fp.end(), fp_arr.begin());

    std::vector<uint8_t> out;
    out.reserve(1 + kFpSize + kPubSize + 1 + host.size() + 2 + kSigSize);
    out.push_back(kReplyRegisterMarker);
    out.insert(out.end(), fp.begin(), fp.end());
    out.insert(out.end(), pub.begin(), pub.end());
    out.push_back(static_cast<uint8_t>(host.size()));
    out.insert(out.end(), host.begin(), host.end());
    push_u16_le(out, port);
    const std::vector<uint8_t> sig = identity.sign(registration_sig_payload(fp_arr, pub, host, port));
    out.insert(out.end(), sig.begin(), sig.end());
    return out;
}

bool parse_reply_registration(std::span<const uint8_t> data, ReplyRegistration& out)
{
    if (data.size() < 1 + kFpSize + kPubSize + 1 + 2 + kSigSize)
        return false;
    if (data[0] != kReplyRegisterMarker)
        return false;
    ReplyRegistration parsed;
    std::size_t       off = 1;
    std::copy_n(data.subspan(off, kFpSize).begin(), kFpSize, parsed.fp.begin());
    off += kFpSize;
    const auto pub_view = data.subspan(off, kPubSize);
    parsed.pub.assign(pub_view.begin(), pub_view.end());
    off += kPubSize;
    const std::size_t host_len = data[off];
    ++off;
    if (off + host_len + 2 + kSigSize > data.size())
        return false;
    const auto host_view = data.subspan(off, host_len);
    parsed.host.assign(host_view.begin(), host_view.end());
    off += host_len;
    parsed.port = get_u16_le(data, off);
    off += 2;
    const auto sig_view = data.subspan(off, kSigSize);
    parsed.sig.assign(sig_view.begin(), sig_view.end());
    out = std::move(parsed);
    return true;
}

bool verify_reply_registration(const ReplyRegistration& reg)
{
    if (reg.pub.size() != kPubSize || reg.sig.size() != kSigSize)
        return false;
    try
    {
        const crypto::KeyPair      pub = crypto::KeyPair::public_from_raw(reg.pub);
        const std::vector<uint8_t> payload =
                registration_sig_payload(reg.fp, reg.pub, reg.host, reg.port);
        if (!pub.verify(payload, reg.sig))
            return false;
        const std::vector<uint8_t> fp = pub.fingerprint();
        return fp.size() == kFpSize && std::equal(fp.begin(), fp.end(), reg.fp.begin(), reg.fp.end());
    }
    catch (const crypto::CryptoError&)
    {
        return false; // an unparseable public key
    }
}

bool envelope_recipient_fp(std::span<const uint8_t> wire, std::array<uint8_t, 32>& fp_out)
{
    if (wire.size() < kRecipientFpOffset + kRecipientFpSize)
        return false;
    std::copy_n(wire.subspan(kRecipientFpOffset, kRecipientFpSize).begin(), kRecipientFpSize, fp_out.begin());
    return true;
}

ReplyRelayServer::ReplyRelayServer(const std::string& host, std::uint16_t port, ReplyRelayOptions options) :
    socket_(net::UdpSocket::bind(host, port)), options_(options)
{
    socket_.set_timeouts(0, options_.poll_ms);
    // The thread captures `this`; the object is non-movable, so the address
    // stays valid for the whole lifetime.
    thread_ = std::thread([this] { run(); });
}

ReplyRelayServer::~ReplyRelayServer()
{ stop(); }

void ReplyRelayServer::stop()
{
    stop_.store(true);
    if (thread_.joinable())
        thread_.join();
    socket_.close();
}

void ReplyRelayServer::run()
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
            break; // a receive socket error: the server is gone
        }
        if (!recv_ok)
            continue; // timeout: check stop_ again
        received_.fetch_add(1);
        const uint64_t now = now_ms();

        if (!data.empty() && data[0] == kReplyRegisterMarker)
            handle_registration(data, now);
        else
            handle_envelope(data, now);

        // Purge expired registrations (the map is small; sweep each packet).
        purge_expired(now);
    }
}

void ReplyRelayServer::handle_registration(std::span<const uint8_t> data, std::uint64_t now_ms)
{
    // Parse + verify the signature, then store {fp -> address} with a TTL.
    ReplyRegistration reg;
    if (!parse_reply_registration(data, reg) || !verify_reply_registration(reg))
    {
        dropped_.fetch_add(1); // a broken or unsigned registration: silent drop
        return;
    }
    registrations_[reg.fp] = Entry{ reg.host, reg.port, now_ms + options_.registration_ttl_ms };
    registered_.fetch_add(1);
    // Operational telemetry (plain English), Debug level.
    if (log::enabled(log::Level::Debug))
    {
        log::debug(std::format(
                "reply-relay: registered {}:{} (ttl {} ms)", reg.host, reg.port, options_.registration_ttl_ms));
    }
}

void ReplyRelayServer::handle_envelope(std::span<const uint8_t> data, std::uint64_t now_ms)
{
    // Route the envelope by recipient_fp to the registered address.
    std::array<uint8_t, 32> fp{};
    if (!envelope_recipient_fp(data, fp))
    {
        dropped_.fetch_add(1);
        return;
    }
    const auto it = registrations_.find(fp);
    if (it == registrations_.end() || it->second.expires_at <= now_ms)
    {
        dropped_.fetch_add(1); // unknown or expired registration
        return;
    }
    try
    {
        socket_.send_to(it->second.host, it->second.port, data);
    }
    catch (const net::NetError&)
    {
        dropped_.fetch_add(1);
        return;
    }
    forwarded_.fetch_add(1);
    if (log::enabled(log::Level::Debug))
    {
        log::debug(std::format("reply-relay: forwarded {} B", data.size()));
    }
}

void ReplyRelayServer::purge_expired(std::uint64_t now_ms)
{
    for (auto it = registrations_.begin(); it != registrations_.end();)
    {
        if (it->second.expires_at <= now_ms)
            it = registrations_.erase(it);
        else
            ++it;
    }
}

} // namespace p33r0x::onion