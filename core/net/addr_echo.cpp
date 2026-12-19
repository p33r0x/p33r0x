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

#include "net/addr_echo.h"

#include "crypto/gost.h" // random_bytes (the transaction id)
#include "log.h"
#include "protocol/protocol.h"

#include <arpa/inet.h> // inet_pton, inet_ntop

#include <algorithm>
#include <cstring>
#include <format>
#include <utility>

namespace p33r0x::net
{

namespace
{

// Receive poll interval for the server's background thread, ms: short enough
// to notice stop_ promptly.
constexpr int kServerPollMs = 100;

// Append a 16-bit little-endian value.
void put_u16_le(std::vector<uint8_t>& out, uint16_t v)
{
    out.push_back(static_cast<uint8_t>(v & 0xff));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
}

// Read a 16-bit little-endian value at `off` (the caller has checked bounds).
uint16_t get_u16_le(std::span<const uint8_t> data, std::size_t off)
{ return static_cast<uint16_t>(data[off]) | (static_cast<uint16_t>(data[off + 1]) << 8); }

// Read a 64-bit little-endian value at `off` (the caller has checked bounds).
uint64_t get_u64_le(std::span<const uint8_t> data, std::size_t off)
{
    uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i)
        v |= static_cast<uint64_t>(data[off + i]) << (i * 8);
    return v;
}

} // namespace

bool parse_host_to_bytes(const std::string& host, uint8_t& family, std::array<uint8_t, 16>& addr)
{
    addr.fill(0);
    in_addr v4{};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1)
    {
        family = 4;
        std::memcpy(addr.data(), &v4, 4);
        return true;
    }
    in6_addr v6{};
    if (::inet_pton(AF_INET6, host.c_str(), &v6) == 1)
    {
        family = 6;
        std::memcpy(addr.data(), &v6.s6_addr, 16);
        return true;
    }
    family = 0;
    return false;
}

bool encode_observed_addr(const ObservedAddr& observed, std::vector<uint8_t>& out)
{
    if (observed.family != 4 && observed.family != 6)
        return false;
    out.clear();
    out.reserve(kAddrEchoAddressSize);
    out.push_back(observed.family);
    out.insert(out.end(), observed.addr.begin(), observed.addr.end());
    put_u16_le(out, observed.port);
    return true;
}

bool decode_observed_addr(std::span<const uint8_t> data, ObservedAddr& out)
{
    if (data.size() < kAddrEchoAddressSize)
        return false;
    const uint8_t family = data[0];
    if (family != 4 && family != 6)
        return false;
    ObservedAddr parsed{};
    parsed.family = family;
    std::copy(data.begin() + 1, data.begin() + 1 + 16, parsed.addr.begin());
    parsed.port = get_u16_le(data, 17);
    out         = std::move(parsed); // host stays empty
    return true;
}

bool query_observed_addr_on(const UdpSocket&   sock,
                            const std::string& host,
                            uint16_t           port,
                            uint32_t           timeout_ms,
                            ObservedAddr&      out)
{
    // Request = magic(4) || version(1) || txid(8). The txid is echoed in the
    // answer: an off-path attacker forging an answer cannot guess it (audit
    // M1, the STUN transaction-id idea).
    const std::vector<uint8_t> txid = crypto::random_bytes(kAddrEchoTxIdSize);
    std::vector<uint8_t>       request;
    request.reserve(kAddrEchoRequestSize);
    request.push_back(static_cast<uint8_t>(kAddrEchoMagic & 0xff));
    request.push_back(static_cast<uint8_t>((kAddrEchoMagic >> 8) & 0xff));
    request.push_back(static_cast<uint8_t>((kAddrEchoMagic >> 16) & 0xff));
    request.push_back(static_cast<uint8_t>((kAddrEchoMagic >> 24) & 0xff));
    request.push_back(protocol::kProtocolVersion);
    request.insert(request.end(), txid.begin(), txid.end());
    sock.send_to(host, port, request);
    sock.set_timeouts(0, static_cast<int>(timeout_ms));
    std::vector<uint8_t> data;
    std::string          src_host;
    uint16_t             src_port = 0;
    if (!sock.recv_from(data, src_host, src_port))
        return false; // timeout: no answer
    // The answer must be full-sized and its echoed txid must match — else it
    // is a forged or stray answer: reject it.
    if (data.size() < kAddrEchoResponseSize)
        return false;
    if (get_u64_le(data, 0) != get_u64_le(txid, 0))
        return false; // txid mismatch: a forged answer
    ObservedAddr parsed{};
    if (!decode_observed_addr(std::span<const uint8_t>(data.data() + kAddrEchoTxIdSize,
                                                       data.size() - kAddrEchoTxIdSize),
                              parsed))
        return false; // malformed address part
    // The answer carries OUR observed address (what the server saw); make it
    // textual so the caller can use it with send_to().
    std::array<char, INET6_ADDRSTRLEN> buf{};
    if (parsed.family == 4)
    {
        ::inet_ntop(AF_INET, parsed.addr.data(), buf.data(), buf.size());
    }
    else
    {
        ::inet_ntop(AF_INET6, parsed.addr.data(), buf.data(), buf.size());
    }
    parsed.host = buf.data();
    out         = std::move(parsed);
    return true;
}

bool query_observed_addr(const std::string& local_host,
                         uint16_t           local_port,
                         const std::string& host,
                         uint16_t           port,
                         uint32_t           timeout_ms,
                         ObservedAddr&      out)
{
    const UdpSocket sock = UdpSocket::bind(local_host, local_port);
    return query_observed_addr_on(sock, host, port, timeout_ms, out);
}

AddrEchoServer::AddrEchoServer(const std::string& host, uint16_t port) :
    socket_(UdpSocket::bind(host, port))
{
    socket_.set_timeouts(0, kServerPollMs);
    // The thread captures `this`; the object is non-movable, so the address
    // stays valid for the whole lifetime. All members are initialized before
    // the body runs.
    thread_ = std::thread([this] { run(); });
}

AddrEchoServer::~AddrEchoServer()
{ stop(); }

void AddrEchoServer::stop()
{
    stop_.store(true);
    if (thread_.joinable())
        thread_.join();
    socket_.close();
}

void AddrEchoServer::run()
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
            break; // A receive socket error: the server is gone.
        }
        if (!recv_ok)
            continue; // timeout: check stop_ again
        if (data.size() < kAddrEchoRequestSize)
            continue; // not a request
        const uint32_t magic = static_cast<uint32_t>(data[0]) | (static_cast<uint32_t>(data[1]) << 8)
                               | (static_cast<uint32_t>(data[2]) << 16)
                               | (static_cast<uint32_t>(data[3]) << 24);
        if (magic != kAddrEchoMagic)
            continue; // not our magic: ignore
        if (!protocol::is_wire_version_supported(data[4]))
        {
            // Well-formed request, unsupported version: ignore. No error
            // datagram — the answer format follows the request's version and
            // a peer on a retired version may not understand ours; the log is
            // the honest signal (VERSIONING §2.1). A request without the magic
            // above is not answered either (noise / DDoS).
            if (log::enabled(log::Level::Debug))
                log::debug(std::format("addr-echo: query from {}:{}: unsupported version {}",
                                       host,
                                       port,
                                       static_cast<int>(data[4])));
            continue;
        }
        // Echo the request's txid back (audit M1): the client rejects an
        // answer whose txid does not match the one it sent.
        const std::span<const uint8_t> txid{ data.data() + 5, kAddrEchoTxIdSize };
        uint8_t                        family = 0;
        std::array<uint8_t, 16>        addr{};
        if (!parse_host_to_bytes(host, family, addr))
            continue; // unparsable source: ignore
        echoes_.fetch_add(1);
        // Operational telemetry (plain English): a query about to be answered
        // (Debug — the volume can be high under load).
        if (log::enabled(log::Level::Debug))
            log::debug(std::format("addr-echo: query from {}:{}", host, port));
        ObservedAddr observed{};
        observed.family = family;
        observed.addr   = addr;
        observed.port   = port;
        std::vector<uint8_t> address;
        if (!encode_observed_addr(observed, address))
            continue;
        // Answer = txid(8) || address(19) (no version byte: the answer
        // format follows the request's version).
        std::vector<uint8_t> response;
        response.reserve(kAddrEchoResponseSize);
        response.insert(response.end(), txid.begin(), txid.end());
        response.insert(response.end(), address.begin(), address.end());
        try
        {
            socket_.send_to(host, port, response);
        }
        catch (const NetError&)
        {
            continue; // best-effort: keep serving
        }
    }
}

} // namespace p33r0x::net