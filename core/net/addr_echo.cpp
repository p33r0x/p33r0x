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

#include <arpa/inet.h> // inet_pton, inet_ntop

#include <algorithm>
#include <cstring>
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
    out.reserve(kAddrEchoResponseSize);
    out.push_back(observed.family);
    out.insert(out.end(), observed.addr.begin(), observed.addr.end());
    put_u16_le(out, observed.port);
    return true;
}

bool decode_observed_addr(std::span<const uint8_t> data, ObservedAddr& out)
{
    if (data.size() < kAddrEchoResponseSize)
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
    std::vector<uint8_t> request(4);
    request[0] = static_cast<uint8_t>(kAddrEchoMagic & 0xff);
    request[1] = static_cast<uint8_t>((kAddrEchoMagic >> 8) & 0xff);
    request[2] = static_cast<uint8_t>((kAddrEchoMagic >> 16) & 0xff);
    request[3] = static_cast<uint8_t>((kAddrEchoMagic >> 24) & 0xff);
    sock.send_to(host, port, request);
    sock.set_timeouts(0, static_cast<int>(timeout_ms));
    std::vector<uint8_t> data;
    std::string          src_host;
    uint16_t             src_port = 0;
    if (!sock.recv_from(data, src_host, src_port))
        return false; // timeout: no answer
    ObservedAddr parsed{};
    if (!decode_observed_addr(data, parsed))
        return false; // malformed answer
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
        if (data.size() < 4)
            continue; // not a request
        const uint32_t magic = static_cast<uint32_t>(data[0]) | (static_cast<uint32_t>(data[1]) << 8)
                               | (static_cast<uint32_t>(data[2]) << 16)
                               | (static_cast<uint32_t>(data[3]) << 24);
        if (magic != kAddrEchoMagic)
            continue; // not our magic: ignore
        uint8_t                 family = 0;
        std::array<uint8_t, 16> addr{};
        if (!parse_host_to_bytes(host, family, addr))
            continue; // unparsable source: ignore
        echoes_.fetch_add(1);
        ObservedAddr observed{};
        observed.family = family;
        observed.addr   = addr;
        observed.port   = port;
        std::vector<uint8_t> response;
        if (!encode_observed_addr(observed, response))
            continue;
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