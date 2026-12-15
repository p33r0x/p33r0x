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

#include "net/udp.h"

#include "i18n.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace p33r0x::net
{
namespace
{

// Largest UDP datagram we are willing to receive into (an IP datagram is at
// most 65535 bytes). Oversized datagrams are truncated by the kernel.
constexpr std::size_t kMaxDatagram = 65536;

// RAII wrapper for getaddrinfo() results (freed on every path, including
// exceptions).
struct AddrInfoFree
{
    void operator()(addrinfo* p) const noexcept
    {
        if (p != nullptr)
            ::freeaddrinfo(p);
    }
};
using AddrInfoPtr = std::unique_ptr<addrinfo, AddrInfoFree>;

// Resolve host:port to a list of addresses (IPv4 and IPv6, hostnames included)
// via getaddrinfo. nullptr on failure. `flags` is AI_PASSIVE for binding, 0 for
// sending. An empty host yields the getaddrinfo default: wildcard for bind.
AddrInfoPtr resolve_addresses(const std::string& host, uint16_t port, int flags)
{
    struct addrinfo hints{};
    hints.ai_family           = AF_UNSPEC; // IPv4 and IPv6
    hints.ai_socktype         = SOCK_DGRAM;
    hints.ai_flags            = flags;
    struct addrinfo*  res     = nullptr;
    const std::string service = std::to_string(port);
    const char*       node    = host.empty() ? nullptr : host.c_str();
    if (::getaddrinfo(node, service.c_str(), &hints, &res) != 0 || res == nullptr)
        return nullptr;
    return AddrInfoPtr(res);
}

// The port number of a bound sockaddr (for getsockname with an ephemeral port).
uint16_t sockaddr_port(const struct sockaddr* sa)
{
    if (sa->sa_family == AF_INET)
        return ntohs(reinterpret_cast<const struct sockaddr_in*>(sa)->sin_port);
    if (sa->sa_family == AF_INET6)
        return ntohs(reinterpret_cast<const struct sockaddr_in6*>(sa)->sin6_port);
    return 0;
}

// Format a sockaddr into a host string (IPv4/IPv6 literal) and a port.
void format_address(const struct sockaddr* sa, std::string& host, uint16_t& port)
{
    std::array<char, INET6_ADDRSTRLEN> buf{};
    // inet_ntop() must run before strlen(buf)/assign() read buf: the two
    // arguments of a single assign() call are indeterminately sequenced, so
    // folding inet_ntop() into the assign() arguments could measure the
    // still-uninitialized buf. Calling it in the condition sequences it first.
    if (sa->sa_family == AF_INET)
    {
        const auto* sin = reinterpret_cast<const struct sockaddr_in*>(sa);
        if (::inet_ntop(AF_INET, &sin->sin_addr, buf.data(), sizeof(buf)) != nullptr)
            host.assign(buf.data(), std::strlen(buf.data()));
        else
            host.clear();
        port = ::ntohs(sin->sin_port);
    }
    else if (sa->sa_family == AF_INET6)
    {
        const auto* sin6 = reinterpret_cast<const struct sockaddr_in6*>(sa);
        if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf.data(), sizeof(buf)) != nullptr)
            host.assign(buf.data(), std::strlen(buf.data()));
        else
            host.clear();
        port = ::ntohs(sin6->sin6_port);
    }
    else
    {
        host.clear();
        port = 0;
    }
}

void apply_timeouts(int fd, int send_ms, int recv_ms)
{
    if (send_ms > 0)
    {
        struct timeval tv{};
        tv.tv_sec  = send_ms / 1000;
        tv.tv_usec = static_cast<long>(send_ms % 1000) * 1000;
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    if (recv_ms > 0)
    {
        struct timeval tv{};
        tv.tv_sec  = recv_ms / 1000;
        tv.tv_usec = static_cast<long>(recv_ms % 1000) * 1000;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }
}

} // namespace

UdpSocket UdpSocket::bind(const std::string& host, uint16_t port)
{
    const AddrInfoPtr res = resolve_addresses(host, port, AI_PASSIVE);
    if (!res)
        throw NetError(i18n::format(gettext("cannot resolve address: {0}"), host));

    // Bind the first resolved address that works. For an empty host this is the
    // wildcard (all interfaces); pass "127.0.0.1"/"0.0.0.0"/"::" explicitly.
    int last_errno = 0;
    for (const addrinfo* ai = res.get(); ai != nullptr; ai = ai->ai_next)
    {
        const int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
        {
            last_errno = errno;
            continue;
        }
        if (::bind(fd, ai->ai_addr, ai->ai_addrlen) == 0)
        {
            struct sockaddr_storage sa{};
            socklen_t               slen   = sizeof(sa);
            uint16_t                actual = port;
            if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&sa), &slen) == 0)
                actual = sockaddr_port(reinterpret_cast<const struct sockaddr*>(&sa));
            return UdpSocket(fd, actual);
        }
        last_errno = errno;
        ::close(fd);
    }
    throw NetError("cannot bind " + host + ": " + std::strerror(last_errno));
}

UdpSocket::UdpSocket(int fd, uint16_t port) : fd_(fd), port_(port) {}

UdpSocket::~UdpSocket()
{ close(); }

UdpSocket::UdpSocket(UdpSocket&& o) noexcept : fd_(o.fd_), port_(o.port_)
{ o.fd_ = -1; }

UdpSocket& UdpSocket::operator=(UdpSocket&& o) noexcept
{
    if (this != &o)
    {
        close();
        fd_   = o.fd_;
        port_ = o.port_;
        o.fd_ = -1;
    }
    return *this;
}

void UdpSocket::send_to(const std::string& host, uint16_t port, std::span<const uint8_t> data) const
{
    if (fd_ < 0)
        throw NetError(gettext("send_to: socket closed"));
    const AddrInfoPtr res = resolve_addresses(host, port, 0);
    if (!res)
        throw NetError(i18n::format(gettext("cannot resolve address: {0}"), host));

    // Send to the first resolved address that accepts the datagram (skips an
    // address family the bound socket cannot use). An empty span still sends a
    // zero-length datagram.
    const void* buf =
            data.empty() ? static_cast<const void*>("") : static_cast<const void*>(data.data());
    int last_errno = 0;
    for (const addrinfo* ai = res.get(); ai != nullptr; ai = ai->ai_next)
    {
        if (::sendto(fd_, buf, data.size(), 0, ai->ai_addr, ai->ai_addrlen) >= 0)
            return;
        last_errno = errno;
    }
    throw NetError("sendto " + host + ": " + std::strerror(last_errno));
}

bool UdpSocket::recv_from(std::vector<uint8_t>& data, std::string& host, uint16_t& port) const
{
    if (fd_ < 0)
        throw NetError(gettext("recv_from: socket closed"));
    std::vector<uint8_t> buf(kMaxDatagram);
    for (;;)
    {
        struct sockaddr_storage from{};
        socklen_t               fromlen = sizeof(from);
        const ssize_t           n       = ::recvfrom(
                fd_, buf.data(), buf.size(), 0, reinterpret_cast<struct sockaddr*>(&from), &fromlen);
        if (n >= 0)
        {
            data.assign(buf.begin(), buf.begin() + n);
            format_address(reinterpret_cast<const struct sockaddr*>(&from), host, port);
            return true;
        }
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return false; // Receive timeout: the caller may retry.
        throw NetError(std::string("recvfrom: ") + std::strerror(errno));
    }
}

void UdpSocket::set_timeouts(int send_ms, int recv_ms) const
{
    if (fd_ >= 0)
        apply_timeouts(fd_, send_ms, recv_ms);
}

void UdpSocket::close()
{
    if (fd_ >= 0)
    {
        ::close(fd_);
        fd_ = -1;
    }
}

} // namespace p33r0x::net