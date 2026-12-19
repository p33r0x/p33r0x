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

#include "net/tcp.h"

#include "i18n.h"

#include <arpa/inet.h> // inet_ntop, INET6_ADDRSTRLEN
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <memory>
#include <string>
#include <utility>

namespace p33r0x::net
{
namespace
{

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

// Resolve host:port to a list of addresses (IPv4 and IPv6, hostnames
// included) via getaddrinfo. nullptr on failure. `flags` is AI_PASSIVE for a
// listening socket, 0 for connect. An empty host yields the getaddrinfo
// default: loopback for connect, wildcard for listen.
AddrInfoPtr resolve_addresses(const std::string& host, uint16_t port, int flags)
{
    struct addrinfo hints{};
    hints.ai_family           = AF_UNSPEC; // IPv4 and IPv6
    hints.ai_socktype         = SOCK_STREAM;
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

void send_all(int fd, const uint8_t* p, size_t n)
{
    size_t sent = 0;
    while (sent < n)
    {
        const ssize_t w = ::send(fd, p + sent, n - sent, MSG_NOSIGNAL);
        if (w < 0)
        {
            if (errno == EINTR)
                continue;
            throw NetError(std::string("send: ") + std::strerror(errno));
        }
        sent += static_cast<size_t>(w);
    }
}

// recv_frame grows its buffer in chunks of this size: a peer that declares
// a huge frame and then stalls must not make us allocate (and zero-fill) the
// whole declared length up front (audit M2). A stalled peer holds at most one
// chunk of memory per connection.
constexpr uint32_t kRecvChunkSize = 64 * 1024;

void recv_all(int fd, uint8_t* p, size_t n)
{
    size_t got = 0;
    while (got < n)
    {
        const ssize_t r = ::recv(fd, p + got, n - got, 0);
        if (r == 0)
            throw NetError(gettext("connection closed by peer"));
        if (r < 0)
        {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                throw NetError(gettext("receive timeout"));
            throw NetError(std::string("recv: ") + std::strerror(errno));
        }
        got += static_cast<size_t>(r);
    }
}

} // namespace

// --- TcpConnection ---

TcpConnection TcpConnection::connect_to(const std::string& host, uint16_t port)
{
    const AddrInfoPtr res = resolve_addresses(host, port, 0);
    if (!res)
        throw NetError(i18n::format(gettext("cannot resolve address: {0}"), host));

    // Try every resolved address (IPv4 and IPv6) until one connects.
    int last_errno = 0;
    for (const addrinfo* ai = res.get(); ai != nullptr; ai = ai->ai_next)
    {
        const int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
        {
            last_errno = errno;
            continue;
        }
        if (::connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            return TcpConnection(fd);
        last_errno = errno;
        ::close(fd);
    }
    throw NetError(i18n::format(
            gettext("cannot connect to {0}:{1}: {2}"), host, port, std::strerror(last_errno)));
}

TcpConnection::TcpConnection(int fd) : fd_(fd) {}

TcpConnection::~TcpConnection()
{ close(); }

TcpConnection::TcpConnection(TcpConnection&& o) noexcept : fd_(o.fd_)
{ o.fd_ = -1; }

TcpConnection& TcpConnection::operator=(TcpConnection&& o) noexcept
{
    if (this != &o)
    {
        close();
        fd_   = o.fd_;
        o.fd_ = -1;
    }
    return *this;
}

void TcpConnection::close()
{
    if (fd_ >= 0)
    {
        ::close(fd_);
        fd_ = -1;
    }
}

void TcpConnection::set_timeouts(int send_ms, int recv_ms) const
{
    if (fd_ >= 0)
        apply_timeouts(fd_, send_ms, recv_ms);
}

bool TcpConnection::peer_address(std::string& host, uint16_t& port) const
{
    sockaddr_storage addr{};
    socklen_t        len = sizeof(addr);
    if (fd_ < 0 || ::getpeername(fd_, reinterpret_cast<sockaddr*>(&addr), &len) != 0)
        return false;
    std::array<char, INET6_ADDRSTRLEN> buf{};
    if (addr.ss_family == AF_INET)
    {
        const auto* sin = reinterpret_cast<sockaddr_in*>(&addr);
        if (::inet_ntop(AF_INET, &sin->sin_addr, buf.data(), buf.size()) == nullptr)
            return false;
        host = buf.data();
        port = ::ntohs(sin->sin_port);
        return true;
    }
    if (addr.ss_family == AF_INET6)
    {
        const auto* sin6 = reinterpret_cast<sockaddr_in6*>(&addr);
        if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf.data(), buf.size()) == nullptr)
            return false;
        host = buf.data();
        port = ::ntohs(sin6->sin6_port);
        return true;
    }
    return false;
}

void TcpConnection::send_frame(std::span<const uint8_t> data) const
{
    if (fd_ < 0)
        throw NetError(gettext("send_frame: socket closed"));
    if (data.size() > kMaxFrameSize)
        throw NetError(gettext("frame too large"));
    const uint32_t         len = static_cast<uint32_t>(data.size());
    std::array<uint8_t, 4> hdr{};
    hdr[0] = len & 0xff;
    hdr[1] = (len >> 8) & 0xff;
    hdr[2] = (len >> 16) & 0xff;
    hdr[3] = (len >> 24) & 0xff;
    send_all(fd_, hdr.data(), hdr.size());
    if (!data.empty())
        send_all(fd_, data.data(), data.size());
}

std::vector<uint8_t> TcpConnection::recv_frame() const
{
    if (fd_ < 0)
        throw NetError(gettext("recv_frame: socket closed"));
    std::array<uint8_t, 4> hdr{};
    recv_all(fd_, hdr.data(), hdr.size());
    const uint32_t len = static_cast<uint32_t>(hdr[0]) | (static_cast<uint32_t>(hdr[1]) << 8)
                         | (static_cast<uint32_t>(hdr[2]) << 16) | (static_cast<uint32_t>(hdr[3]) << 24);
    if (len > kMaxFrameSize)
        throw NetError(gettext("received frame too large"));
    std::vector<uint8_t> buf;
    for (uint32_t got = 0; got < len;)
    {
        const uint32_t want = std::min<uint32_t>(kRecvChunkSize, len - got);
        buf.resize(got + want);
        recv_all(fd_, buf.data() + got, want);
        got += want;
    }
    return buf;
}

// --- TcpListener ---

TcpListener TcpListener::listen_on(const std::string& host, uint16_t port)
{
    const AddrInfoPtr res = resolve_addresses(host, port, AI_PASSIVE);
    if (!res)
        throw NetError(i18n::format(gettext("cannot resolve address: {0}"), host));

    // Bind+listen on the first resolved address that works. For an empty host
    // this is the wildcard (all interfaces); pass "0.0.0.0"/"::"/"localhost"
    // to choose explicitly.
    int last_errno = 0;
    for (const addrinfo* ai = res.get(); ai != nullptr; ai = ai->ai_next)
    {
        const int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
        {
            last_errno = errno;
            continue;
        }
        const int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (::bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && ::listen(fd, 16) == 0)
        {
            struct sockaddr_storage sa{};
            socklen_t               slen   = sizeof(sa);
            uint16_t                actual = port;
            if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&sa), &slen) == 0)
                actual = sockaddr_port(reinterpret_cast<struct sockaddr*>(&sa));
            return TcpListener(fd, actual);
        }
        last_errno = errno;
        ::close(fd);
    }
    throw NetError(i18n::format(gettext("cannot listen on {0}: {1}"), host, std::strerror(last_errno)));
}

TcpListener::TcpListener(int fd, uint16_t port) : fd_(fd), port_(port) {}

TcpListener::~TcpListener()
{ close(); }

TcpListener::TcpListener(TcpListener&& o) noexcept : fd_(o.fd_), port_(o.port_)
{
    o.fd_   = -1;
    o.port_ = 0;
}

TcpListener& TcpListener::operator=(TcpListener&& o) noexcept
{
    if (this != &o)
    {
        close();
        fd_     = o.fd_;
        port_   = o.port_;
        o.fd_   = -1;
        o.port_ = 0;
    }
    return *this;
}

void TcpListener::close()
{
    if (fd_ >= 0)
    {
        ::close(fd_);
        fd_ = -1;
    }
}

TcpConnection TcpListener::accept_one() const
{
    for (;;)
    {
        const int fd = ::accept(fd_, nullptr, nullptr);
        if (fd >= 0)
            return TcpConnection(fd);
        if (errno == EINTR)
            continue;
        throw NetError(std::string("accept: ") + std::strerror(errno));
    }
}

} // namespace p33r0x::net