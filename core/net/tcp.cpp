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

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <utility>

namespace p33r0x::net
{
namespace
{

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

// v1: localhost/"" -> loopback; otherwise an IPv4 literal only.
bool resolve_v4(const std::string& host, struct sockaddr_in& addr)
{
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    if (host.empty() || host == "localhost")
    {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        return true;
    }
    return ::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) == 1;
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
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        throw NetError(std::string("socket: ") + std::strerror(errno));
    struct sockaddr_in addr{};
    if (!resolve_v4(host, addr))
    {
        ::close(fd);
        throw NetError(i18n::format(gettext("cannot resolve address (v1: localhost/IPv4): {0}"), host));
    }
    addr.sin_port = htons(port);
    if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0)
    {
        const int e = errno;
        ::close(fd);
        throw NetError(std::string("connect: ") + std::strerror(e));
    }
    return TcpConnection(fd);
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
    std::vector<uint8_t> buf(len);
    if (len != 0)
        recv_all(fd_, buf.data(), len);
    return buf;
}

// --- TcpListener ---

TcpListener TcpListener::listen_on(const std::string& host, uint16_t port)
{
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        throw NetError(std::string("socket: ") + std::strerror(errno));
    const int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr{};
    if (!resolve_v4(host, addr))
    {
        ::close(fd);
        throw NetError(i18n::format(gettext("cannot resolve address (v1: localhost/IPv4): {0}"), host));
    }
    addr.sin_port = htons(port);
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0)
    {
        const int e = errno;
        ::close(fd);
        throw NetError(std::string("bind: ") + std::strerror(e));
    }
    if (::listen(fd, 16) < 0)
    {
        const int e = errno;
        ::close(fd);
        throw NetError(std::string("listen: ") + std::strerror(e));
    }
    // The actual port (matters when port=0 — ephemeral).
    struct sockaddr_in bound{};
    socklen_t          blen   = sizeof(bound);
    uint16_t           actual = port;
    if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&bound), &blen) == 0)
        actual = ntohs(bound.sin_port);
    return TcpListener(fd, actual);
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