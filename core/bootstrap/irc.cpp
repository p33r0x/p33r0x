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

#include "bootstrap/irc.h"

#include "bootstrap/bootstrap.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "net/tcp.h"

#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <random>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace p33r0x::bootstrap
{

namespace
{

// Upper bound for a single IRC line read into the recv_line buffer. IRC lines
// are short (RFC 1459: 512 bytes); this is a generous safety cap so a peer that
// never sends a newline cannot grow the buffer without bound.
constexpr std::size_t kMaxIrcLine = 8192;

// Default recv timeout for irc_discover, ms: how long to wait for the bot's
// answer lines before giving up.
constexpr int kDiscoverRecvTimeoutMs = 5000;

uint64_t system_now_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

// Split `s` into whitespace-separated tokens (views into `s`). Used to parse the
// space-separated !p33r0x-* command bodies.
std::vector<std::string_view> split_tokens(std::string_view s)
{
    std::vector<std::string_view> tokens;
    std::size_t                   i = 0;
    while (i < s.size())
    {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t'))
            ++i;
        const std::size_t start = i;
        while (i < s.size() && s[i] != ' ' && s[i] != '\t')
            ++i;
        if (i > start)
            tokens.emplace_back(s.substr(start, i - start));
    }
    return tokens;
}

// Parse an unsigned decimal integer (all digits). out is left unchanged on
// error. Overflow is checked per digit: 20 digits can exceed UINT64_MAX, so
// the length guard alone is not enough (audit L3).
bool parse_uint(std::string_view tok, uint64_t& out)
{
    if (tok.empty() || tok.size() > 20)
        return false;
    uint64_t value = 0;
    for (const char c : tok)
    {
        if (c < '0' || c > '9')
            return false;
        const uint64_t digit = static_cast<uint64_t>(c - '0');
        if (value > (UINT64_MAX - digit) / 10)
            return false; // the next step would overflow
        value = (value * 10) + digit;
    }
    out = value;
    return true;
}

// Parse a port token: an integer within 0..65535.
bool parse_port_token(std::string_view tok, uint16_t& out)
{
    uint64_t value = 0;
    if (!parse_uint(tok, value) || value > 65535)
        return false;
    out = static_cast<uint16_t>(value);
    return true;
}

// Build a random IRC nickname for the discovery client (the bot does not care
// about the nick; it only needs a unique one to avoid collisions in the channel).
std::string random_nick()
{
    static constexpr std::string_view kChars = "abcdefghijklmnopqrstuvwxyz0123456789";
    std::random_device                rd;
    std::string                       nick = "p33r0x";
    for (int i = 0; i < 8; ++i)
        nick.push_back(kChars[rd() % kChars.size()]);
    return nick;
}

// A host token must be a bounded printable-ASCII string (no control
// characters, no space, no non-ASCII, <= 255 bytes — aligning with the
// mDNS and DNS-seed formats). The host is stored and echoed to every
// querier, so an unvalidated one could carry terminal escapes (\r, ESC,
// NUL) or bloat the list response (audit M4).
bool valid_host_token(std::string_view tok)
{
    if (tok.empty() || tok.size() > 255)
        return false;
    return std::ranges::all_of(tok,
                               [](char c)
                               {
                                   const unsigned uc = static_cast<unsigned char>(c);
                                   return uc >= 0x21 && uc <= 0x7e; // printable, no space, no DEL, ASCII only
                               });
}

} // namespace

bool parse_announcement(std::string_view body, uint64_t now_ms, uint64_t max_age_ms, dht::NodeContact& out)
{
    const std::vector<std::string_view> tokens = split_tokens(body);
    // !p33r0x-seed <hex64> <ts_ms> <host> <port>
    if (tokens.size() != 5 || tokens[0] != kSeedCmd)
        return false;

    dht::NodeId id;
    if (!dht::NodeId::from_hex(tokens[1], id))
        return false;

    uint64_t ts_ms = 0;
    if (!parse_uint(tokens[2], ts_ms))
        return false;

    // Staleness: a future timestamp counts as fresh (clock-skew leniency).
    if (max_age_ms != 0 && ts_ms <= now_ms && (now_ms - ts_ms) >= max_age_ms)
        return false;

    uint16_t port = 0;
    if (!parse_port_token(tokens[4], port))
        return false;
    if (!valid_host_token(tokens[3]))
        return false; // audit M4: bound + printable-ASCII host

    dht::NodeContact contact;
    contact.id            = id;
    contact.endpoint.host = std::string(tokens[3]);
    contact.endpoint.port = port;
    out                   = std::move(contact);
    return true;
}

std::string format_announcement(const dht::NodeContact& contact, uint64_t ts_ms)
{
    std::string body{ kSeedCmd };
    body += ' ';
    body += contact.id.to_hex();
    body += ' ';
    body += std::to_string(ts_ms);
    body += ' ';
    body += contact.endpoint.host;
    body += ' ';
    body += std::to_string(contact.endpoint.port);
    return body;
}

bool parse_peer(std::string_view body, dht::NodeContact& out)
{
    const std::vector<std::string_view> tokens = split_tokens(body);
    // !p33r0x-peer <hex64> <host> <port>
    if (tokens.size() != 4 || tokens[0] != kPeerCmd)
        return false;

    dht::NodeId id;
    if (!dht::NodeId::from_hex(tokens[1], id))
        return false;

    uint16_t port = 0;
    if (!parse_port_token(tokens[3], port))
        return false;
    if (!valid_host_token(tokens[2]))
        return false; // audit M4: bound + printable-ASCII host

    dht::NodeContact contact;
    contact.id            = id;
    contact.endpoint.host = std::string(tokens[2]);
    contact.endpoint.port = port;
    out                   = std::move(contact);
    return true;
}

std::string format_peer(const dht::NodeContact& contact)
{
    std::string body{ kPeerCmd };
    body += ' ';
    body += contact.id.to_hex();
    body += ' ';
    body += contact.endpoint.host;
    body += ' ';
    body += std::to_string(contact.endpoint.port);
    return body;
}

bool parse_list_end(std::string_view body, uint64_t& out)
{
    const std::vector<std::string_view> tokens = split_tokens(body);
    // !p33r0x-end <count>
    if (tokens.size() != 2 || tokens[0] != kEndCmd)
        return false;
    return parse_uint(tokens[1], out);
}

std::string format_list_end(uint64_t count)
{
    std::string body{ kEndCmd };
    body += ' ';
    body += std::to_string(count);
    return body;
}

bool is_list_query(std::string_view body)
{
    const std::vector<std::string_view> tokens = split_tokens(body);
    return !tokens.empty() && tokens[0] == kListCmd;
}

std::string extract_irc_body(std::string_view line)
{
    // The trailing parameter starts after the first " :" (space + colon). Only
    // the trailing parameter may contain spaces, so this is unambiguous.
    const std::size_t pos = line.find(" :");
    if (pos == std::string_view::npos)
        return {};
    return std::string(line.substr(pos + 2));
}

// --- IrcConnection ---

IrcConnection IrcConnection::connect_to(const std::string& host, uint16_t port)
{ return IrcConnection(net::TcpConnection::connect_to(host, port)); }

IrcConnection::IrcConnection(net::TcpConnection conn) : conn_(std::move(conn)) {}

IrcConnection::IrcConnection(IrcConnection&& other) noexcept :
    conn_(std::move(other.conn_)), buffer_(std::move(other.buffer_))
{
}

IrcConnection& IrcConnection::operator=(IrcConnection&& other) noexcept
{
    if (this != &other)
    {
        conn_   = std::move(other.conn_);
        buffer_ = std::move(other.buffer_);
    }
    return *this;
}

void IrcConnection::send_line(std::string_view line) const
{
    const int fd = conn_.fd();
    if (fd < 0)
        throw net::NetError("send_line: socket closed");
    std::string payload;
    payload.reserve(line.size() + 2);
    payload.append(line);
    payload += "\r\n";
    std::size_t sent = 0;
    while (sent < payload.size())
    {
        const ssize_t w = ::send(fd, payload.data() + sent, payload.size() - sent, MSG_NOSIGNAL);
        if (w < 0)
        {
            if (errno == EINTR)
                continue;
            throw net::NetError(std::string("send: ") + std::strerror(errno));
        }
        sent += static_cast<std::size_t>(w);
    }
}

bool IrcConnection::recv_line(std::string& out)
{
    const int fd = conn_.fd();
    if (fd < 0)
        return false;
    // Look for a complete line already buffered.
    for (;;)
    {
        const std::size_t nl = buffer_.find('\n');
        if (nl != std::string::npos)
        {
            // Strip the trailing CRLF (or LF).
            std::size_t end = nl;
            if (end > 0 && buffer_[end - 1] == '\r')
                --end;
            out.assign(buffer_, 0, end);
            buffer_.erase(0, nl + 1);
            return true;
        }
        if (buffer_.size() >= kMaxIrcLine)
            return false; // line too long / no newline: give up on this connection
        std::array<char, 1024> chunk{};
        const ssize_t          r = ::recv(fd, chunk.data(), chunk.size(), 0);
        if (r == 0)
            return false; // EOF
        if (r < 0)
        {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return false; // timeout
            return false;
        }
        buffer_.append(chunk.data(), static_cast<std::size_t>(r));
    }
}

void IrcConnection::set_timeouts(int send_ms, int recv_ms) const
{ conn_.set_timeouts(send_ms, recv_ms); }

bool IrcConnection::answer_ping(const std::string& line) const
{
    // A PING is "PING <token>" or "PING :token"; echo the token back as PONG.
    if (line.rfind("PING", 0) != 0)
        return false;
    std::string_view rest{ line };
    rest.remove_prefix(4); // skip "PING"
    while (!rest.empty() && (rest[0] == ' ' || rest[0] == '\t'))
        rest.remove_prefix(1);
    if (!rest.empty() && rest[0] == ':')
        rest.remove_prefix(1);
    if (rest.empty())
        rest = "p33r0x";
    try
    {
        std::string pong{ "PONG " };
        pong.append(rest);
        send_line(pong);
    }
    catch (const net::NetError&)
    {
        // The connection is gone; the caller's next recv_line will surface it.
        return true;
    }
    return true;
}

// --- irc_discover ---

std::vector<dht::NodeContact> irc_discover(const IrcDiscovery& cfg)
{
    std::vector<dht::NodeContact> contacts;
    if (!cfg.enabled || cfg.server.empty() || cfg.channel.empty())
        return contacts;

    try
    {
        IrcConnection conn = IrcConnection::connect_to(cfg.server, cfg.port);
        conn.set_timeouts(kDiscoverRecvTimeoutMs, kDiscoverRecvTimeoutMs);

        const std::string nick = random_nick();
        conn.send_line("NICK " + nick);
        conn.send_line("USER " + nick + " 0 * :p33r0x");
        conn.send_line("JOIN " + cfg.channel);

        // Ask the bot for the peer list. The bot answers with !p33r0x-peer lines
        // and a final !p33r0x-end, as private messages to us.
        conn.send_line("PRIVMSG " + cfg.channel + " :" + std::string(kListCmd));

        const uint64_t deadline = system_now_ms() + static_cast<uint64_t>(kDiscoverRecvTimeoutMs);
        // Audit L6: dedup by node id and cap the table — a malicious or
        // compromised bot server must not make the client accumulate an
        // unbounded number of contacts.
        std::set<dht::NodeId> seen;
        for (;;)
        {
            if (system_now_ms() >= deadline)
                break; // total-time guard (a chatty peer must not hang us)
            std::string line;
            if (!conn.recv_line(line))
                break; // EOF / timeout / error: stop collecting
            if (conn.answer_ping(line))
                continue;
            const std::string body = extract_irc_body(line);
            if (body.empty())
                continue;
            dht::NodeContact contact;
            if (parse_peer(body, contact))
            {
                if (seen.insert(contact.id).second)
                {
                    contacts.push_back(contact);
                    if (contacts.size() >= kMaxDiscoveredContacts)
                        break; // the cap: we have enough, drop the rest
                }
                continue;
            }
            uint64_t count = 0;
            if (parse_list_end(body, count))
                break; // end of the bot's answer
        }
    }
    catch (const net::NetError&)
    {
        // Unreachable bot / network error: discovery yields nothing (the chain
        // falls through to the next source).
        return {};
    }
    return contacts;
}

} // namespace p33r0x::bootstrap