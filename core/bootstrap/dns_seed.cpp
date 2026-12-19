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

#include "bootstrap/dns_seed.h"

#include "bootstrap/bootstrap.h"

#include <arpa/nameser.h>
#include <resolv.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <string>
#include <utility>

namespace p33r0x::bootstrap
{

namespace
{

// Upper bound for the DNS answer buffer. Small bootstrap manifests fit; larger
// ones rely on the resolver's TCP fallback.
constexpr std::size_t kDnsBufSize = 8192;

uint64_t system_now_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

// Cursor-based bounds-checked reader over the manifest bytes (little-endian).
struct Reader
{
    std::span<const uint8_t> data;
    std::size_t              off = 0;

    bool u8(uint8_t& out)
    {
        if (off + 1 > data.size())
            return false;
        out = data[off];
        ++off;
        return true;
    }

    bool u16le(uint16_t& out)
    {
        if (off + 2 > data.size())
            return false;
        out = static_cast<uint16_t>(data[off] | (static_cast<uint16_t>(data[off + 1]) << 8));
        off += 2;
        return true;
    }

    bool u64le(uint64_t& out)
    {
        if (off + 8 > data.size())
            return false;
        uint64_t v = 0;
        for (std::size_t k = 0; k < 8; ++k)
            v = (v << 8) | data[off + 7 - k];
        off += 8;
        out = v;
        return true;
    }

    bool take(std::size_t n, std::span<const uint8_t>& out)
    {
        if (n > data.size() - off)
            return false;
        out = data.subspan(off, n);
        off += n;
        return true;
    }
};

// Skip a DNS name at `pos` (labels; a compression pointer is 2 bytes). False
// if it runs past the message.
bool skip_dns_name(std::span<const uint8_t> msg, std::size_t& pos)
{
    for (;;)
    {
        if (pos >= msg.size())
            return false;
        const uint8_t len = msg[pos];
        if (len == 0)
        {
            ++pos;
            return true;
        }
        if ((len & 0xC0) == 0xC0)
        {
            pos += 2;
            return true;
        }
        if (pos + 1 + len > msg.size())
            return false;
        pos += 1 + len;
    }
}

uint16_t read_u16be(std::span<const uint8_t> msg, std::size_t off)
{ return static_cast<uint16_t>((static_cast<uint16_t>(msg[off]) << 8) | msg[off + 1]); }

} // namespace

std::vector<dht::NodeContact> parse_dns_manifest(std::span<const uint8_t> data, uint64_t now_ms)
{
    std::vector<dht::NodeContact> contacts;
    Reader                        r{ data };
    uint8_t                       ver   = 0;
    uint64_t                      ts    = 0;
    uint64_t                      ttl   = 0;
    uint16_t                      count = 0;
    if (!r.u8(ver) || ver != 1)
        return {};
    if (!r.u64le(ts) || !r.u64le(ttl) || !r.u16le(count))
        return {};
    if (ttl != 0 && now_ms >= ts + ttl)
        return {}; // stale

    for (uint16_t i = 0; i < count; ++i)
    {
        std::span<const uint8_t> id_bytes;
        if (!r.take(dht::NodeId::kSize, id_bytes))
            return {};
        uint8_t host_len = 0;
        if (!r.u8(host_len))
            return {};
        std::span<const uint8_t> host_bytes;
        if (!r.take(host_len, host_bytes))
            return {};
        uint16_t port = 0;
        if (!r.u16le(port))
            return {};

        dht::NodeContact c;
        c.id = dht::NodeId::from_bytes(id_bytes);
        // Validate the host (audit M4 model, shared validator): the manifest
        // is unsigned and the host reaches connect_to()/getaddrinfo().
        const std::string_view host_view(reinterpret_cast<const char*>(host_bytes.data()),
                                         host_bytes.size());
        if (!valid_host_token(host_view))
            return {};
        c.endpoint.host.assign(host_view.begin(), host_view.end());
        c.endpoint.port = port;
        contacts.push_back(std::move(c));
    }
    return contacts;
}

std::vector<uint8_t> build_dns_manifest(uint64_t ts, uint64_t ttl, std::span<const dht::NodeContact> entries)
{
    std::vector<uint8_t> m;
    m.push_back(1); // ver
    for (int i = 0; i < 8; ++i)
        m.push_back(static_cast<uint8_t>((ts >> (8 * i)) & 0xff));
    for (int i = 0; i < 8; ++i)
        m.push_back(static_cast<uint8_t>((ttl >> (8 * i)) & 0xff));
    const uint16_t count = static_cast<uint16_t>(entries.size());
    m.push_back(static_cast<uint8_t>(count & 0xff));
    m.push_back(static_cast<uint8_t>((count >> 8) & 0xff));
    for (const dht::NodeContact& c : entries)
    {
        const auto& id_bytes = c.id.bytes();
        m.insert(m.end(), id_bytes.begin(), id_bytes.end());
        m.push_back(static_cast<uint8_t>(c.endpoint.host.size()));
        m.insert(m.end(), c.endpoint.host.begin(), c.endpoint.host.end());
        m.push_back(static_cast<uint8_t>(c.endpoint.port & 0xff));
        m.push_back(static_cast<uint8_t>((c.endpoint.port >> 8) & 0xff));
    }
    return m;
}

std::vector<uint8_t> hex_decode(std::string_view hex)
{
    if (hex.size() % 2 != 0)
        return {};
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    const auto nibble = [](char c) -> int
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < hex.size(); i += 2)
    {
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0)
            return {};
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::string hex_encode(std::span<const uint8_t> data)
{
    std::string s;
    s.reserve(data.size() * 2);
    const auto digit = [](uint8_t v) -> char
    { return v < 10 ? static_cast<char>('0' + v) : static_cast<char>('a' + v - 10); };
    for (const uint8_t b : data)
    {
        s.push_back(digit(b >> 4));
        s.push_back(digit(b & 0x0f));
    }
    return s;
}

std::vector<std::string> extract_dns_txt(std::span<const uint8_t> message)
{
    std::vector<std::string> result;
    if (message.size() < 12)
        return {};
    const std::size_t qdcount = read_u16be(message, 4);
    const std::size_t ancount = read_u16be(message, 6);
    std::size_t       pos     = 12;

    // Question section: skip each QNAME + QTYPE(2) + QCLASS(2).
    for (std::size_t i = 0; i < qdcount; ++i)
    {
        if (!skip_dns_name(message, pos) || pos + 4 > message.size())
            return {};
        pos += 4;
    }

    // Answer section.
    for (std::size_t i = 0; i < ancount; ++i)
    {
        if (!skip_dns_name(message, pos) || pos + 10 > message.size())
            return {};
        const std::size_t type     = read_u16be(message, pos);
        const std::size_t rdlength = read_u16be(message, pos + 8);
        const std::size_t rdata    = pos + 10;
        if (rdata + rdlength > message.size())
            return {};
        if (type == T_TXT)
        {
            // RDATA: a sequence of character-strings (1 length byte + chars).
            std::size_t       j   = rdata;
            const std::size_t end = rdata + rdlength;
            while (j < end)
            {
                const std::size_t len = message[j];
                ++j;
                if (j + len > end)
                    return {};
                result.emplace_back(reinterpret_cast<const char*>(message.subspan(j, len).data()), len);
                j += len;
            }
        }
        pos = rdata + rdlength;
    }
    return result;
}

std::vector<dht::NodeContact> fetch_dns_seed(std::string_view domain)
{
    if (domain.empty())
        return {};
    const std::string                      host(domain); // res_query wants NUL-termination
    std::array<unsigned char, kDnsBufSize> buf{};
    const int n = ::res_query(host.c_str(), C_IN, T_TXT, buf.data(), static_cast<int>(buf.size()));
    if (n < 0)
        return {}; // DNS failure
    const std::span<const uint8_t> msg(reinterpret_cast<const uint8_t*>(buf.data()),
                                       static_cast<std::size_t>(n));
    const std::vector<std::string> txts = extract_dns_txt(msg);
    if (txts.empty())
        return {};
    std::string hex;
    for (const std::string& s : txts)
        hex += s;
    const std::vector<uint8_t> manifest = hex_decode(hex);
    return parse_dns_manifest(manifest, system_now_ms());
}

} // namespace p33r0x::bootstrap