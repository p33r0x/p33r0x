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

#include "bootstrap/mdns.h"

#include "bootstrap/bootstrap.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "net/tcp.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <map>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace p33r0x::bootstrap
{

namespace
{

// Upper bound for a received beacon packet. An Announce is ~41 bytes + the
// host; anything larger is garbage or an attempt to overflow the buffer.
constexpr std::size_t kMaxPacket = 2048;

// Monotonic milliseconds (for intervals, deadlines and peer freshness — never
// affected by wall-clock adjustments).
uint64_t now_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now().time_since_epoch())
                                         .count());
}

// RAII: closes a socket descriptor on scope exit.
class SocketGuard
{
public:
    explicit SocketGuard(int fd) : fd_(fd) {}
    ~SocketGuard()
    {
        if (fd_ >= 0)
            ::close(fd_);
    }
    SocketGuard(const SocketGuard&)            = delete;
    SocketGuard& operator=(const SocketGuard&) = delete;

private:
    int fd_;
};

// Create a UDP socket, bind it to the multicast port, join the group and set
// the multicast options. `interface` is an optional IPv4 address string for
// join/send (empty — kernel default). Throws NetError on failure; the socket
// is closed on every error path.
int setup_multicast_socket(std::string_view group, uint16_t port, std::string_view interface)
{
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        throw net::NetError(std::string("mdns socket: ") + std::strerror(errno));
    const int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    struct sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port        = htons(port);
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0)
    {
        const int e = errno;
        ::close(fd);
        throw net::NetError(std::string("mdns bind: ") + std::strerror(e));
    }
    struct ip_mreq mreq{};
    if (::inet_pton(AF_INET, std::string(group).c_str(), &mreq.imr_multiaddr) != 1)
    {
        ::close(fd);
        throw net::NetError("mdns: invalid multicast group");
    }
    if (!interface.empty())
    {
        if (::inet_pton(AF_INET, std::string(interface).c_str(), &mreq.imr_interface) != 1)
        {
            ::close(fd);
            throw net::NetError("mdns: invalid interface address");
        }
    }
    else
    {
        mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    }
    if (::setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0)
    {
        const int e = errno;
        ::close(fd);
        throw net::NetError(std::string("mdns join group: ") + std::strerror(e));
    }
    if (!interface.empty()
        && ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &mreq.imr_interface, sizeof(mreq.imr_interface)) < 0)
    {
        const int e = errno;
        ::close(fd);
        throw net::NetError(std::string("mdns IP_MULTICAST_IF: ") + std::strerror(e));
    }
    const uint8_t ttl = 1; // Stay on the local subnet.
    ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
    const int loop = 1; // Loop on; own packets are filtered by node_id/type.
    ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));
    return fd;
}

// Send data to the multicast group (fire-and-forget: a transient send failure
// is not fatal for a beacon, the next announce retries).
void send_multicast(int fd, std::string_view group, uint16_t port, const std::vector<uint8_t>& data)
{
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    ::inet_pton(AF_INET, std::string(group).c_str(), &addr.sin_addr);
    addr.sin_port = htons(port);
    ::sendto(fd, data.data(), data.size(), 0, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
}

// Build a NodeContact from an id and an endpoint.
dht::NodeContact make_contact(const dht::NodeId& id, const dht::Endpoint& ep)
{
    dht::NodeContact contact;
    contact.id       = id;
    contact.endpoint = ep;
    return contact;
}

} // namespace

// --- Packet format (pure functions, unit-tested offline) ---

std::vector<uint8_t> encode_announce(const dht::NodeContact& contact)
{
    std::vector<uint8_t> pkt;
    pkt.reserve(4 + 1 + 1 + dht::NodeId::kSize + 1 + contact.endpoint.host.size() + 2);
    pkt.push_back(static_cast<uint8_t>(kMdnsMagic & 0xff));
    pkt.push_back(static_cast<uint8_t>((kMdnsMagic >> 8) & 0xff));
    pkt.push_back(static_cast<uint8_t>((kMdnsMagic >> 16) & 0xff));
    pkt.push_back(static_cast<uint8_t>((kMdnsMagic >> 24) & 0xff));
    pkt.push_back(kMdnsVersion);
    pkt.push_back(static_cast<uint8_t>(MdnsType::Announce));
    const auto& id_bytes = contact.id.bytes();
    pkt.insert(pkt.end(), id_bytes.begin(), id_bytes.end());
    pkt.push_back(static_cast<uint8_t>(contact.endpoint.host.size()));
    pkt.insert(pkt.end(), contact.endpoint.host.begin(), contact.endpoint.host.end());
    pkt.push_back(static_cast<uint8_t>(contact.endpoint.port & 0xff));
    pkt.push_back(static_cast<uint8_t>((contact.endpoint.port >> 8) & 0xff));
    return pkt;
}

std::vector<uint8_t> encode_query()
{
    std::vector<uint8_t> pkt;
    pkt.reserve(6);
    pkt.push_back(static_cast<uint8_t>(kMdnsMagic & 0xff));
    pkt.push_back(static_cast<uint8_t>((kMdnsMagic >> 8) & 0xff));
    pkt.push_back(static_cast<uint8_t>((kMdnsMagic >> 16) & 0xff));
    pkt.push_back(static_cast<uint8_t>((kMdnsMagic >> 24) & 0xff));
    pkt.push_back(kMdnsVersion);
    pkt.push_back(static_cast<uint8_t>(MdnsType::Query));
    return pkt;
}

bool decode_mdns_message(std::span<const uint8_t> data, MdnsMessage& out)
{
    // Header: magic(4) + version(1) + type(1).
    if (data.size() < 6)
        return false;
    const uint32_t magic = static_cast<uint32_t>(data[0]) | (static_cast<uint32_t>(data[1]) << 8)
                           | (static_cast<uint32_t>(data[2]) << 16)
                           | (static_cast<uint32_t>(data[3]) << 24);
    if (magic != kMdnsMagic)
        return false;
    if (data[4] != kMdnsVersion)
        return false;
    const uint8_t type = data[5];
    if (type == static_cast<uint8_t>(MdnsType::Query))
    {
        out.type = MdnsType::Query;
        return true;
    }
    if (type != static_cast<uint8_t>(MdnsType::Announce))
        return false; // Unknown type.
    // Announce payload: node_id(32) + host_len(1) + host(host_len) + port(2).
    std::size_t off = 6;
    if (data.size() < off + dht::NodeId::kSize + 1 + 2)
        return false;
    dht::NodeContact contact;
    contact.id = dht::NodeId::from_bytes(data.subspan(off, dht::NodeId::kSize));
    off += dht::NodeId::kSize;
    const std::size_t host_len = data[off];
    ++off;
    if (data.size() < off + host_len + 2)
        return false;
    // Validate the host (audit M4 model, shared validator): the announce
    // comes from the LAN, and the host is echoed to every querier.
    const std::string_view host_view(
            reinterpret_cast<const char*>(data.subspan(off, host_len).data()), host_len);
    if (!valid_host_token(host_view))
        return false;
    contact.endpoint.host.assign(host_view.begin(), host_view.end());
    off += host_len;
    contact.endpoint.port =
            static_cast<uint16_t>(data[off] | (static_cast<uint16_t>(data[off + 1]) << 8));
    out.type    = MdnsType::Announce;
    out.contact = std::move(contact);
    return true;
}

// --- MdnsBeacon ---

MdnsBeacon::MdnsBeacon(dht::NodeId   local_id,
                       dht::Endpoint local_endpoint,
                       std::string   interface,
                       uint64_t      announce_interval_ms,
                       uint64_t      peer_ttl_ms) :
    local_id_(local_id),
    local_endpoint_(std::move(local_endpoint)),
    interface_(std::move(interface)),
    announce_interval_ms_(announce_interval_ms),
    peer_ttl_ms_(peer_ttl_ms)
{
}

MdnsBeacon::~MdnsBeacon()
{ stop(); }

void MdnsBeacon::start()
{
    if (fd_ >= 0)
        return; // Already running.
    fd_ = setup_multicast_socket(kMdnsMulticastGroup, kMdnsMulticastPort, interface_);
    struct timeval tv{};
    tv.tv_sec  = 0;
    tv.tv_usec = 200 * 1000L; // 200 ms: notice the stop flag promptly.
    ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    stop_   = false;
    thread_ = std::thread([this] { run(); });
}

void MdnsBeacon::stop()
{
    stop_ = true;
    if (thread_.joinable())
        thread_.join();
    if (fd_ >= 0)
    {
        ::close(fd_);
        fd_ = -1;
    }
}

std::vector<dht::NodeContact> MdnsBeacon::peers() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const uint64_t                    now = now_ms();
    std::vector<dht::NodeContact>     result;
    for (const auto& [id, entry] : peers_)
    {
        if (peer_ttl_ms_ != 0 && (now - entry.second) >= peer_ttl_ms_)
            continue; // Stale: skip (the run loop prunes it soon).
        result.push_back(make_contact(id, entry.first));
    }
    return result;
}

void MdnsBeacon::run()
{
    const dht::NodeContact     local         = make_contact(local_id_, local_endpoint_);
    const std::vector<uint8_t> announce_pkt  = encode_announce(local);
    uint64_t                   next_announce = now_ms(); // Announce immediately on start.
    while (!stop_.load())
    {
        const uint64_t now = now_ms();
        if (now >= next_announce)
        {
            send_multicast(fd_, kMdnsMulticastGroup, kMdnsMulticastPort, announce_pkt);
            next_announce = now + announce_interval_ms_;
        }
        {
            // Prune peers that have not re-announced within the TTL.
            const std::lock_guard<std::mutex> lock(mutex_);
            for (auto it = peers_.begin(); it != peers_.end();)
            {
                if (peer_ttl_ms_ != 0 && (now - it->second.second) >= peer_ttl_ms_)
                    it = peers_.erase(it);
                else
                    ++it;
            }
        }
        std::array<uint8_t, kMaxPacket> buf{};
        const ssize_t                   n = ::recv(fd_, buf.data(), buf.size(), 0);
        if (n > 0)
        {
            handle_packet(buf.data(), static_cast<std::size_t>(n));
        }
        else if (n < 0)
        {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue; // Timeout / signal: recheck the stop flag and the schedule.
            break;        // A real socket error: the beacon cannot continue.
        }
    }
}

void MdnsBeacon::handle_packet(const uint8_t* data, std::size_t len)
{
    MdnsMessage msg;
    if (!decode_mdns_message({ data, len }, msg))
        return;
    if (msg.type == MdnsType::Announce)
    {
        if (msg.contact.id == local_id_)
            return; // Own packet echoed by the multicast loop.
        const std::lock_guard<std::mutex> lock(mutex_);
        // Audit L5: cap the table — a LAN flood of announces with fresh node
        // ids must not grow it without bound. New entries beyond the cap are
        // rejected; re-announces of known peers still refresh.
        if (peers_.size() >= kMaxPeers && !peers_.contains(msg.contact.id))
            return;
        peers_[msg.contact.id] = { msg.contact.endpoint, now_ms() };
    }
    else if (msg.type == MdnsType::Query)
    {
        // Answer with an announcement to the group (as mDNS answers do). This
        // avoids unicast ambiguity when several sockets share the port.
        const dht::NodeContact     local = make_contact(local_id_, local_endpoint_);
        const std::vector<uint8_t> pkt   = encode_announce(local);
        send_multicast(fd_, kMdnsMulticastGroup, kMdnsMulticastPort, pkt);
    }
}

// --- mdns_discover ---

std::vector<dht::NodeContact> mdns_discover(const std::string& interface, uint64_t timeout_ms)
{
    int fd = -1;
    try
    {
        fd = setup_multicast_socket(kMdnsMulticastGroup, kMdnsMulticastPort, interface);
    }
    catch (const net::NetError&)
    {
        return {}; // No multicast interface, join refused, etc.
    }
    const SocketGuard guard{ fd };

    const std::vector<uint8_t> query = encode_query();
    send_multicast(fd, kMdnsMulticastGroup, kMdnsMulticastPort, query);

    struct timeval tv{};
    tv.tv_sec  = 0;
    tv.tv_usec = 100 * 1000L; // 100 ms: recheck the deadline promptly.
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    std::map<dht::NodeId, dht::NodeContact> seen;
    const uint64_t                          deadline = now_ms() + timeout_ms;
    while (now_ms() < deadline)
    {
        std::array<uint8_t, kMaxPacket> buf{};
        const ssize_t                   n = ::recv(fd, buf.data(), buf.size(), 0);
        if (n <= 0)
        {
            if (n < 0 && errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)
                break; // A real error.
            continue;  // Timeout / signal: recheck the deadline.
        }
        MdnsMessage msg;
        if (!decode_mdns_message({ buf.data(), static_cast<std::size_t>(n) }, msg))
            continue;
        if (msg.type != MdnsType::Announce)
            continue; // Skip queries (including our own, looped back).
        // Audit L5: the same cap as the beacon's peer table.
        if (seen.size() >= kMaxPeers && !seen.contains(msg.contact.id))
            continue;
        seen[msg.contact.id] = msg.contact;
    }

    std::vector<dht::NodeContact> contacts;
    contacts.reserve(seen.size());
    for (const auto& [id, contact] : seen)
        contacts.push_back(contact);
    return contacts;
}

} // namespace p33r0x::bootstrap