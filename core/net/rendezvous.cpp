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

#include "net/rendezvous.h"

#include "log.h"
#include "protocol/protocol.h"

#include <arpa/inet.h> // inet_ntop, ntohs
#include <poll.h>
#include <sys/socket.h> // getpeername

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <format>
#include <string_view>
#include <utility>

namespace p33r0x::net
{

namespace
{

// Monotonic milliseconds (for the client heartbeat; immune to wall-clock
// steps).
uint64_t monotonic_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now().time_since_epoch())
                                         .count());
}

// Poll window for the connection loops, ms: short enough to notice the stop
// flag promptly.
constexpr int kPollWindowMs = 250;

// Poll window for the client loop, ms (heartbeats run on the same loop).
constexpr int kClientPollMs = 100;

// I/O timeout for the client connection, ms: a peer that stalls mid-frame
// must not wedge the thread forever.
constexpr int kClientIoTimeoutMs = 2000;

// The first `n` bytes as lowercase hex — a short peer identifier for log
// lines (the full display fingerprint is too long for telemetry).
std::string hex_prefix(const uint8_t* data, std::size_t n)
{
    static constexpr std::string_view kHex = "0123456789abcdef";
    std::string                       out;
    out.reserve(n * 2);
    for (std::size_t i = 0; i < n; i++)
    {
        out.push_back(kHex[data[i] >> 4]);
        out.push_back(kHex[data[i] & 0x0F]);
    }
    return out;
}

// --- little-endian / field codec (local to this module) ---

void push_u16_le(std::vector<uint8_t>& v, uint16_t x)
{
    v.push_back(static_cast<uint8_t>(x & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xff));
}

void push_u32_le(std::vector<uint8_t>& v, uint32_t x)
{
    for (int shift = 0; shift < 32; shift += 8)
        v.push_back(static_cast<uint8_t>((x >> shift) & 0xff));
}

uint16_t get_u16_le(std::span<const uint8_t> d, std::size_t off)
{ return static_cast<uint16_t>(d[off]) | (static_cast<uint16_t>(d[off + 1]) << 8); }

uint32_t get_u32_le(std::span<const uint8_t> d, std::size_t off)
{
    return static_cast<uint32_t>(d[off]) | (static_cast<uint32_t>(d[off + 1]) << 8)
           | (static_cast<uint32_t>(d[off + 2]) << 16) | (static_cast<uint32_t>(d[off + 3]) << 24);
}

// Append 32 raw bytes (a fingerprint).
void push_fp(std::vector<uint8_t>& v, std::span<const uint8_t> fp32)
{ v.insert(v.end(), fp32.begin(), fp32.end()); }

// Read 32 raw bytes at `off`. False if the data is too short.
bool get_fp(std::span<const uint8_t> d, std::size_t off, std::array<uint8_t, 32>& out)
{
    if (off + 32 > d.size())
        return false;
    std::copy(d.begin() + static_cast<std::ptrdiff_t>(off),
              d.begin() + static_cast<std::ptrdiff_t>(off) + 32,
              out.begin());
    return true;
}

// Append a length-prefixed string: len(u32 LE) || bytes.
void push_string(std::vector<uint8_t>& v, const std::string& s)
{
    push_u32_le(v, static_cast<uint32_t>(s.size()));
    v.insert(v.end(), s.begin(), s.end());
}

// Read a length-prefixed string at `off`. False if the data is too short.
bool get_string(std::span<const uint8_t> d, std::size_t off, std::string& out)
{
    if (off + 4 > d.size())
        return false;
    const uint32_t len = get_u32_le(d, off);
    if (static_cast<uint64_t>(len) > d.size() - off - 4)
        return false;
    out.assign(d.begin() + static_cast<std::ptrdiff_t>(off) + 4,
               d.begin() + static_cast<std::ptrdiff_t>(off) + 4 + len);
    return true;
}

} // namespace

std::vector<uint8_t> encode_register(const RegisterMsg& msg)
{
    std::vector<uint8_t> v;
    v.push_back(protocol::kProtocolVersion);
    v.push_back(kRvRegister);
    push_fp(v, msg.fp);
    v.push_back(msg.has_udp ? 1 : 0);
    if (msg.has_udp)
    {
        v.push_back(msg.family);
        v.insert(v.end(), msg.addr.begin(), msg.addr.end());
        push_u16_le(v, msg.port);
    }
    return v;
}

bool decode_register(std::span<const uint8_t> payload, RegisterMsg& out)
{
    // ver(1) || type(1) || fp(32) || has_udp(1) [|| family(1) || addr(16) || port(2)]
    if (payload.size() < 35 || !protocol::is_wire_version_supported(payload[0]) || payload[1] != kRvRegister)
        return false;
    RegisterMsg msg{};
    if (!get_fp(payload, 2, msg.fp))
        return false;
    msg.has_udp = (payload[34] != 0);
    if (msg.has_udp)
    {
        if (payload.size() < 54)
            return false;
        msg.family = payload[35];
        if (msg.family != 4 && msg.family != 6)
            return false;
        std::copy(payload.begin() + 36, payload.begin() + 52, msg.addr.begin());
        msg.port = get_u16_le(payload, 52);
    }
    out = msg;
    return true;
}

std::vector<uint8_t> encode_rendezvous_req(const std::array<uint8_t, 32>& target_fp)
{
    std::vector<uint8_t> v;
    v.push_back(protocol::kProtocolVersion);
    v.push_back(kRvRendezvousReq);
    push_fp(v, target_fp);
    return v;
}

bool decode_rendezvous_req(std::span<const uint8_t> payload, std::array<uint8_t, 32>& target_fp)
{
    // ver(1) || type(1) || target_fp(32)
    if (payload.size() < 34 || !protocol::is_wire_version_supported(payload[0]) || payload[1] != kRvRendezvousReq)
        return false;
    return get_fp(payload, 2, target_fp);
}

std::vector<uint8_t> encode_register_ok(const std::string& host, uint16_t port)
{
    std::vector<uint8_t> v;
    v.push_back(protocol::kProtocolVersion);
    v.push_back(kRvRegisterOk);
    push_string(v, host);
    push_u16_le(v, port);
    return v;
}

bool decode_register_ok(std::span<const uint8_t> payload, std::string& host, uint16_t& port)
{
    // ver(1) || type(1) || host_len(u32) || host || port(u16)
    if (payload.size() < 2 + 4 + 2 || !protocol::is_wire_version_supported(payload[0])
        || payload[1] != kRvRegisterOk)
        return false;
    std::string parsed_host;
    if (!get_string(payload, 2, parsed_host))
        return false;
    const std::size_t port_off = 2 + 4 + parsed_host.size();
    if (port_off + 2 > payload.size())
        return false;
    host = std::move(parsed_host);
    port = get_u16_le(payload, port_off);
    return true;
}

std::vector<uint8_t> encode_rendezvous_rsp(const RendezvousInfo& info)
{
    std::vector<uint8_t> v;
    v.push_back(protocol::kProtocolVersion);
    v.push_back(kRvRendezvousRsp);
    v.push_back(info.found ? 1 : 0);
    push_fp(v, info.target_fp);
    if (info.found)
    {
        v.push_back(info.has_udp ? 1 : 0);
        if (info.has_udp)
        {
            v.push_back(info.udp_family);
            v.insert(v.end(), info.udp_addr.begin(), info.udp_addr.end());
            push_u16_le(v, info.udp_port);
        }
        push_string(v, info.tcp_host);
        push_u16_le(v, info.tcp_port);
    }
    return v;
}

bool decode_rendezvous_rsp(std::span<const uint8_t> payload, RendezvousInfo& out)
{
    // ver(1) || type(1) || found(1) || target_fp(32)
    // if found: has_udp(1) [|| family(1) || addr(16) || port(2)] ||
    //           host_len(u32) || host || port(u16)
    if (payload.size() < 35 || !protocol::is_wire_version_supported(payload[0]) || payload[1] != kRvRendezvousRsp)
        return false;
    RendezvousInfo info{};
    info.found = (payload[2] != 0);
    if (!get_fp(payload, 3, info.target_fp))
        return false;
    if (!info.found)
    {
        out = std::move(info);
        return true;
    }
    if (payload.size() < 36)
        return false;
    info.has_udp    = (payload[35] != 0);
    std::size_t off = 36;
    if (info.has_udp)
    {
        if (payload.size() < off + 1 + 16 + 2)
            return false;
        info.udp_family = payload[off];
        if (info.udp_family != 4 && info.udp_family != 6)
            return false;
        std::copy(payload.begin() + static_cast<std::ptrdiff_t>(off) + 1,
                  payload.begin() + static_cast<std::ptrdiff_t>(off) + 17,
                  info.udp_addr.begin());
        info.udp_port = get_u16_le(payload, off + 17);
        off += 19;
    }
    if (!get_string(payload, off, info.tcp_host))
        return false;
    const std::size_t port_off = off + 4 + info.tcp_host.size();
    if (port_off + 2 > payload.size())
        return false;
    info.tcp_port = get_u16_le(payload, port_off);
    out           = std::move(info);
    return true;
}

// --- RendezvousServer ---

RendezvousServer::RendezvousServer(const std::string& host, uint16_t port, const RendezvousServerOptions& opts) :
    listener_(TcpListener::listen_on(host, port)), host_(host), opts_(opts)
{
    // The thread captures `this`; the class is non-movable, so the address
    // stays valid for the whole lifetime.
    accept_thread_ = std::thread([this] { run(); });
}

RendezvousServer::~RendezvousServer()
{ stop(); }

void RendezvousServer::stop()
{
    running_.store(false);
    // Best-effort: unblock a blocked accept() so run() notices the flag and
    // returns. A refusal (false) just means the server is already down.
    static_cast<void>(wake_accept());
    if (accept_thread_.joinable())
        accept_thread_.join();
    // The connection threads notice running_ == false within the poll window
    // and end; join them all.
    std::map<std::size_t, std::thread> threads;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        threads.swap(conn_threads_);
        finished_conns_.clear();
    }
    for (auto& entry : threads)
    {
        std::thread& t = entry.second;
        if (t.joinable())
            t.join();
    }
}

void RendezvousServer::run()
{
    // The flag is set at construction: a stop() that races the accept-thread
    // start must not be overwritten here (the probe connection would then be
    // accepted as a regular one and the join in stop() would hang forever).
    if (!running_.load())
        return;
    for (;;)
    {
        std::optional<TcpConnection> conn;
        try
        {
            conn.emplace(listener_.accept_one());
        }
        catch (const NetError&)
        {
            break; // accept failed or the listener went away; stop serving
        }
        if (!running_.load())
            break; // a shutdown probe connection; leave the loop
        prune_finished_threads();
        if (live_connections_.load() >= opts_.max_connections)
            continue; // the cap: accept and drop (the conn closes on destroy)
        const std::size_t id = next_conn_id_.fetch_add(1);
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            // The lambda is mutable: the move-captured conn must be
            // movable into handle_connection (a const capture would pick
            // the deleted copy constructor).
            conn_threads_.emplace(id,
                                  std::thread([this, c = std::move(*conn), id]() mutable
                                              { handle_connection(std::move(c), id); }));
        }
    }
    running_.store(false);
}

void RendezvousServer::handle_connection(TcpConnection conn, std::size_t conn_id)
{
    conn.set_timeouts(static_cast<int>(opts_.io_timeout_ms), static_cast<int>(opts_.io_timeout_ms));
    live_connections_.fetch_add(1);
    // Operational telemetry (plain English): one line per incoming connection.
    std::string peer_host;
    uint16_t    peer_port = 0;
    static_cast<void>(conn.peer_address(peer_host, peer_port));
    if (log::enabled(log::Level::Info))
        log::info(std::format("rendezvous: connection from {}:{}", peer_host, peer_port));
    // Every fingerprint this connection registers (a client normally
    // registers one, but the protocol allows more): on disconnect ALL of
    // them are erased (owner-guarded), not just the last one.
    std::vector<std::array<uint8_t, 32>> conn_fps;
    while (running_.load())
    {
        pollfd pfd{};
        pfd.fd       = conn.fd();
        pfd.events   = POLLIN;
        const int pr = ::poll(&pfd, 1, kPollWindowMs);
        if (pr < 0)
        {
            if (errno == EINTR)
                continue;
            break; // a poll error: the connection is gone
        }
        if (pr == 0)
            continue; // timeout: re-check running_
        std::vector<uint8_t> frame;
        try
        {
            frame = conn.recv_frame();
        }
        catch (const NetError&)
        {
            break; // EOF / a stalled peer / a socket error
        }
        if (frame.empty())
            continue;
        try
        {
            dispatch_frame(conn, frame, conn_id, conn_fps);
        }
        catch (const NetError&)
        {
            break; // the peer vanished while sending the answer
        }
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        // Erase every registration this connection owns. A newer registration
        // (another connection) may have replaced an entry — the owner check
        // skips it, so we never erase someone else's record.
        for (const auto& fp : conn_fps)
        {
            const auto it = registrations_.find(fp);
            if (it != registrations_.end() && it->second.owner == conn_id)
                registrations_.erase(it);
        }
        finished_conns_.push_back(conn_id);
    }
    live_connections_.fetch_sub(1);
    if (log::enabled(log::Level::Debug))
        log::debug(std::format("rendezvous: connection closed {}:{}", peer_host, peer_port));
    conn.close();
}

void RendezvousServer::dispatch_frame(TcpConnection&                        conn,
                                      std::span<const uint8_t>              frame,
                                      std::size_t                           conn_id,
                                      std::vector<std::array<uint8_t, 32>>& conn_fps)
{
    if (frame.size() < 2)
        throw NetError("rendezvous: malformed frame"); // never answer garbage (DDoS)
    if (!protocol::is_wire_version_supported(frame[0]))
    {
        // Structurally correct frame, unsupported version: explicit rejection
        // (the peer learns our window and that it must upgrade), then close.
        // Malformed frames get no answer at all (VERSIONING §2.1). The throw
        // ends the serve loop in handle_connection.
        if (log::enabled(log::Level::Info))
            log::info(std::format("rendezvous: rejecting peer v{}: supported versions {}..{}",
                                  static_cast<int>(frame[0]),
                                  static_cast<int>(protocol::kMinSupportedProtocolVersion),
                                  static_cast<int>(protocol::kProtocolVersion)));
        // Best-effort rejection frame: if the send throws (the peer vanished),
        // the serve loop ends the connection the same way.
        conn.send_frame(std::vector<uint8_t>{ protocol::kProtocolVersion,
                                              kRvErrorUnsupportedVersion,
                                              protocol::kMinSupportedProtocolVersion,
                                              protocol::kProtocolVersion });
        throw NetError("rendezvous: unsupported protocol version");
    }
    switch (frame[1])
    {
        case kRvRegister: handle_register(conn, frame, conn_id, conn_fps); break;
        case kRvRendezvousReq: handle_rendezvous_req(conn, frame); break;
        case kRvPing:
            // The send throws if the peer vanished; handle_connection ends
            // the loop.
            conn.send_frame(std::vector<uint8_t>{ protocol::kProtocolVersion, kRvPong });
            break;
        default: break; // unknown type: ignore
    }
}

void RendezvousServer::handle_register(TcpConnection&                        conn,
                                       std::span<const uint8_t>              frame,
                                       std::size_t                           conn_id,
                                       std::vector<std::array<uint8_t, 32>>& conn_fps)
{
    RegisterMsg msg;
    if (!decode_register(frame, msg))
        return; // malformed: ignore the frame
    // Per-connection cap on DISTINCT fingerprints (memory-exhaustion guard):
    // re-registering an already-registered fingerprint is allowed (overwrite,
    // no growth); a NEW fingerprint beyond the cap is ignored.
    const bool already = std::find(conn_fps.begin(), conn_fps.end(), msg.fp) != conn_fps.end();
    if (!already && conn_fps.size() >= kMaxRegistrationsPerConnection)
        return; // cap reached for a new fingerprint
    std::string tcp_host;
    uint16_t    tcp_port = 0;
    static_cast<void>(observed_peer_address(conn, tcp_host, tcp_port));
    Registration reg;
    reg.tcp_host   = tcp_host;
    reg.tcp_port   = tcp_port;
    reg.has_udp    = msg.has_udp;
    reg.udp_family = msg.family;
    reg.udp_addr   = msg.addr;
    reg.udp_port   = msg.port;
    reg.owner      = conn_id;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        registrations_[msg.fp] = std::move(reg);
    }
    if (!already)
    {
        // Operational telemetry: a peer joined the registry (fingerprint prefix).
        if (log::enabled(log::Level::Info))
            log::info(std::format("rendezvous: peer {} registered ({})",
                                  hex_prefix(msg.fp.data(), 8),
                                  msg.has_udp ? "udp" : "tcp"));
        conn_fps.push_back(msg.fp);
    }
    conn.send_frame(encode_register_ok(tcp_host, tcp_port)); // throws if the peer vanished
}

void RendezvousServer::handle_rendezvous_req(TcpConnection& conn, std::span<const uint8_t> frame)
{
    std::array<uint8_t, 32> target_fp{};
    if (!decode_rendezvous_req(frame, target_fp))
        return; // malformed: ignore the frame
    RendezvousInfo info;
    info.target_fp = target_fp;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto                        it = registrations_.find(target_fp);
        if (it != registrations_.end())
        {
            const Registration& r = it->second;
            info.found            = true;
            info.has_udp          = r.has_udp;
            info.udp_family       = r.udp_family;
            info.udp_addr         = r.udp_addr;
            info.udp_port         = r.udp_port;
            info.tcp_host         = r.tcp_host;
            info.tcp_port         = r.tcp_port;
        }
    }
    // Operational telemetry: a lookup request (fingerprint prefix, hit/miss).
    if (log::enabled(log::Level::Debug))
        log::debug(std::format(
                "rendezvous: lookup {} {}", hex_prefix(target_fp.data(), 8), info.found ? "hit" : "miss"));
    conn.send_frame(encode_rendezvous_rsp(info)); // throws if the peer vanished
}

bool RendezvousServer::wake_accept() const
{
    try
    {
        // An empty host_ (wildcard bind) cannot be probed directly.
        const std::string probe_host = host_.empty() ? "127.0.0.1" : host_;
        TcpConnection::connect_to(probe_host, listener_.port());
        return true;
    }
    catch (const NetError&)
    {
        return false; // refused: the server is already down
    }
}

void RendezvousServer::prune_finished_threads()
{
    std::vector<std::size_t> finished;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        finished.swap(finished_conns_);
    }
    for (const std::size_t id : finished)
    {
        std::thread t;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            const auto                        it = conn_threads_.find(id);
            if (it == conn_threads_.end())
                continue;
            t = std::move(it->second);
            conn_threads_.erase(it);
        }
        if (t.joinable())
            t.join();
    }
}

bool RendezvousServer::observed_peer_address(const TcpConnection& conn, std::string& host, uint16_t& port)
{ return conn.peer_address(host, port); }

// --- RendezvousClient ---

RendezvousClient::RendezvousClient(const std::string& relay_host, uint16_t relay_port, uint32_t heartbeat_ms) :
    conn_(TcpConnection::connect_to(relay_host, relay_port)), heartbeat_ms_(heartbeat_ms)
{
    // A peer that stalls mid-frame must not wedge the thread forever; poll()
    // gates recv_frame() while the connection is idle.
    conn_.set_timeouts(kClientIoTimeoutMs, kClientIoTimeoutMs);
    connected_.store(true);
    // The thread captures `this`; the class is non-movable.
    thread_ = std::thread([this] { run(); });
}

RendezvousClient::~RendezvousClient()
{
    stop_.store(true);
    cv_.notify_all(); // wake a blocked register_peer()/request_addr()
    if (thread_.joinable())
        thread_.join();
    conn_.close();
}

void RendezvousClient::run()
{
    uint64_t next_ping_ms = monotonic_ms() + heartbeat_ms_;
    while (!stop_.load())
    {
        const uint64_t now = monotonic_ms();
        if (now >= next_ping_ms)
        {
            try
            {
                const std::vector<uint8_t> ping{ protocol::kProtocolVersion, kRvPing };
                send_frame_locked(ping);
            }
            catch (const NetError&)
            {
                break; // the transport is dead
            }
            next_ping_ms = now + heartbeat_ms_;
        }
        pollfd pfd{};
        pfd.fd       = conn_.fd();
        pfd.events   = POLLIN;
        const int pr = ::poll(&pfd, 1, kClientPollMs);
        if (pr < 0)
        {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pr == 0)
            continue;
        std::vector<uint8_t> frame;
        try
        {
            frame = conn_.recv_frame();
        }
        catch (const NetError&)
        {
            break; // EOF / a stalled peer / a socket error: the connection is dead
        }
        dispatch(frame);
        if (version_rejected_)
            break; // the peer speaks an unsupported version: end the connection
    }
    connected_.store(false);
    cv_.notify_all(); // wake waiters: they return false / nullopt
}

void RendezvousClient::dispatch(std::span<const uint8_t> frame)
{
    if (frame.empty())
        return;
    if (frame.size() < 2 || !protocol::is_wire_version_supported(frame[0]))
    {
        // The peer speaks a version we do not understand (or the frame is too
        // short to carry one): end the connection — run() notices the flag and
        // stops; the register/lookup waiters get their timeout (VERSIONING
        // §2.1).
        if (log::enabled(log::Level::Info))
            log::info(std::format("rendezvous: closing connection: unsupported protocol version {}",
                                  frame[0]));
        version_rejected_ = true;
        return;
    }
    switch (frame[1])
    {
        case kRvRegisterOk:
        {
            std::string host;
            uint16_t    port = 0;
            if (decode_register_ok(frame, host, port))
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                register_ok_host_ = std::move(host);
                register_ok_port_ = port;
                have_register_ok_ = true;
                cv_.notify_all();
            }
            break;
        }
        case kRvRendezvousRsp:
        {
            RendezvousInfo info;
            if (decode_rendezvous_rsp(frame, info))
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                rsp_      = std::move(info);
                have_rsp_ = true;
                cv_.notify_all();
            }
            break;
        }
        case kRvErrorUnsupportedVersion:
        {
            // The relay rejected our version: log its window (the reason),
            // then end the connection (VERSIONING §2.1). The frame is
            // [ver][type][min u8][max u8]; a short one carries no window.
            if (frame.size() >= 4 && log::enabled(log::Level::Info))
                log::info(std::format(
                        "rendezvous: relay rejected our protocol version: it supports {}..{}",
                        static_cast<int>(frame[2]),
                        static_cast<int>(frame[3])));
            version_rejected_ = true;
            break;
        }
        default: break; // PONG (heartbeat answer) and unknown: ignore
    }
}

void RendezvousClient::send_frame_locked(std::span<const uint8_t> frame)
{
    const std::lock_guard<std::mutex> lock(send_mutex_);
    conn_.send_frame(frame); // throws NetError on a transport error
}

bool RendezvousClient::register_peer(const std::array<uint8_t, 32>& fp,
                                     const ObservedAddr*            udp,
                                     std::string&                   observed_host,
                                     uint16_t&                      observed_port,
                                     uint32_t                       timeout_ms)
{
    if (stop_.load())
        throw NetError("rendezvous client stopped");
    RegisterMsg msg;
    msg.fp = fp;
    if (udp != nullptr)
    {
        msg.has_udp = true;
        msg.family  = udp->family;
        msg.addr    = udp->addr;
        msg.port    = udp->port;
    }
    const std::vector<uint8_t> frame = encode_register(msg);
    {
        // Clear the flag BEFORE sending: the answer may arrive immediately.
        const std::lock_guard<std::mutex> lock(mutex_);
        have_register_ok_ = false;
    }
    send_frame_locked(frame);
    std::unique_lock<std::mutex> lock(mutex_);
    const auto ready = [this] { return have_register_ok_ || stop_.load() || !connected_.load(); };
    if (timeout_ms > 0)
        cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready);
    else
        cv_.wait(lock, ready);
    if (!have_register_ok_)
        return false; // timeout or a dead connection
    observed_host = register_ok_host_;
    observed_port = register_ok_port_;
    return true;
}

std::optional<RendezvousInfo> RendezvousClient::request_addr(const std::array<uint8_t, 32>& target_fp,
                                                             uint32_t timeout_ms)
{
    if (stop_.load())
        throw NetError("rendezvous client stopped");
    const std::vector<uint8_t> frame = encode_rendezvous_req(target_fp);
    {
        // Clear the flag BEFORE sending: the answer may arrive immediately.
        const std::lock_guard<std::mutex> lock(mutex_);
        have_rsp_ = false;
        rsp_      = {};
    }
    send_frame_locked(frame);
    std::unique_lock<std::mutex> lock(mutex_);
    const auto ready = [this] { return have_rsp_ || stop_.load() || !connected_.load(); };
    if (timeout_ms > 0)
        cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready);
    else
        cv_.wait(lock, ready);
    if (!have_rsp_)
        return std::nullopt; // timeout or a dead connection
    return rsp_;
}

} // namespace p33r0x::net