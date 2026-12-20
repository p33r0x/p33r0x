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

#include "net/dht_transport.h"

#include "crypto/gost.h"
#include "dht/node_id.h"
#include "log.h"
#include "protocol/protocol.h"

#include <poll.h>

#include <cerrno>
#include <format>
#include <map>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

namespace p33r0x::net
{

namespace
{

// I/O timeout for a server connection, ms: a stalled client must not hold its
// handling thread forever (each connection has its own thread since audit M3,
// so a stall no longer blocks the accept loop).
constexpr int kServerIoTimeoutMs = 30000;

// Poll window, ms: a connection thread waits for its request in bounded polls
// so a stopped server ends the thread promptly instead of waiting out the
// 30 s receive timeout.
constexpr int kPollWindowMs = 200;

// Request header (PoP, v3): the wire version (1 byte), the rpc type (1 byte),
// the sender's node_id (32 bytes), the sender's public key (128 bytes) and the
// signature over nonce||pub (128 bytes), so the server can learn the requesting
// peer and verify it possesses the node_id's private key. The payload follows.
constexpr std::size_t kRequestHeaderSize =
        2 + dht::NodeId::kSize + protocol::kPublicKeySize + protocol::kSigSize;

// The RPC type name for a log line ("find_nodes"/"store"/"get").
const char* rpc_type_name(uint8_t type)
{
    switch (static_cast<DhtRpcType>(type))
    {
        case DhtRpcType::FindNodeReq: return "find_nodes";
        case DhtRpcType::StoreReq: return "store";
        case DhtRpcType::GetReq: return "get";
        default: return "unknown";
    }
}

// --- little-endian / field codec (local to this module) ---

void push_u16_le(std::vector<uint8_t>& v, uint16_t x)
{
    v.push_back(static_cast<uint8_t>(x & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xff));
}

bool read_u16_le(std::span<const uint8_t> data, std::size_t& off, uint16_t& out)
{
    if (off + 2 > data.size())
        return false;
    out = static_cast<uint16_t>(data[off] | (data[off + 1] << 8));
    off += 2;
    return true;
}

void push_node_id(std::vector<uint8_t>& v, const dht::NodeId& id)
{
    const auto& b = id.bytes();
    v.insert(v.end(), b.begin(), b.end());
}

bool read_node_id(std::span<const uint8_t> data, std::size_t& off, dht::NodeId& out)
{
    if (off + dht::NodeId::kSize > data.size())
        return false;
    // subspan is exactly kSize here, so from_bytes cannot throw.
    out = dht::NodeId::from_bytes(data.subspan(off, dht::NodeId::kSize));
    off += dht::NodeId::kSize;
    return true;
}

// Endpoint: host_len(u8) || host || port(u16 LE). v1 hosts are short
// (IPv4 literal / "localhost"), so the length fits in u8.
void push_endpoint(std::vector<uint8_t>& v, const dht::Endpoint& ep)
{
    v.push_back(static_cast<uint8_t>(ep.host.size()));
    v.insert(v.end(), ep.host.begin(), ep.host.end());
    push_u16_le(v, ep.port);
}

bool read_endpoint(std::span<const uint8_t> data, std::size_t& off, dht::Endpoint& out)
{
    if (off + 1 > data.size())
        return false;
    const std::size_t hlen = data[off];
    ++off;
    if (off + hlen + 2 > data.size())
        return false;
    const auto host_view = data.subspan(off, hlen);
    out.host.assign(host_view.begin(), host_view.end());
    off += hlen;
    return read_u16_le(data, off, out.port);
}

void push_contact(std::vector<uint8_t>& v, const dht::NodeContact& c)
{
    push_node_id(v, c.id);
    push_endpoint(v, c.endpoint);
}

bool read_contact(std::span<const uint8_t> data, std::size_t& off, dht::NodeContact& out)
{
    if (!read_node_id(data, off, out.id))
        return false;
    return read_endpoint(data, off, out.endpoint);
}

// --- version rejection (VERSIONING §2.1) ---
//
// A structurally correct request whose version is outside the acceptance
// window gets an explicit rejection frame
// `[ver][ErrorUnsupportedVersion][min u8][max u8]`, then the connection
// closes: the peer learns it must upgrade, not that something is broken.
// A malformed request (short header) gets no answer at all — never answer
// garbage (DDoS / noise).

// Server side: log the rejection and send the error frame. The send throws
// if the peer vanished; serve_one_request's caller contains it.
void send_version_rejection(const TcpConnection& conn, uint8_t peer_version)
{
    if (log::enabled(log::Level::Info))
        log::info(std::format("dht: rejecting peer v{}: supported versions {}..{}",
                              static_cast<int>(peer_version),
                              static_cast<int>(protocol::kMinSupportedProtocolVersion),
                              static_cast<int>(protocol::kProtocolVersion)));
    std::vector<uint8_t> resp;
    resp.push_back(protocol::kProtocolVersion);
    resp.push_back(static_cast<uint8_t>(DhtRpcType::ErrorUnsupportedVersion));
    resp.push_back(protocol::kMinSupportedProtocolVersion);
    resp.push_back(protocol::kProtocolVersion);
    conn.send_frame(resp);
}

// Client side: if the answer is a rejection frame, log the peer's window and
// return true (the caller then fails the RPC as usual).
bool log_version_rejection(std::span<const uint8_t> resp)
{
    if (resp.size() < 4)
        return false;
    if (static_cast<DhtRpcType>(resp[1]) != DhtRpcType::ErrorUnsupportedVersion)
        return false;
    if (log::enabled(log::Level::Info))
        log::info(std::format("dht: peer rejected our protocol version: it supports {}..{}",
                              static_cast<int>(resp[2]),
                              static_cast<int>(resp[3])));
    return true;
}

// --- PoP (proof-of-possession of the node_id), v3 ---
//
// The server challenges every connection with a fresh random nonce (its first
// frame); the client proves it holds the private key behind its node_id by
// signing nonce || pub. A new nonce per connection makes cross-connection
// replay impossible, and no shared secret is involved. A failed PoP gets a
// silent close (no oracle): the peer cannot tell a bad signature from a
// malformed request.

// Client: read the server's nonce challenge (the first frame). Throws NetError
// if it is missing or not exactly kNonceSize bytes (a non-PoP peer / a garbled
// answer) — the caller's catch turns that into an empty answer / false.
std::vector<uint8_t> recv_pop_nonce(const TcpConnection& conn)
{
    const std::vector<uint8_t> nonce = conn.recv_frame();
    if (nonce.size() != protocol::kNonceSize)
        throw NetError("dht: peer did not send a PoP nonce");
    return nonce;
}

// Client: build the authenticated request [ver][rpc][sender_node_id][pub][sig]
// [payload]. The signature covers nonce || pub; the sender's node_id is derived
// from pub, so the server can bind the two and verify the signature.
std::vector<uint8_t> build_pop_request(const crypto::KeyPair&      identity,
                                       const std::vector<uint8_t>& nonce,
                                       uint8_t                     rpc,
                                       std::span<const uint8_t>    payload)
{
    const std::vector<uint8_t> pub = identity.pub_raw();
    std::vector<uint8_t>       msg;
    msg.reserve(nonce.size() + pub.size());
    msg.insert(msg.end(), nonce.begin(), nonce.end());
    msg.insert(msg.end(), pub.begin(), pub.end());
    const std::vector<uint8_t> sig = identity.sign(msg);

    std::vector<uint8_t> req;
    req.reserve(kRequestHeaderSize + payload.size());
    req.push_back(protocol::kProtocolVersion);
    req.push_back(rpc);
    push_node_id(req, dht::node_id_from_public_key(pub)); // the sender's id
    req.insert(req.end(), pub.begin(), pub.end());
    req.insert(req.end(), sig.begin(), sig.end());
    req.insert(req.end(), payload.begin(), payload.end());
    return req;
}

// Server: verify the PoP header of a request — [sender_node_id][pub][sig] after
// the version+rpc bytes. The peer possesses the node_id when node_id(pub) ==
// sender_node_id and sig verifies over nonce || pub under pub. Returns false on
// any mismatch (sender_id is left as-is); the caller then closes silently.
bool verify_pop_request(const std::vector<uint8_t>& req, const std::vector<uint8_t>& nonce, dht::NodeId& sender_id)
{
    std::size_t off = 2;
    if (!read_node_id(req, off, sender_id))
        return false;
    if (off + protocol::kPublicKeySize + protocol::kSigSize > req.size())
        return false;
    const std::span<const uint8_t> pub(req.data() + off, protocol::kPublicKeySize);
    off += protocol::kPublicKeySize;
    const std::span<const uint8_t> sig(req.data() + off, protocol::kSigSize);
    if (dht::node_id_from_public_key(pub) != sender_id)
        return false;
    const crypto::KeyPair pub_only = crypto::KeyPair::public_from_raw(pub);
    std::vector<uint8_t>  msg;
    msg.reserve(nonce.size() + pub.size());
    msg.insert(msg.end(), nonce.begin(), nonce.end());
    msg.insert(msg.end(), pub.begin(), pub.end());
    return pub_only.verify(msg, sig);
}

} // namespace

// --- TcpTransport (client) ---

TcpTransport::TcpTransport(crypto::KeyPair identity, int timeout_ms) :
    identity_(std::move(identity)), timeout_ms_(timeout_ms)
{
}

std::vector<dht::NodeContact> TcpTransport::find_nodes(const dht::NodeContact& peer,
                                                       const dht::NodeId&      target,
                                                       std::size_t             k)
{
    try
    {
        const TcpConnection conn = TcpConnection::connect_to(peer.endpoint.host, peer.endpoint.port);
        conn.set_timeouts(timeout_ms_, timeout_ms_);
        const std::vector<uint8_t> nonce = recv_pop_nonce(conn); // the server's PoP challenge
        std::vector<uint8_t>       payload;
        push_node_id(payload, target);
        push_u16_le(payload, static_cast<uint16_t>(k)); // k is a bucket size (<= 256 in practice)
        const std::vector<uint8_t> req = build_pop_request(
                identity_, nonce, static_cast<uint8_t>(DhtRpcType::FindNodeReq), payload);
        conn.send_frame(req);
        const std::vector<uint8_t> resp = conn.recv_frame();
        if (resp.size() < 2 || !protocol::is_wire_version_supported(resp[0]))
            return {};
        if (log_version_rejection(resp))
            return {};
        if (static_cast<DhtRpcType>(resp[1]) != DhtRpcType::FindNodeResp)
            return {};
        std::size_t off   = 2;
        uint16_t    count = 0;
        if (!read_u16_le(resp, off, count))
            return {};
        std::vector<dht::NodeContact> contacts;
        contacts.reserve(count);
        for (uint16_t i = 0; i < count; ++i)
        {
            dht::NodeContact c;
            if (!read_contact(resp, off, c))
                return {};
            contacts.push_back(std::move(c));
        }
        return contacts;
    }
    catch (const NetError&)
    {
        return {}; // unreachable peer / malformed answer
    }
}

bool TcpTransport::store(const dht::NodeContact& peer, const dht::Record& record)
{
    try
    {
        const TcpConnection conn = TcpConnection::connect_to(peer.endpoint.host, peer.endpoint.port);
        conn.set_timeouts(timeout_ms_, timeout_ms_);
        const std::vector<uint8_t> nonce = recv_pop_nonce(conn); // the server's PoP challenge
        const std::vector<uint8_t> rw    = record.to_wire();
        const std::vector<uint8_t> req =
                build_pop_request(identity_, nonce, static_cast<uint8_t>(DhtRpcType::StoreReq), rw);
        conn.send_frame(req);
        const std::vector<uint8_t> resp = conn.recv_frame();
        if (resp.size() < 3 || !protocol::is_wire_version_supported(resp[0]))
            return false;
        if (log_version_rejection(resp))
            return false;
        if (static_cast<DhtRpcType>(resp[1]) != DhtRpcType::StoreResp)
            return false;
        return resp[2] != 0;
    }
    catch (const NetError&)
    {
        return false;
    }
}

bool TcpTransport::get_record(const dht::NodeContact& peer, const dht::NodeId& key, dht::Record& out)
{
    try
    {
        const TcpConnection conn = TcpConnection::connect_to(peer.endpoint.host, peer.endpoint.port);
        conn.set_timeouts(timeout_ms_, timeout_ms_);
        const std::vector<uint8_t> nonce = recv_pop_nonce(conn); // the server's PoP challenge
        std::vector<uint8_t>       payload;
        push_node_id(payload, key);
        const std::vector<uint8_t> req =
                build_pop_request(identity_, nonce, static_cast<uint8_t>(DhtRpcType::GetReq), payload);
        conn.send_frame(req);
        const std::vector<uint8_t> resp = conn.recv_frame();
        if (resp.size() < 3 || !protocol::is_wire_version_supported(resp[0]))
            return false;
        if (log_version_rejection(resp))
            return false;
        if (static_cast<DhtRpcType>(resp[1]) != DhtRpcType::GetResp || resp[2] == 0)
            return false;
        dht::Record                    rec;
        const std::span<const uint8_t> body(resp.begin() + 3, resp.end());
        if (!dht::Record::from_wire(body, rec))
            return false;
        out = std::move(rec);
        return true;
    }
    catch (const NetError&)
    {
        return false;
    }
}

// --- DhtTcpServer ---

DhtTcpServer::DhtTcpServer(dht::DhtNode& node, TcpListener listener, std::string host) :
    node_(node), listener_(std::move(listener)), host_(std::move(host))
{
}

uint16_t DhtTcpServer::port() const
{ return listener_.port(); }

void DhtTcpServer::run()
{
    // The flag is set at construction: a stop() that races an early run() must
    // not be overwritten here (the probe connection would then be accepted as
    // a regular one and the loop would block forever).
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
        if (live_connections_.load() >= kMaxConnections)
            continue; // the cap: accept and drop (the conn closes on destroy)
        const std::size_t id = next_conn_id_.fetch_add(1);
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            // The lambda is mutable: the move-captured conn must be movable
            // into handle_connection (a const capture would pick the deleted
            // copy constructor).
            conn_threads_.emplace(id,
                                  std::thread([this, c = std::move(*conn), id]() mutable
                                              { handle_connection(std::move(c), id); }));
        }
    }
    running_.store(false);
    // Join the connection threads: each ends when its connection dies or the
    // server stops (the poll-gated wait notices running_ == false).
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

void DhtTcpServer::stop()
{
    running_.store(false);
    // Best-effort: unblock a blocked accept() so run() notices the flag and
    // returns. A refusal (false) just means the server is already down.
    static_cast<void>(wake_accept());
}

void DhtTcpServer::prune_finished_threads()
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

void DhtTcpServer::handle_connection(TcpConnection conn, std::size_t conn_id)
{
    live_connections_.fetch_add(1);
    try
    {
        serve_one_request(conn);
    }
    catch (const NetError&)
    {
        // Contained: timeout / EOF / a stalled peer / a socket error. Close
        // now; the cleanup below is idempotent.
        conn.close();
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        finished_conns_.push_back(conn_id);
    }
    live_connections_.fetch_sub(1);
    conn.close();
}

void DhtTcpServer::serve_one_request(TcpConnection& conn)
{
    conn.set_timeouts(kServerIoTimeoutMs, kServerIoTimeoutMs);
    // PoP challenge: a fresh random nonce as the connection's first frame. The
    // peer proves it holds the private key behind its node_id by signing
    // nonce || pub (verified below); a new nonce per connection makes
    // cross-connection replay impossible.
    const std::vector<uint8_t> nonce = crypto::random_bytes(protocol::kNonceSize);
    conn.send_frame(nonce);
    // Wait for the request with bounded polls so a stopped server ends this
    // thread promptly instead of waiting out the receive timeout.
    bool readable = false;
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
        if (pr > 0)
        {
            readable = true;
            break;
        }
    }
    if (!readable)
        return; // stopped or the connection is gone; drop it without a response
    const std::vector<uint8_t> req = conn.recv_frame();
    if (req.size() < kRequestHeaderSize)
        return; // malformed: no response, the peer sees a close (never answer garbage)
    if (!protocol::is_wire_version_supported(req[0]))
    {
        // Correctly framed request, unsupported version: explicit rejection,
        // then the connection closes (VERSIONING §2.1).
        send_version_rejection(conn, req[0]);
        return;
    }
    // Verify the PoP outside the node lock: it is pure computation over the
    // request and the nonce. A failed PoP closes the connection silently — no
    // oracle (the peer cannot tell a bad signature from a malformed request).
    dht::NodeId sender_id;
    if (!verify_pop_request(req, nonce, sender_id))
        return;
    std::vector<uint8_t> resp;
    std::string          peer_host;
    uint16_t             peer_port = 0;
    static_cast<void>(conn.peer_address(peer_host, peer_port));
    {
        // Serialize the learn+dispatch of this request against the other
        // connections. The frame read above and the response write below stay
        // OUTSIDE the lock, so a slow peer cannot hold up the others (audit M3).
        // DhtNode is itself thread-safe; node_mutex_ keeps one request atomic.
        const std::lock_guard<std::mutex> lock(node_mutex_);
        // The peer passed PoP: learn it (its observed connection address) so the
        // routing table picks up live nodes that proved they own their node_id.
        node_.add_neighbor(sender_id, dht::Endpoint{ peer_host, peer_port });
        if (!dispatch_request(req, resp))
            return; // malformed / unknown: no response, the peer sees a close
    }
    // Operational telemetry (plain English): one line per RPC, outside the
    // node lock so a slow sink cannot stall the other connections.
    if (log::enabled(log::Level::Debug))
    {
        log::debug(std::format("dht: {} rpc from {}{}",
                               rpc_type_name(req[1]),
                               sender_id.to_hex().substr(0, 16),
                               peer_host.empty() ? std::string()
                                                 : " at " + peer_host + ":" + std::to_string(peer_port)));
    }
    conn.send_frame(resp);
}

bool DhtTcpServer::dispatch_request(const std::vector<uint8_t>& req, std::vector<uint8_t>& resp) const
{
    if (req.size() < kRequestHeaderSize)
        return false;
    switch (static_cast<DhtRpcType>(req[1]))
    {
        case DhtRpcType::FindNodeReq:
        {
            std::size_t off = kRequestHeaderSize;
            dht::NodeId target;
            uint16_t    k = 0;
            if (!read_node_id(req, off, target) || !read_u16_le(req, off, k))
                return false;
            const std::vector<dht::NodeContact> contacts = node_.rpc_find_nodes(target, k);
            resp.push_back(protocol::kProtocolVersion);
            resp.push_back(static_cast<uint8_t>(DhtRpcType::FindNodeResp));
            push_u16_le(resp, static_cast<uint16_t>(contacts.size()));
            for (const dht::NodeContact& c : contacts)
                push_contact(resp, c);
            return true;
        }
        case DhtRpcType::StoreReq:
        {
            dht::Record                    rec;
            const std::span<const uint8_t> body(req.begin() + kRequestHeaderSize, req.end());
            if (!dht::Record::from_wire(body, rec))
                return false;
            const bool accepted = node_.rpc_store(rec);
            resp.push_back(protocol::kProtocolVersion);
            resp.push_back(static_cast<uint8_t>(DhtRpcType::StoreResp));
            resp.push_back(accepted ? 1 : 0);
            return true;
        }
        case DhtRpcType::GetReq:
        {
            std::size_t off = kRequestHeaderSize;
            dht::NodeId key;
            if (!read_node_id(req, off, key))
                return false;
            dht::Record rec;
            const bool  found = node_.rpc_get(key, rec);
            resp.push_back(protocol::kProtocolVersion);
            resp.push_back(static_cast<uint8_t>(DhtRpcType::GetResp));
            resp.push_back(found ? 1 : 0);
            if (found)
            {
                const std::vector<uint8_t> rw = rec.to_wire();
                resp.insert(resp.end(), rw.begin(), rw.end());
            }
            return true;
        }
        default: return false; // unknown message type; no response (the client sees a close)
    }
}

bool DhtTcpServer::wake_accept() const
{
    try
    {
        TcpConnection::connect_to(host_, listener_.port());
        return true;
    }
    catch (const NetError&)
    {
        return false; // refused: the server is already down
    }
}

} // namespace p33r0x::net