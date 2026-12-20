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

// Integration tests for the DHT-over-TCP transport: a real DhtTcpServer serving
// a DhtNode on loopback, driven by a client TcpTransport. Exercises STORE /
// FIND_NODE / GET RPCs, contact (address) serialization and the PoP handshake
// (proof-of-possession of the node_id) end to end.
//
// Concurrency note: the server node is touched only by the server's connection
// threads, serialized by the server's node mutex (audit M3). The test thread
// seeds it BEFORE the server thread starts (thread creation is a happens-before
// edge) and afterwards verifies through RPCs, never by reading the node's state
// directly — so there is no data race (TSAN-clean).
// Run: ./test_dht_transport
#include "dht/dht_node.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "dht/record.h"
#include "dht/transport.h"
#include "net/dht_transport.h"
#include "net/tcp.h"
#include "protocol/protocol.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace crypto   = p33r0x::crypto;
namespace dht      = p33r0x::dht;
namespace net      = p33r0x::net;
namespace protocol = p33r0x::protocol;
using testutil::bytes;

namespace
{

// A transport that answers nothing — the server-side node only serves RPCs and
// never initiates them in these tests.
class NullTransport final : public dht::Transport
{
public:
    std::vector<dht::NodeContact> find_nodes(const dht::NodeContact& peer,
                                             const dht::NodeId&      target,
                                             std::size_t             k) override
    {
        (void)peer;
        (void)target;
        (void)k;
        return {};
    }
    bool store(const dht::NodeContact& peer, const dht::Record& record) override
    {
        (void)peer;
        (void)record;
        return false;
    }
    bool get_record(const dht::NodeContact& peer, const dht::NodeId& key, dht::Record& out) override
    {
        (void)peer;
        (void)key;
        (void)out;
        return false;
    }
};

dht::Record make_record(const dht::NodeId& key, const std::vector<uint8_t>& value, uint64_t expires)
{
    // The server's rpc_store verifies the signature, so the record must be
    // properly signed. One shared test owner is enough (the key is arbitrary
    // for the generic store; only the addr layer binds key to node_id(pub)).
    static const crypto::KeyPair owner = crypto::KeyPair::generate();
    dht::Record                  r;
    r.key        = key;
    r.pub        = owner.pub_raw();
    r.value      = value;
    r.expires_at = expires;
    r.sig        = owner.sign(r.signing_payload());
    return r;
}

// Build a correctly signed PoP GET request for the given identity and nonce
// (the raw-socket PoP tests craft requests by hand). The sender's node_id is
// derived from the public key and the signature covers nonce || pub.
std::vector<uint8_t> make_pop_get_request(const crypto::KeyPair&      key,
                                          const std::vector<uint8_t>& nonce,
                                          const dht::NodeId&          record_key)
{
    const std::vector<uint8_t> pub = key.pub_raw();
    std::vector<uint8_t>       msg;
    msg.reserve(nonce.size() + pub.size());
    msg.insert(msg.end(), nonce.begin(), nonce.end());
    msg.insert(msg.end(), pub.begin(), pub.end());
    const std::vector<uint8_t> sig = key.sign(msg);

    std::vector<uint8_t> req;
    req.push_back(protocol::kProtocolVersion);
    req.push_back(static_cast<uint8_t>(net::DhtRpcType::GetReq));
    const auto id = dht::node_id_from_public_key(pub).bytes();
    req.insert(req.end(), id.begin(), id.end());
    req.insert(req.end(), pub.begin(), pub.end());
    req.insert(req.end(), sig.begin(), sig.end());
    const auto rk = record_key.bytes();
    req.insert(req.end(), rk.begin(), rk.end());
    return req;
}

// Brings up a DhtTcpServer serving a DhtNode on an ephemeral loopback port, in
// its own thread. Neighbours and records are seeded BEFORE the thread starts
// (happens-before via thread creation). Stops and joins the thread in the
// destructor (even when a test ASSERTs out early).
class TcpTestEnv
{
public:
    using Neighbor = std::pair<dht::NodeId, dht::Endpoint>;

    explicit TcpTestEnv(const dht::NodeId&              server_id,
                        const std::vector<Neighbor>&    neighbors = {},
                        const std::vector<dht::Record>& records   = {},
                        std::size_t                     k         = 3) :
        server_id_(server_id)
    {
        net::TcpListener listener = net::TcpListener::listen_on("127.0.0.1", 0);
        port_                     = listener.port();
        server_endpoint_          = dht::Endpoint{ "127.0.0.1", port_ };
        server_node_              = std::make_unique<dht::DhtNode>(
                server_id, null_transport_, k, nullptr, server_endpoint_);
        server_ =
                std::make_unique<net::DhtTcpServer>(*server_node_, std::move(listener), "127.0.0.1");
        for (const auto& [id, ep] : neighbors)
            server_node_->add_neighbor(id, ep);
        for (const dht::Record& r : records)
            server_node_->rpc_store(r);
        thread_ = std::thread([s = server_.get()] { s->run(); });
    }

    ~TcpTestEnv()
    {
        if (server_ != nullptr)
            server_->stop();
        if (thread_.joinable())
            thread_.join();
    }

    TcpTestEnv(const TcpTestEnv&)            = delete;
    TcpTestEnv& operator=(const TcpTestEnv&) = delete;

    uint16_t             port() const { return port_; }
    const dht::NodeId&   server_id() const { return server_id_; }
    const dht::Endpoint& server_endpoint() const { return server_endpoint_; }
    const dht::DhtNode&  node() const { return *server_node_; }

private:
    NullTransport                      null_transport_;
    std::unique_ptr<dht::DhtNode>      server_node_;
    std::unique_ptr<net::DhtTcpServer> server_;
    std::thread                        thread_;
    uint16_t                           port_ = 0;
    dht::NodeId                        server_id_;
    dht::Endpoint                      server_endpoint_;
};

} // namespace

TEST(DhtTcpTransport, StoreReplicatesOverTcp)
{
    const TcpTestEnv    env(dht::NodeId::from_data(bytes("server")));
    net::TcpTransport   transport(crypto::KeyPair::generate());
    const dht::NodeId   client_id = dht::NodeId::from_data(bytes("client"));
    const dht::Endpoint client_ep{ "127.0.0.1", 0 };
    dht::DhtNode        client(client_id, transport, 3, nullptr, client_ep);
    client.add_neighbor(env.server_id(), env.server_endpoint());

    const dht::NodeId key = dht::NodeId::from_data(bytes("rec-1"));
    const dht::Record r   = make_record(key, bytes("payload-over-tcp"), 0);

    EXPECT_EQ(client.store(r), 1u); // the server peer accepted the STORE
    EXPECT_TRUE(client.has_local(key));
    // Verify the server holds it through a GET RPC (reading its state from this
    // thread would race with the server thread).
    const dht::NodeContact server_contact{ env.server_id(), env.server_endpoint() };
    dht::Record            out;
    ASSERT_TRUE(transport.get_record(server_contact, key, out));
    EXPECT_EQ(out.value, r.value);
}

TEST(DhtTcpTransport, FindNodesCarriesContactsOverTcp)
{
    const dht::NodeId   dummy = dht::NodeId::from_data(bytes("dummy"));
    const dht::Endpoint dummy_ep{ "10.0.0.1", 1234 };
    // Seed the server table before its thread starts.
    const TcpTestEnv       env(dht::NodeId::from_data(bytes("server2")), { { dummy, dummy_ep } });
    net::TcpTransport      transport(crypto::KeyPair::generate());
    const dht::NodeContact server_contact{ env.server_id(), env.server_endpoint() };
    const dht::NodeId      target = dht::NodeId::from_data(bytes("target"));

    const std::vector<dht::NodeContact> contacts = transport.find_nodes(server_contact, target, 5);
    // The server also learned this client from the request, so the client may be
    // among the contacts; find dummy and check its address survived the wire.
    bool dummy_found = false;
    for (const dht::NodeContact& c : contacts)
    {
        if (c.id == dummy)
        {
            dummy_found = true;
            EXPECT_EQ(c.endpoint.host, "10.0.0.1");
            EXPECT_EQ(c.endpoint.port, 1234);
        }
    }
    EXPECT_TRUE(dummy_found);
}

// The server learns a requesting peer from its sender node_id + the observed
// connection address (peer learning from incoming traffic).
TEST(DhtTcpTransport, ServerLearnsPeerFromRequest)
{
    const TcpTestEnv       env(dht::NodeId::from_data(bytes("server-learn")));
    net::TcpTransport      client(crypto::KeyPair::generate());
    const dht::NodeId      client_id = dht::node_id_from_public_key(client.identity());
    const dht::NodeContact server_contact{ env.server_id(), env.server_endpoint() };
    const dht::NodeId      target = dht::NodeId::from_data(bytes("learn-target"));

    ASSERT_FALSE(env.node().has_neighbor(client_id));
    static_cast<void>(client.find_nodes(server_contact, target, 5));
    EXPECT_TRUE(env.node().has_neighbor(client_id));
}

TEST(DhtTcpTransport, GetRecordOverTcp)
{
    const dht::NodeId key = dht::NodeId::from_data(bytes("rec-3"));
    const dht::Record r   = make_record(key, bytes("fetch-me"), 0);
    // Seed the record into the server before its thread starts.
    const TcpTestEnv       env(dht::NodeId::from_data(bytes("server3")), {}, { r });
    net::TcpTransport      transport(crypto::KeyPair::generate());
    const dht::NodeContact server_contact{ env.server_id(), env.server_endpoint() };
    dht::Record            out;
    ASSERT_TRUE(transport.get_record(server_contact, key, out));
    EXPECT_EQ(out.key, key);
    EXPECT_EQ(out.value, r.value);
    EXPECT_EQ(out.sig, r.sig);
    EXPECT_EQ(out.expires_at, r.expires_at);
}

TEST(DhtTcpTransport, UnreachablePeerIsTolerated)
{
    // A port that was bound then closed: nothing listens, so connect is refused.
    uint16_t dead_port = 0;
    {
        const net::TcpListener l = net::TcpListener::listen_on("127.0.0.1", 0);
        dead_port                = l.port();
    }

    net::TcpTransport      transport(crypto::KeyPair::generate());
    const dht::NodeContact dead{ dht::NodeId::from_data(bytes("dead")),
                                 dht::Endpoint{ "127.0.0.1", dead_port } };
    const dht::NodeId      target = dht::NodeId::from_data(bytes("t"));
    EXPECT_TRUE(transport.find_nodes(dead, target, 5).empty());
    EXPECT_FALSE(transport.store(dead, make_record(target, bytes("v"), 0)));
    dht::Record out;
    EXPECT_FALSE(transport.get_record(dead, target, out));
}

// A structurally correct request with an unsupported version gets an
// explicit rejection [ver][ErrorUnsupportedVersion][min][max], then the close
// (VERSIONING §2.1) — the peer learns it must upgrade, not that something is
// broken. A malformed request (short header) gets no answer at all.
TEST(DhtTcpTransport, UnsupportedVersionGetsExplicitRejection)
{
    const dht::NodeId key = dht::NodeId::from_data(bytes("rec-wire-ver"));
    const dht::Record r   = make_record(key, bytes("payload-v"), 0);
    const TcpTestEnv  env(dht::NodeId::from_data(bytes("server-wire-ver")), {}, { r });

    const net::TcpConnection conn = net::TcpConnection::connect_to("127.0.0.1", env.port());
    conn.set_timeouts(2000, 2000);
    const std::vector<uint8_t> nonce = conn.recv_frame(); // the server's PoP challenge
    ASSERT_EQ(nonce.size(), protocol::kNonceSize);
    std::vector<uint8_t> req;
    req.push_back(static_cast<uint8_t>(protocol::kProtocolVersion + 1)); // too new
    req.push_back(static_cast<uint8_t>(net::DhtRpcType::GetReq));
    req.insert(req.end(), 32, 0);  // sender node_id
    req.insert(req.end(), 128, 0); // pub
    req.insert(req.end(), 128, 0); // sig
    req.insert(req.end(), 32, 0);  // key
    conn.send_frame(req);
    const std::vector<uint8_t> resp = conn.recv_frame();
    ASSERT_EQ(resp.size(), 4u);
    EXPECT_EQ(resp[0], protocol::kProtocolVersion);
    EXPECT_EQ(resp[1], static_cast<uint8_t>(net::DhtRpcType::ErrorUnsupportedVersion));
    EXPECT_EQ(resp[2], protocol::kMinSupportedProtocolVersion);
    EXPECT_EQ(resp[3], protocol::kProtocolVersion);
    EXPECT_THROW(conn.recv_frame(), net::NetError); // then the close

    // The server is still alive: a valid RPC works right after.
    net::TcpTransport      transport(crypto::KeyPair::generate());
    const dht::NodeContact server_contact{ env.server_id(), env.server_endpoint() };
    dht::Record            out;
    ASSERT_TRUE(transport.get_record(server_contact, key, out));
    EXPECT_EQ(out.value, r.value);
}

// A malformed request (too short to carry the header): closed without an
// answer — never answer garbage (VERSIONING §2.1).
TEST(DhtTcpTransport, MalformedRequestGetsClosedWithoutResponse)
{
    const dht::NodeId server_id = dht::NodeId::from_data(bytes("server-malformed"));
    net::TcpListener  listener  = net::TcpListener::listen_on("127.0.0.1", 0);
    const uint16_t    port      = listener.port();
    NullTransport     null_transport;
    dht::DhtNode node(server_id, null_transport, 3, nullptr, dht::Endpoint{ "127.0.0.1", port });
    net::DhtTcpServer server(node, std::move(listener), "127.0.0.1");
    std::thread       server_thread([&] { server.run(); });

    const net::TcpConnection conn = net::TcpConnection::connect_to("127.0.0.1", port);
    conn.set_timeouts(2000, 2000);
    const std::vector<uint8_t> nonce = conn.recv_frame(); // the server's PoP challenge
    ASSERT_EQ(nonce.size(), protocol::kNonceSize);
    conn.send_frame(std::vector<uint8_t>{ 1, 5 });  // too short: no header
    EXPECT_THROW(conn.recv_frame(), net::NetError); // closed, no answer

    server.stop();
    server_thread.join();
}

// Audit M3: silent connections must not block the server. Open several
// connections that send nothing, then a legit RPC must still be answered
// (before the fix the single-threaded server wedged in a 30 s recv on the
// first silent connection and the RPC timed out).
TEST(DhtTcpTransport, SilentConnectionsDoNotBlockRpc)
{
    const dht::NodeId key = dht::NodeId::from_data(bytes("rec-sl"));
    const dht::Record r   = make_record(key, bytes("payload-under-slowloris"), 0);
    const TcpTestEnv  env(dht::NodeId::from_data(bytes("server-sl")), {}, { r });

    std::vector<std::unique_ptr<net::TcpConnection>> silent;
    silent.reserve(8);
    for (int i = 0; i < 8; i++)
    {
        silent.push_back(std::make_unique<net::TcpConnection>(
                net::TcpConnection::connect_to("127.0.0.1", env.port())));
    }

    // The RPC must be answered while the silent connections hold their own
    // server threads (they wait in the poll-gated recv, up to 30 s each).
    net::TcpTransport      transport(crypto::KeyPair::generate());
    const dht::NodeContact server_contact{ env.server_id(), env.server_endpoint() };
    dht::Record            out;
    ASSERT_TRUE(transport.get_record(server_contact, key, out));
    EXPECT_EQ(out.value, r.value);
}

// Audit M3: a stopped server must end promptly even with silent connections
// open: the connection threads notice the stop flag within the poll window.
TEST(DhtTcpTransport, StopWithSilentConnectionsIsPrompt)
{
    const dht::NodeId server_id = dht::NodeId::from_data(bytes("server-stop"));
    net::TcpListener  listener  = net::TcpListener::listen_on("127.0.0.1", 0);
    const uint16_t    port      = listener.port();
    NullTransport     null_transport;
    dht::DhtNode node(server_id, null_transport, 3, nullptr, dht::Endpoint{ "127.0.0.1", port });
    net::DhtTcpServer server(node, std::move(listener), "127.0.0.1");
    std::thread       server_thread([&] { server.run(); });

    std::vector<std::unique_ptr<net::TcpConnection>> silent;
    silent.reserve(4);
    for (int i = 0; i < 4; i++)
    {
        silent.push_back(std::make_unique<net::TcpConnection>(
                net::TcpConnection::connect_to("127.0.0.1", port)));
    }

    const auto t0 = std::chrono::steady_clock::now();
    server.stop();
    server_thread.join();
    const auto elapsed_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
                    .count();
    // The connection threads end within the poll window (~200 ms); before
    // the fix the server wedged in a 30 s recv per silent connection.
    EXPECT_LT(elapsed_ms, 3000);
    silent.clear();
}

// PoP: a request whose signature does not verify (the node_id matches the pub,
// but the signature is wrong) is closed silently — no answer, no oracle.
TEST(DhtTcpTransport, BadSignatureGetsClosedWithoutResponse)
{
    const TcpTestEnv         env(dht::NodeId::from_data(bytes("server-pop-badsig")));
    const net::TcpConnection conn = net::TcpConnection::connect_to("127.0.0.1", env.port());
    conn.set_timeouts(2000, 2000);
    const std::vector<uint8_t> nonce = conn.recv_frame(); // the server's PoP challenge
    ASSERT_EQ(nonce.size(), protocol::kNonceSize);

    const crypto::KeyPair      key = crypto::KeyPair::generate();
    const std::vector<uint8_t> pub = key.pub_raw();
    std::vector<uint8_t>       req;
    req.push_back(protocol::kProtocolVersion);
    req.push_back(static_cast<uint8_t>(net::DhtRpcType::GetReq));
    const auto id = dht::node_id_from_public_key(pub).bytes(); // correct id for pub
    req.insert(req.end(), id.begin(), id.end());
    req.insert(req.end(), pub.begin(), pub.end());
    const std::vector<uint8_t> bad_sig(128, 0xab); // wrong signature
    req.insert(req.end(), bad_sig.begin(), bad_sig.end());
    req.insert(req.end(), 32, 0); // key
    conn.send_frame(req);
    EXPECT_THROW(conn.recv_frame(), net::NetError); // silent close, no answer
}

// PoP: a request whose sender_node_id does not match node_id(pub) is rejected
// even with a valid signature — the node_id is bound to the public key.
TEST(DhtTcpTransport, MismatchedNodeIdGetsClosedWithoutResponse)
{
    const TcpTestEnv         env(dht::NodeId::from_data(bytes("server-pop-wrongid")));
    const net::TcpConnection conn = net::TcpConnection::connect_to("127.0.0.1", env.port());
    conn.set_timeouts(2000, 2000);
    const std::vector<uint8_t> nonce = conn.recv_frame();
    ASSERT_EQ(nonce.size(), protocol::kNonceSize);

    const crypto::KeyPair      key = crypto::KeyPair::generate();
    const std::vector<uint8_t> pub = key.pub_raw();
    // A valid signature over nonce||pub, but a sender_node_id unrelated to pub.
    std::vector<uint8_t> msg;
    msg.insert(msg.end(), nonce.begin(), nonce.end());
    msg.insert(msg.end(), pub.begin(), pub.end());
    const std::vector<uint8_t> sig      = key.sign(msg);
    const dht::NodeId          wrong_id = dht::NodeId::from_data(bytes("not-the-key"));
    std::vector<uint8_t>       req;
    req.push_back(protocol::kProtocolVersion);
    req.push_back(static_cast<uint8_t>(net::DhtRpcType::GetReq));
    const auto wid = wrong_id.bytes();
    req.insert(req.end(), wid.begin(), wid.end());
    req.insert(req.end(), pub.begin(), pub.end());
    req.insert(req.end(), sig.begin(), sig.end());
    req.insert(req.end(), 32, 0); // key
    conn.send_frame(req);
    EXPECT_THROW(conn.recv_frame(), net::NetError); // silent close: id not bound to pub
}

// PoP: a captured, correctly signed request cannot be replayed on a new
// connection — the signature covers that connection's nonce, so against a
// different nonce it fails verification (silent close).
TEST(DhtTcpTransport, CapturedRequestCannotBeReplayedOnANewConnection)
{
    const TcpTestEnv      env(dht::NodeId::from_data(bytes("server-pop-replay")));
    const crypto::KeyPair key        = crypto::KeyPair::generate();
    const dht::NodeId     record_key = dht::NodeId::from_data(bytes("replay-key"));

    // Connection 1: receive the challenge and build a correctly signed request.
    const net::TcpConnection conn1 = net::TcpConnection::connect_to("127.0.0.1", env.port());
    conn1.set_timeouts(2000, 2000);
    const std::vector<uint8_t> nonce1   = conn1.recv_frame();
    const std::vector<uint8_t> captured = make_pop_get_request(key, nonce1, record_key);

    // Connection 2: a different nonce; replay connection 1's request unchanged.
    const net::TcpConnection conn2 = net::TcpConnection::connect_to("127.0.0.1", env.port());
    conn2.set_timeouts(2000, 2000);
    const std::vector<uint8_t> nonce2 = conn2.recv_frame();
    ASSERT_NE(nonce1, nonce2);                       // a fresh nonce per connection
    conn2.send_frame(captured);                      // signed over nonce1, not nonce2
    EXPECT_THROW(conn2.recv_frame(), net::NetError); // the stale signature fails
}