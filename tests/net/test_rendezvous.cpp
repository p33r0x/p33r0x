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

// Tests for the rendezvous relay (PLAN §5.2, step B): the message codec
// (round trip + malformed rejection) and the server/client integration over
// loopback — registration, address exchange, re-registration, heartbeat,
// unregistration on disconnect, and the connection cap. Servers bind
// ephemeral ports — the tests are parallel-safe. Run: ./test_rendezvous
#include "net/rendezvous.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"
#include "protocol/protocol.h"

#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace net      = p33r0x::net;
namespace protocol = p33r0x::protocol;

namespace
{

std::array<uint8_t, 32> fp_pattern(uint8_t value)
{
    std::array<uint8_t, 32> fp{};
    fp.fill(value);
    return fp;
}

net::ObservedAddr udp_addr(uint8_t last, uint16_t port)
{
    net::ObservedAddr a;
    a.host   = "10.0.0." + std::to_string(last);
    a.family = 4;
    a.addr   = { 10, 0, 0, last };
    a.port   = port;
    return a;
}

// Wait (up to ~2 s) until the server's registration count reaches `want`.
bool wait_registrations(const net::RendezvousServer& server, std::size_t want)
{
    for (int i = 0; i < 40 && server.registration_count() != want; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    return server.registration_count() == want;
}

} // namespace

// --- Message codec ---

TEST(RegisterMsg, EncodeDecodeRoundTrip)
{
    net::RegisterMsg in;
    in.fp                              = fp_pattern(0xab);
    in.has_udp                         = true;
    in.family                          = 4;
    in.addr                            = { 10, 0, 0, 7 };
    in.port                            = 4201;
    const std::vector<uint8_t> payload = net::encode_register(in);
    EXPECT_EQ(payload[0], protocol::kProtocolVersion);
    EXPECT_EQ(payload[1], net::kRvRegister);
    net::RegisterMsg out;
    ASSERT_TRUE(net::decode_register(payload, out));
    EXPECT_EQ(out.fp, in.fp);
    EXPECT_TRUE(out.has_udp);
    EXPECT_EQ(out.family, 4);
    EXPECT_EQ(out.addr, in.addr);
    EXPECT_EQ(out.port, 4201);
    // Without a UDP address.
    net::RegisterMsg plain;
    plain.fp                                 = fp_pattern(0xcd);
    const std::vector<uint8_t> plain_payload = net::encode_register(plain);
    net::RegisterMsg           plain_out;
    ASSERT_TRUE(net::decode_register(plain_payload, plain_out));
    EXPECT_EQ(plain_out.fp, plain.fp);
    EXPECT_FALSE(plain_out.has_udp);
}

TEST(RegisterMsg, DecodeRejectsMalformed)
{
    net::RegisterMsg out;
    EXPECT_FALSE(net::decode_register(std::vector<uint8_t>(10, 1), out)); // too short
    // Wrong type.
    std::vector<uint8_t> wrong(35, 0);
    wrong[0] = protocol::kProtocolVersion;
    wrong[1] = net::kRvPing;
    EXPECT_FALSE(net::decode_register(wrong, out));
    // Unsupported version (too new): rejected even with a valid type.
    std::vector<uint8_t> too_new(35, 0);
    too_new[0] = static_cast<uint8_t>(protocol::kProtocolVersion + 1);
    too_new[1] = net::kRvRegister;
    EXPECT_FALSE(net::decode_register(too_new, out));
    // has_udp set but truncated.
    std::vector<uint8_t> truncated(41, 0);
    truncated[0]  = protocol::kProtocolVersion;
    truncated[1]  = net::kRvRegister;
    truncated[34] = 1;
    EXPECT_FALSE(net::decode_register(truncated, out));
    // has_udp set, bad family.
    std::vector<uint8_t> bad_family(54, 0);
    bad_family[0]  = protocol::kProtocolVersion;
    bad_family[1]  = net::kRvRegister;
    bad_family[34] = 1;
    bad_family[35] = 7;
    EXPECT_FALSE(net::decode_register(bad_family, out));
}

TEST(RendezvousReq, EncodeDecodeAndMalformed)
{
    const std::array<uint8_t, 32> fp      = fp_pattern(0x11);
    const std::vector<uint8_t>    payload = net::encode_rendezvous_req(fp);
    EXPECT_EQ(payload[0], protocol::kProtocolVersion);
    EXPECT_EQ(payload[1], net::kRvRendezvousReq);
    std::array<uint8_t, 32> out{};
    ASSERT_TRUE(net::decode_rendezvous_req(payload, out));
    EXPECT_EQ(out, fp);
    EXPECT_FALSE(net::decode_rendezvous_req(std::vector<uint8_t>(20, 2), out));
    std::vector<uint8_t> wrong(34, 0);
    wrong[0] = protocol::kProtocolVersion;
    wrong[1] = net::kRvPing;
    EXPECT_FALSE(net::decode_rendezvous_req(wrong, out));
}

TEST(RegisterOk, EncodeDecodeAndMalformed)
{
    const std::vector<uint8_t> payload = net::encode_register_ok("127.0.0.1", 4202);
    EXPECT_EQ(payload[0], protocol::kProtocolVersion);
    EXPECT_EQ(payload[1], net::kRvRegisterOk);
    std::string host;
    uint16_t    port = 0;
    ASSERT_TRUE(net::decode_register_ok(payload, host, port));
    EXPECT_EQ(host, "127.0.0.1");
    EXPECT_EQ(port, 4202);
    // Truncated (the host string claims more bytes than present).
    std::vector<uint8_t> truncated = payload;
    truncated.resize(truncated.size() - 2);
    EXPECT_FALSE(net::decode_register_ok(truncated, host, port));
    std::vector<uint8_t> wrong(8, 0);
    wrong[0] = protocol::kProtocolVersion;
    wrong[1] = net::kRvPong;
    EXPECT_FALSE(net::decode_register_ok(wrong, host, port));
}

TEST(RendezvousRsp, EncodeDecodeRoundTrip)
{
    // Found with a UDP address.
    net::RendezvousInfo in;
    in.found                           = true;
    in.target_fp                       = fp_pattern(0x22);
    in.has_udp                         = true;
    in.udp_family                      = 4;
    in.udp_addr                        = { 10, 0, 0, 9 };
    in.udp_port                        = 4301;
    in.tcp_host                        = "127.0.0.1";
    in.tcp_port                        = 4202;
    const std::vector<uint8_t> payload = net::encode_rendezvous_rsp(in);
    EXPECT_EQ(payload[0], protocol::kProtocolVersion);
    EXPECT_EQ(payload[1], net::kRvRendezvousRsp);
    net::RendezvousInfo out;
    ASSERT_TRUE(net::decode_rendezvous_rsp(payload, out));
    EXPECT_TRUE(out.found);
    EXPECT_EQ(out.target_fp, in.target_fp);
    EXPECT_TRUE(out.has_udp);
    EXPECT_EQ(out.udp_family, 4);
    EXPECT_EQ(out.udp_addr, in.udp_addr);
    EXPECT_EQ(out.udp_port, 4301);
    EXPECT_EQ(out.tcp_host, "127.0.0.1");
    EXPECT_EQ(out.tcp_port, 4202);
    // Found without a UDP address.
    in.has_udp                        = false;
    const std::vector<uint8_t> no_udp = net::encode_rendezvous_rsp(in);
    net::RendezvousInfo        no_udp_out;
    ASSERT_TRUE(net::decode_rendezvous_rsp(no_udp, no_udp_out));
    EXPECT_TRUE(no_udp_out.found);
    EXPECT_FALSE(no_udp_out.has_udp);
    // Not found.
    net::RendezvousInfo missing;
    missing.found                   = false;
    missing.target_fp               = fp_pattern(0x33);
    const std::vector<uint8_t> miss = net::encode_rendezvous_rsp(missing);
    net::RendezvousInfo        miss_out;
    ASSERT_TRUE(net::decode_rendezvous_rsp(miss, miss_out));
    EXPECT_FALSE(miss_out.found);
    EXPECT_EQ(miss_out.target_fp, missing.target_fp);
    // Malformed.
    EXPECT_FALSE(net::decode_rendezvous_rsp(std::vector<uint8_t>(10, 129), miss_out));
}

// --- Server/client integration over loopback ---

TEST(Rendezvous, RegisterAndExchangeAddresses)
{
    const net::RendezvousServer server("127.0.0.1", 0);
    net::RendezvousClient       a("127.0.0.1", server.port());
    net::RendezvousClient       b("127.0.0.1", server.port());
    const net::ObservedAddr     udp_a = udp_addr(1, 4201);
    const net::ObservedAddr     udp_b = udp_addr(2, 4202);
    std::string                 host_a;
    uint16_t                    port_a = 0;
    std::string                 host_b;
    uint16_t                    port_b = 0;
    ASSERT_TRUE(a.register_peer(fp_pattern(0xaa), &udp_a, host_a, port_a, 2000));
    ASSERT_TRUE(b.register_peer(fp_pattern(0xbb), &udp_b, host_b, port_b, 2000));
    EXPECT_EQ(host_a, "127.0.0.1"); // the relay sees the loopback source
    EXPECT_GT(port_a, 0);
    EXPECT_EQ(server.registration_count(), 2u);

    // A asks for B: found, with B's registered UDP address.
    const auto info = a.request_addr(fp_pattern(0xbb), 2000);
    ASSERT_TRUE(info.has_value());
    EXPECT_TRUE(info->found);
    EXPECT_TRUE(info->has_udp);
    EXPECT_EQ(info->udp_family, 4);
    EXPECT_EQ(info->udp_addr, udp_b.addr);
    EXPECT_EQ(info->udp_port, udp_b.port);
    EXPECT_EQ(info->tcp_host, "127.0.0.1");

    // An unknown fingerprint: found == false.
    const auto missing = a.request_addr(fp_pattern(0xcc), 2000);
    ASSERT_TRUE(missing.has_value());
    EXPECT_FALSE(missing->found);
}

TEST(Rendezvous, ReRegisterOverwrites)
{
    const net::RendezvousServer server("127.0.0.1", 0);
    net::RendezvousClient       a("127.0.0.1", server.port());
    net::RendezvousClient       b("127.0.0.1", server.port());
    std::string                 host;
    uint16_t                    port = 0;
    const net::ObservedAddr     udp1 = udp_addr(2, 4202);
    const net::ObservedAddr     udp2 = udp_addr(3, 4303);
    ASSERT_TRUE(b.register_peer(fp_pattern(0xbb), &udp1, host, port, 2000));
    // The same fingerprint registers again with a new UDP port.
    ASSERT_TRUE(b.register_peer(fp_pattern(0xbb), &udp2, host, port, 2000));
    EXPECT_EQ(server.registration_count(), 1u); // overwritten, not duplicated
    const auto info = a.request_addr(fp_pattern(0xbb), 2000);
    ASSERT_TRUE(info.has_value());
    EXPECT_TRUE(info->found);
    EXPECT_EQ(info->udp_port, 4303);
    EXPECT_EQ(info->udp_addr[3], 3);
}

TEST(Rendezvous, HeartbeatKeepsConnectionAlive)
{
    const net::RendezvousServer server("127.0.0.1", 0);
    // A fast heartbeat: several PING/PONG rounds within the test.
    net::RendezvousClient a("127.0.0.1", server.port(), 100);
    std::string           host;
    uint16_t              port = 0;
    ASSERT_TRUE(a.register_peer(fp_pattern(0xaa), nullptr, host, port, 2000));
    std::this_thread::sleep_for(std::chrono::milliseconds(450));
    EXPECT_TRUE(a.connected());
    EXPECT_EQ(server.registration_count(), 1u); // still registered
    // The connection still serves requests after the heartbeats.
    const auto missing = a.request_addr(fp_pattern(0xbb), 2000);
    ASSERT_TRUE(missing.has_value());
    EXPECT_FALSE(missing->found);
}

TEST(Rendezvous, DisconnectUnregisters)
{
    const net::RendezvousServer server("127.0.0.1", 0);
    {
        net::RendezvousClient a("127.0.0.1", server.port());
        std::string           host;
        uint16_t              port = 0;
        ASSERT_TRUE(a.register_peer(fp_pattern(0xaa), nullptr, host, port, 2000));
        EXPECT_EQ(server.registration_count(), 1u);
    } // the client is destroyed: the connection closes
    EXPECT_TRUE(wait_registrations(server, 0));
}

TEST(Rendezvous, MultiFpDisconnectUnregistersAll)
{
    const net::RendezvousServer server("127.0.0.1", 0);
    {
        net::RendezvousClient a("127.0.0.1", server.port());
        std::string           host;
        uint16_t              port = 0;
        // One connection registers three distinct fingerprints.
        ASSERT_TRUE(a.register_peer(fp_pattern(0x01), nullptr, host, port, 2000));
        ASSERT_TRUE(a.register_peer(fp_pattern(0x02), nullptr, host, port, 2000));
        ASSERT_TRUE(a.register_peer(fp_pattern(0x03), nullptr, host, port, 2000));
        EXPECT_EQ(server.registration_count(), 3u);
    } // the client is destroyed: the connection closes
    // ALL three registrations must be gone — not just the last one (the
    // registration-leak guard: a connection erases every fingerprint it owns).
    EXPECT_TRUE(wait_registrations(server, 0));
}

TEST(Rendezvous, RegistrationCapPerConnection)
{
    const net::RendezvousServer server("127.0.0.1", 0);
    net::RendezvousClient       a("127.0.0.1", server.port());
    std::string                 host;
    uint16_t                    port = 0;
    // Register more distinct fingerprints than the per-connection cap: the
    // excess must be ignored (memory-exhaustion guard). The ignored ones get
    // no REGISTER_OK, so register_peer times out (false) — a short timeout
    // keeps the test quick.
    for (uint8_t i = 0; i < net::kMaxRegistrationsPerConnection + 5; ++i)
        static_cast<void>(a.register_peer(fp_pattern(i), nullptr, host, port, 200));
    EXPECT_EQ(server.registration_count(), net::kMaxRegistrationsPerConnection);
}

TEST(Rendezvous, ConnectionCapDropsExcess)
{
    net::RendezvousServerOptions opts;
    opts.max_connections = 1;
    const net::RendezvousServer server("127.0.0.1", 0, opts);
    net::RendezvousClient       a("127.0.0.1", server.port());
    std::string                 host;
    uint16_t                    port = 0;
    ASSERT_TRUE(a.register_peer(fp_pattern(0xaa), nullptr, host, port, 2000));
    EXPECT_EQ(server.connection_count(), 1u);
    // The second connection exceeds the cap: the relay accepts and drops it;
    // the registration must not succeed (false or a transport error).
    net::RendezvousClient b("127.0.0.1", server.port());
    // The registration must not succeed: either false (timeout/EOF) or a
    // transport error (the relay closed the dropped connection).
    bool ok = false;
    try
    {
        ok = b.register_peer(fp_pattern(0xbb), nullptr, host, port, 500);
    }
    catch (const net::NetError&)
    {
        ok = false; // fine: the dropped connection errors out
    }
    EXPECT_FALSE(ok);
    EXPECT_EQ(server.registration_count(), 1u); // only A is registered
}
// Regression (stop/start race): stopping right after construction must not
// hang. Before the fix the accept thread's run() re-set the running flag
// unconditionally, so a stop() that beat the thread start was lost and the
// probe connection was accepted as a regular one - the join in stop() would
// then block forever. Repeat: the race window is scheduling-dependent.
TEST(Rendezvous, ImmediateStopAfterConstructionDoesNotHang)
{
    for (int i = 0; i < 50; i++)
    {
        net::RendezvousServer server("127.0.0.1", 0);
        server.stop(); // may race the accept-thread start
    }
}

// A structurally correct frame with an unsupported version gets an explicit
// rejection (the peer learns the relay's window), then the close; a malformed
// frame (too short to carry ver+type) gets no answer at all (VERSIONING §2.1).
TEST(Rendezvous, UnsupportedVersionGetsExplicitRejection)
{
    const net::RendezvousServer server("127.0.0.1", 0);
    const net::TcpConnection    conn = net::TcpConnection::connect_to("127.0.0.1", server.port());
    conn.set_timeouts(2000, 2000);
    std::vector<uint8_t> frame;
    frame.push_back(static_cast<uint8_t>(protocol::kProtocolVersion + 1)); // too new
    frame.push_back(net::kRvRegister);
    frame.insert(frame.end(), 32, 0); // fp
    frame.push_back(0);               // has_udp = 0
    conn.send_frame(frame);
    // The explicit rejection [ver][ErrorUnsupportedVersion][min][max], then
    // the close.
    const std::vector<uint8_t> resp = conn.recv_frame();
    ASSERT_EQ(resp.size(), 4u);
    EXPECT_EQ(resp[0], protocol::kProtocolVersion);
    EXPECT_EQ(resp[1], net::kRvErrorUnsupportedVersion);
    EXPECT_EQ(resp[2], protocol::kMinSupportedProtocolVersion);
    EXPECT_EQ(resp[3], protocol::kProtocolVersion);
    EXPECT_THROW(conn.recv_frame(), net::NetError); // then the close

    // A malformed frame: closed without an answer (never answer garbage).
    const net::TcpConnection conn2 = net::TcpConnection::connect_to("127.0.0.1", server.port());
    conn2.set_timeouts(2000, 2000);
    conn2.send_frame(std::vector<uint8_t>{ 1 });
    EXPECT_THROW(conn2.recv_frame(), net::NetError);
}
