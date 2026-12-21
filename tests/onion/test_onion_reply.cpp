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

// Tests for the reply relay (ONION.md §11, option A): the signed registration
// codec and the return path — the recipient replies to A through a chain whose
// final_dest is the reply relay, which routes the envelope by recipient_fp to
// A's registered address. A receives the reply FROM the reply relay (its IP is
// hidden from the recipient) and opens the session envelope. Run:
// ./test_onion_reply
//
// TSAN note: every crypto op that initialises an OpenSSL cache (the handshake,
// the seal, the packet build and the registration signature) runs on the main
// thread BEFORE the reply-relay / chain-relay threads are created, so those
// threads only read the already-initialised (write-once) caches — the same
// pattern as test_onion_e2e.
#include "common/test_util.h"
#include "onion/onion_chain.h"
#include "onion/onion_descriptor.h"
#include "onion/onion_relay.h"
#include "onion/onion_reply.h"
#include "protocol/handshake.h"
#include "protocol/session.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace crypto   = p33r0x::crypto;
namespace dht      = p33r0x::dht;
namespace net      = p33r0x::net;
namespace onion    = p33r0x::onion;
namespace protocol = p33r0x::protocol;
using testutil::bytes;

namespace
{

// An empty in-memory transport: the descriptor DHT is the local store only.
class EmptyTransport final : public dht::Transport
{
public:
    std::vector<dht::NodeContact> find_nodes(const dht::NodeContact& peer [[maybe_unused]],
                                             const dht::NodeId&      target [[maybe_unused]],
                                             std::size_t             k [[maybe_unused]]) override
    { return {}; }
    bool store(const dht::NodeContact& peer [[maybe_unused]], const dht::Record& record [[maybe_unused]]) override
    { return false; }
    bool get_record(const dht::NodeContact& peer [[maybe_unused]],
                    const dht::NodeId&      key [[maybe_unused]],
                    dht::Record&            out [[maybe_unused]]) override
    { return false; }
};

// A DhtNode with a controlled clock over the empty transport.
dht::DhtNode make_dht(uint64_t now)
{
    static EmptyTransport transport;
    const dht::NodeId     id = dht::NodeId::from_data(bytes("dht-node"));
    return dht::DhtNode(id, transport, 3, [now] { return now; }, dht::Endpoint{ "127.0.0.1", 4300 });
}

// Wait until pred() holds or the timeout passes.
template<typename Pred>
bool wait_for(Pred pred, int timeout_ms = 3000)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline)
    {
        if (pred())
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return pred();
}

// Reserve a free loopback UDP port (bind ephemeral, note, close).
std::uint16_t reserve_udp_port()
{
    const net::UdpSocket tmp = net::UdpSocket::bind("127.0.0.1", 0);
    return tmp.local_port();
}

// Build a minimal envelope-shaped buffer with `fp` at recipient_fp offset 42.
// The reply relay only reads recipient_fp; it never decrypts, so a synthetic
// buffer is enough to exercise the routing.
std::vector<uint8_t> fake_envelope_with_fp(const std::array<uint8_t, 32>& fp)
{
    std::vector<uint8_t> env(120, 0);
    std::copy(fp.begin(), fp.end(), env.begin() + 42);
    return env;
}

} // namespace

TEST(ReplyRegistration, CodecRoundTrip)
{
    const crypto::KeyPair      a     = crypto::KeyPair::generate();
    const std::vector<uint8_t> frame = onion::make_reply_registration(a, "203.0.113.5", 4205);
    onion::ReplyRegistration   reg;
    ASSERT_TRUE(onion::parse_reply_registration(frame, reg));
    const std::vector<uint8_t> a_fp = a.fingerprint();
    EXPECT_TRUE(std::equal(a_fp.begin(), a_fp.end(), reg.fp.begin()));
    EXPECT_EQ(reg.pub, a.pub_raw());
    EXPECT_EQ(reg.host, "203.0.113.5");
    EXPECT_EQ(reg.port, 4205);
    EXPECT_TRUE(onion::verify_reply_registration(reg));
    // Tampering with the signature breaks the verification.
    onion::ReplyRegistration bad_sig = reg;
    bad_sig.sig[0]                   = static_cast<uint8_t>(bad_sig.sig[0] ^ 0xff);
    EXPECT_FALSE(onion::verify_reply_registration(bad_sig));
    // Tampering with the fingerprint breaks the fp/pub binding.
    onion::ReplyRegistration bad_fp = reg;
    bad_fp.fp[0]                    = static_cast<uint8_t>(bad_fp.fp[0] ^ 0xff);
    EXPECT_FALSE(onion::verify_reply_registration(bad_fp));
    // A wrong marker / a too-short buffer do not parse.
    std::vector<uint8_t> wrong_marker = frame;
    wrong_marker[0]                   = 0x03;
    onion::ReplyRegistration discard;
    EXPECT_FALSE(onion::parse_reply_registration(wrong_marker, discard));
    EXPECT_FALSE(onion::parse_reply_registration(std::vector<uint8_t>(10, 0), discard));
}

TEST(ReplyRelay, ForwardsToRegisteredAddress)
{
    // Identities and A's receiving socket (the address the relay forwards to).
    const crypto::KeyPair a         = crypto::KeyPair::generate();
    const crypto::KeyPair recipient = crypto::KeyPair::generate();
    const dht::NodeId     aid       = dht::node_id_from_public_key(a);
    const net::UdpSocket  a_recv    = net::UdpSocket::bind("127.0.0.1", 0);
    a_recv.set_timeouts(0, 3000);

    // Handshake v1, in-process (main-thread crypto — this initialises the
    // OpenSSL caches before any server thread is created).
    const crypto::KeyPair            epk_a = crypto::KeyPair::generate();
    const crypto::KeyPair            epk_b = crypto::KeyPair::generate();
    const protocol::HandshakeInitMsg init  = protocol::create_hs_init(a, epk_a);
    protocol::HandshakeRespMsg       resp;
    const std::vector<uint8_t>       a_fp = a.fingerprint();
    const std::vector<uint8_t>       r_fp = recipient.fingerprint();
    const protocol::SessionKeys keys_b = protocol::responder_finish(init, recipient, epk_b, resp, &a_fp);
    const protocol::SessionKeys keys_a = protocol::initiator_finish(init, resp, a, epk_a, &r_fp);
    protocol::Session           session_a(keys_a, a_fp, r_fp);
    protocol::Session           session_b(keys_b, r_fp, a_fp);

    // The recipient seals the reply envelope (main-thread crypto).
    const std::vector<uint8_t> reply_text = bytes("reply-via-relay");
    const std::vector<uint8_t> reply_env =
            session_b.seal(protocol::MessageType::kMsgText,
                           0,
                           std::span<const uint8_t>(reply_text.data(), reply_text.size()));

    // A's registration frame — the signature is crypto, so build it BEFORE the
    // reply-relay thread exists: the relay's verify() then only reads the
    // already-initialised OpenSSL caches (no race).
    const std::vector<uint8_t> registration =
            onion::make_reply_registration(a, "127.0.0.1", a_recv.local_port());

    // The reply relay (its thread runs no crypto until a registration arrives).
    onion::ReplyRelayServer reply_relay("127.0.0.1", 0);

    // A registers its real address with the reply relay.
    const net::UdpSocket reg_sender = net::UdpSocket::bind("127.0.0.1", 0);
    reg_sender.send_to("127.0.0.1", reply_relay.port(), registration);
    ASSERT_TRUE(wait_for([&] { return reply_relay.registered() >= 1; }));

    // A's descriptor points at the reply relay; the recipient resolves it.
    const uint64_t         now      = 3'000'000;
    dht::DhtNode           dht_node = make_dht(now);
    onion::OnionDescriptor a_desc;
    a_desc.onion_addr    = dht::Endpoint{ "127.0.0.1", reply_relay.port() };
    a_desc.advertised_ip = "203.0.113.10";
    dht_node.store(onion::make_onion_descriptor_record(a, a_desc, now));
    const auto found = onion::lookup_onion_descriptor(
            dht_node, aid, crypto::KeyPair::public_from_raw(a.pub_raw()), now);
    ASSERT_TRUE(found.has_value());
    ASSERT_EQ(found->onion_addr.port, reply_relay.port());

    // Build the chain packet (payload = the reply envelope, final_dest = the
    // reply relay); the chain relay's port is reserved now.
    const std::uint16_t                h1_port = reserve_udp_port();
    const crypto::KeyPair              h1      = crypto::KeyPair::generate();
    const dht::NodeId                  h1_id   = dht::node_id_from_public_key(h1);
    const std::vector<onion::OnionHop> hops{
        { h1_id, h1.pub_raw(), dht::Endpoint{ "127.0.0.1", h1_port }, "198.51.100.1" },
    };
    const auto packet = onion::build_onion_packet(hops, reply_env, found->onion_addr);
    ASSERT_EQ(packet.size(), onion::kPacketSize);

    // Start the chain relay (its thread reads the already-initialised caches).
    onion::OnionHopServer relay1("127.0.0.1", h1_port, h1, h1_id);

    // The recipient sends to the chain relay; it forwards to the reply relay,
    // which routes the envelope to A.
    const net::UdpSocket recipient_sender = net::UdpSocket::bind("127.0.0.1", 0);
    recipient_sender.send_to("127.0.0.1", relay1.port(), packet);

    // A receives the reply FROM the reply relay (not from the recipient).
    std::vector<uint8_t> received;
    std::string          from_host;
    std::uint16_t        from_port = 0;
    ASSERT_TRUE(a_recv.recv_from(received, from_host, from_port));
    EXPECT_EQ(from_port, reply_relay.port());

    // A opens the reply (end-to-end; the reply relay never saw the keys).
    protocol::MessageType      type = protocol::MessageType::kMsgText;
    const std::vector<uint8_t> body = session_a.open(received, type);
    EXPECT_EQ(type, protocol::MessageType::kMsgText);
    EXPECT_EQ(body, reply_text);

    // The chain relay and the reply relay forwarded.
    ASSERT_TRUE(wait_for([&] { return relay1.forwarded() >= 1 && reply_relay.forwarded() >= 1; }));
}

TEST(ReplyRelay, DropsEnvelopeForUnknownRecipient)
{
    onion::ReplyRelayServer reply_relay("127.0.0.1", 0);
    const net::UdpSocket    a_recv = net::UdpSocket::bind("127.0.0.1", 0);
    a_recv.set_timeouts(0, 500);
    // An envelope for a fingerprint that never registered.
    std::array<uint8_t, 32> unknown_fp{};
    unknown_fp.fill(0xab);
    const std::vector<uint8_t> env    = fake_envelope_with_fp(unknown_fp);
    const net::UdpSocket       sender = net::UdpSocket::bind("127.0.0.1", 0);
    sender.send_to("127.0.0.1", reply_relay.port(), env);
    // The relay drops it (unknown fp); nothing reaches A.
    std::vector<uint8_t> received;
    std::string          from_host;
    std::uint16_t        from_port = 0;
    EXPECT_FALSE(a_recv.recv_from(received, from_host, from_port));
    ASSERT_TRUE(wait_for([&] { return reply_relay.dropped() >= 1; }));
    EXPECT_EQ(reply_relay.forwarded(), 0u);
}

TEST(ReplyRelay, RejectsUnsignedRegistration)
{
    // All main-thread crypto FIRST (keygen + fingerprint + the signature),
    // before the reply-relay thread is created: that initialises the OpenSSL
    // caches, so the relay thread's verify() only reads them (no race — the
    // same ordering rule as the other tests here).
    const crypto::KeyPair a      = crypto::KeyPair::generate();
    const net::UdpSocket  a_recv = net::UdpSocket::bind("127.0.0.1", 0);
    a_recv.set_timeouts(0, 500);
    // A valid registration with the signature tampered with.
    std::vector<uint8_t> frame = onion::make_reply_registration(a, "127.0.0.1", a_recv.local_port());
    frame.back() = static_cast<uint8_t>(frame.back() ^ 0xff);
    // Pre-build the envelope for A's fp (fingerprint is crypto too).
    const std::vector<uint8_t> a_fp_vec = a.fingerprint();
    std::array<uint8_t, 32>    a_fp{};
    std::copy(a_fp_vec.begin(), a_fp_vec.end(), a_fp.begin());
    const std::vector<uint8_t> env = fake_envelope_with_fp(a_fp);

    onion::ReplyRelayServer reply_relay("127.0.0.1", 0);
    const net::UdpSocket    sender = net::UdpSocket::bind("127.0.0.1", 0);
    sender.send_to("127.0.0.1", reply_relay.port(), frame);
    // The registration is rejected (not stored); an envelope for A's fp is then
    // dropped because A never registered.
    ASSERT_TRUE(wait_for([&] { return reply_relay.dropped() >= 1; }));
    EXPECT_EQ(reply_relay.registered(), 0u);
    sender.send_to("127.0.0.1", reply_relay.port(), env);
    std::vector<uint8_t> received;
    std::string          from_host;
    std::uint16_t        from_port = 0;
    EXPECT_FALSE(a_recv.recv_from(received, from_host, from_port));
    ASSERT_TRUE(wait_for([&] { return reply_relay.dropped() >= 2; }));
    EXPECT_EQ(reply_relay.forwarded(), 0u);
}