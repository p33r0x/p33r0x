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

// Tests for the IRC rendezvous: the pure !p33r0x-* message format (parsing /
// building, offline) and an end-to-end irc_discover against a mock IRC bot on
// loopback (the bot answers a !p33r0x-list query with !p33r0x-peer lines and a
// !p33r0x-end marker, and PINGs the client to exercise PONG handling). A real
// IRC server is not available in the sandbox, so the live path is verified on
// the VPS later.
//
// Concurrency note: the mock bot runs in its own thread and touches its shared
// state (received lines, pong flag) only under its mutex; the test thread reads
// that state under the same mutex after irc_discover returns. The bot sets the
// pong flag before sending the answer, so the flag is guaranteed set by the time
// irc_discover returns (no racy read). Run: ./test_irc
#include "bootstrap/irc.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "net/tcp.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"

#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace bootstrap = p33r0x::bootstrap;
namespace dht       = p33r0x::dht;
namespace net       = p33r0x::net;
using testutil::bytes;

namespace
{

dht::NodeContact make_contact(const std::string& id_seed, const std::string& host, uint16_t port)
{
    dht::NodeContact contact;
    contact.id            = dht::NodeId::from_data(bytes(id_seed));
    contact.endpoint.host = host;
    contact.endpoint.port = port;
    return contact;
}

// A minimal IRC bot on loopback for the irc_discover integration test. It joins
// no real channel (the client's JOIN is accepted but irrelevant here); on a
// !p33r0x-list query it answers with the configured peers + an end marker, as
// private messages. It also PINGs the client once; the answer is only sent after
// the client's PONG is seen, so the test can deterministically verify that
// irc_discover handles PING.
class MockIrcBot
{
public:
    explicit MockIrcBot(const std::vector<dht::NodeContact>& peers) :
        listener_(net::TcpListener::listen_on("127.0.0.1", 0)), peers_(peers)
    {
        thread_ = std::thread([this] { run(); });
    }

    ~MockIrcBot()
    {
        stop_ = true;
        wake_accept();
        if (thread_.joinable())
            thread_.join();
    }

    MockIrcBot(const MockIrcBot&)            = delete;
    MockIrcBot& operator=(const MockIrcBot&) = delete;

    uint16_t port() const { return listener_.port(); }

    // Lines the bot received from the client (mutex-protected).
    std::vector<std::string> received_lines() const
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return received_;
    }

    // Whether the bot saw the client's PONG (mutex-protected).
    bool pong_received() const
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return pong_received_;
    }

private:
    void run()
    {
        while (!stop_.load())
        {
            try
            {
                handle_connection(bootstrap::IrcConnection(listener_.accept_one()));
            }
            catch (const net::NetError&)
            {
                // accept failed (listener closing) or the connection errored
                // (e.g. the shutdown probe): end the accept loop.
                break;
            }
        }
    }

    void handle_connection(bootstrap::IrcConnection irc) const
    {
        try
        {
            irc.set_timeouts(1000, 5000);
            irc.send_line(":mock.server 001 p33r0x :Welcome");
            irc.send_line("PING :challenge");
            std::string line;
            bool        query_seen = false;
            bool        pong_seen  = false;
            bool        answered   = false;
            while (irc.recv_line(line))
            {
                record_line(line);
                if (line.rfind("PONG", 0) == 0)
                {
                    pong_seen = true;
                    set_pong_received(true);
                }
                else if (bootstrap::is_list_query(bootstrap::extract_irc_body(line)))
                {
                    query_seen = true;
                }
                if (query_seen && pong_seen && !answered)
                {
                    send_answer(irc);
                    answered = true;
                }
            }
        }
        catch (const net::NetError&)
        {
            // The connection failed (e.g. the shutdown probe): nothing to do.
            // The next recv/send surfaces the closed socket on the next call.
            return;
        }
    }

    void send_answer(bootstrap::IrcConnection& irc) const
    {
        for (const dht::NodeContact& contact : peers_)
            irc.send_line(std::string(":mock.bot!bot@mock.server PRIVMSG p33r0x :")
                          + bootstrap::format_peer(contact));
        irc.send_line(std::string(":mock.bot!bot@mock.server PRIVMSG p33r0x :")
                      + bootstrap::format_list_end(peers_.size()));
    }

    void record_line(const std::string& line) const
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        received_.push_back(line);
    }

    // Open (and immediately close) a probe connection so a thread blocked in
    // accept() returns and sees stop_. Returns false if the listener is already
    // gone (the server thread is exiting anyway).
    bool wake_accept() const
    {
        try
        {
            net::TcpConnection probe = net::TcpConnection::connect_to("127.0.0.1", listener_.port());
            probe.close();
            return true;
        }
        catch (const net::NetError&)
        {
            return false;
        }
    }

    void set_pong_received(bool value) const
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        pong_received_ = value;
    }

    net::TcpListener                 listener_;
    std::vector<dht::NodeContact>    peers_;
    mutable std::mutex               mutex_;
    mutable std::vector<std::string> received_;
    mutable bool                     pong_received_ = false;
    std::atomic<bool>                stop_{ false };
    std::thread                      thread_;
};

} // namespace

// --- Pure message-format tests (offline, no sockets) ---

TEST(IrcFormat, ParseAnnouncementValid)
{
    const std::string hex = dht::NodeId::from_data(bytes("node-a")).to_hex();
    dht::NodeContact  out;
    ASSERT_TRUE(bootstrap::parse_announcement("!p33r0x-seed " + hex + " 1000 192.168.1.10 4200",
                                              /*now_ms=*/1500,
                                              /*max_age_ms=*/0,
                                              out));
    EXPECT_EQ(out.id, dht::NodeId::from_data(bytes("node-a")));
    EXPECT_EQ(out.endpoint.host, "192.168.1.10");
    EXPECT_EQ(out.endpoint.port, 4200);
}

TEST(IrcFormat, ParseAnnouncementStaleAndFresh)
{
    const std::string hex = dht::NodeId::from_data(bytes("node-b")).to_hex();
    dht::NodeContact  out;
    const std::string body = "!p33r0x-seed " + hex + " 1000 host 1";
    // max_age = 1000: fresh while now - ts < 1000, stale once now - ts >= 1000.
    EXPECT_TRUE(bootstrap::parse_announcement(body, /*now_ms=*/1999, /*max_age_ms=*/1000, out));
    EXPECT_FALSE(bootstrap::parse_announcement(body, /*now_ms=*/2000, /*max_age_ms=*/1000, out));
    EXPECT_FALSE(bootstrap::parse_announcement(body, /*now_ms=*/5000, /*max_age_ms=*/1000, out));
}

TEST(IrcFormat, ParseAnnouncementFutureTimestampIsFresh)
{
    const std::string hex = dht::NodeId::from_data(bytes("node-c")).to_hex();
    dht::NodeContact  out;
    // ts in the future (clock skew): treated as fresh.
    EXPECT_TRUE(bootstrap::parse_announcement("!p33r0x-seed " + hex + " 5000 host 1",
                                              /*now_ms=*/1000,
                                              /*max_age_ms=*/1000,
                                              out));
}

TEST(IrcFormat, ParseAnnouncementMalformed)
{
    const std::string hex = dht::NodeId::from_data(bytes("node-d")).to_hex();
    dht::NodeContact  out;
    EXPECT_FALSE(bootstrap::parse_announcement("!p33r0x-peer " + hex + " 1 h 1", 0, 0, out)); // wrong cmd
    EXPECT_FALSE(bootstrap::parse_announcement("!p33r0x-seed " + hex + " 1 h", 0, 0, out)); // 4 tokens
    EXPECT_FALSE(bootstrap::parse_announcement("!p33r0x-seed " + hex + " 1 h 1 2", 0, 0, out)); // 6 tokens
    EXPECT_FALSE(bootstrap::parse_announcement("!p33r0x-seed shorthex 1 h 1", 0, 0, out)); // bad hex
    EXPECT_FALSE(bootstrap::parse_announcement("!p33r0x-seed " + hex + " abc h 1", 0, 0, out)); // bad ts
    EXPECT_FALSE(bootstrap::parse_announcement("!p33r0x-seed " + hex + " 1 h 99999", 0, 0, out)); // bad port
}

TEST(IrcFormat, ParseAnnouncementRejectsBadHost)
{
    const std::string hex = dht::NodeId::from_data(bytes("node-host")).to_hex();
    dht::NodeContact  out;
    // A control character (ESC) in the host: rejected (audit M4 — the host is
    // echoed to every querier, so terminal escapes must not pass).
    std::string esc_host = "ho";
    esc_host.push_back('\x1b');
    esc_host += "st";
    EXPECT_FALSE(bootstrap::parse_announcement(
            "!p33r0x-seed " + hex + " 1000 " + esc_host + " 1", 0, 0, out));
    // A non-ASCII (UTF-8) host: rejected (IDNs arrive as ASCII punycode).
    const std::string utf_host = "h\xc3\xa9st";
    EXPECT_FALSE(bootstrap::parse_announcement(
            "!p33r0x-seed " + hex + " 1000 " + utf_host + " 1", 0, 0, out));
    // An over-long host (> 255 bytes): rejected.
    EXPECT_FALSE(bootstrap::parse_announcement(
            "!p33r0x-seed " + hex + " 1000 " + std::string(300, 'a') + " 1", 0, 0, out));
    // A valid hostname is still accepted.
    ASSERT_TRUE(bootstrap::parse_announcement("!p33r0x-seed " + hex + " 1000 example.com 1", 0, 0, out));
    EXPECT_EQ(out.endpoint.host, "example.com");
}

TEST(IrcFormat, ParsePeerRejectsBadHost)
{
    const std::string hex = dht::NodeId::from_data(bytes("node-peerhost")).to_hex();
    dht::NodeContact  out;
    // A CR in the host: rejected (audit M4).
    std::string cr_host = "ho";
    cr_host.push_back('\r');
    cr_host += "st";
    EXPECT_FALSE(bootstrap::parse_peer("!p33r0x-peer " + hex + " " + cr_host + " 1", out));
    // An over-long host: rejected.
    EXPECT_FALSE(bootstrap::parse_peer("!p33r0x-peer " + hex + " " + std::string(256, 'a') + " 1", out));
    // A valid host is still accepted.
    ASSERT_TRUE(bootstrap::parse_peer("!p33r0x-peer " + hex + " 10.0.0.9 1", out));
    EXPECT_EQ(out.endpoint.host, "10.0.0.9");
}

TEST(IrcFormat, ParsePeerValidAndIpv6)
{
    const std::string hex = dht::NodeId::from_data(bytes("node-e")).to_hex();
    dht::NodeContact  out;
    ASSERT_TRUE(bootstrap::parse_peer("!p33r0x-peer " + hex + " 10.0.0.5 5000", out));
    EXPECT_EQ(out.id, dht::NodeId::from_data(bytes("node-e")));
    EXPECT_EQ(out.endpoint.host, "10.0.0.5");
    EXPECT_EQ(out.endpoint.port, 5000);
    // IPv6 host (colons) must survive: it is one space-separated token.
    ASSERT_TRUE(bootstrap::parse_peer("!p33r0x-peer " + hex + " 2001:db8::1 6000", out));
    EXPECT_EQ(out.endpoint.host, "2001:db8::1");
    EXPECT_EQ(out.endpoint.port, 6000);
}

TEST(IrcFormat, ParsePeerMalformed)
{
    const std::string hex = dht::NodeId::from_data(bytes("node-f")).to_hex();
    dht::NodeContact  out;
    EXPECT_FALSE(bootstrap::parse_peer("!p33r0x-list", out));
    EXPECT_FALSE(bootstrap::parse_peer("!p33r0x-peer " + hex, out));
    EXPECT_FALSE(bootstrap::parse_peer("!p33r0x-peer " + hex + " host", out));
    EXPECT_FALSE(bootstrap::parse_peer("!p33r0x-peer " + hex + " host abc", out));
}

TEST(IrcFormat, ParseListEnd)
{
    uint64_t count = 0;
    ASSERT_TRUE(bootstrap::parse_list_end("!p33r0x-end 7", count));
    EXPECT_EQ(count, 7u);
    EXPECT_FALSE(bootstrap::parse_list_end("!p33r0x-end", count));
    EXPECT_FALSE(bootstrap::parse_list_end("!p33r0x-end 7 8", count));
    EXPECT_FALSE(bootstrap::parse_list_end("!p33r0x-end abc", count));
}

// Audit L3: a 20-digit token must not silently overflow uint64 (the length
// guard alone is not enough); UINT64_MAX itself is still accepted.
TEST(IrcFormat, ParseRejectsOverflowingNumbers)
{
    uint64_t count = 0;
    EXPECT_FALSE(bootstrap::parse_list_end("!p33r0x-end 99999999999999999999", count));
    const std::string hex = dht::NodeId::from_data(bytes("node-ovf")).to_hex();
    dht::NodeContact  out;
    EXPECT_FALSE(bootstrap::parse_announcement(
            "!p33r0x-seed " + hex + " 99999999999999999999 10.0.0.1 1", 0, 0, out));
    // The largest uint64 (20 digits, no overflow) is still accepted.
    ASSERT_TRUE(bootstrap::parse_list_end("!p33r0x-end 18446744073709551615", count));
    EXPECT_EQ(count, 18446744073709551615ULL);
}

TEST(IrcFormat, IsListQuery)
{
    EXPECT_TRUE(bootstrap::is_list_query("!p33r0x-list"));
    EXPECT_TRUE(bootstrap::is_list_query("!p33r0x-list extra"));
    EXPECT_FALSE(bootstrap::is_list_query("!p33r0x-peer abc"));
    EXPECT_FALSE(bootstrap::is_list_query(""));
    EXPECT_FALSE(bootstrap::is_list_query("hello"));
}

TEST(IrcFormat, FormatParseRoundTrip)
{
    const dht::NodeContact contact = make_contact("rt-node", "seed.p33r0x.io", 4200);
    // Announcement round trip (max_age = 0 -> no staleness check).
    const std::string ann = bootstrap::format_announcement(contact, /*ts_ms=*/1234);
    dht::NodeContact  parsed;
    ASSERT_TRUE(bootstrap::parse_announcement(ann, /*now_ms=*/1234, /*max_age_ms=*/0, parsed));
    EXPECT_EQ(parsed.id, contact.id);
    EXPECT_EQ(parsed.endpoint.host, contact.endpoint.host);
    EXPECT_EQ(parsed.endpoint.port, contact.endpoint.port);
    // Peer round trip.
    const std::string peer = bootstrap::format_peer(contact);
    ASSERT_TRUE(bootstrap::parse_peer(peer, parsed));
    EXPECT_EQ(parsed.id, contact.id);
    EXPECT_EQ(parsed.endpoint.host, contact.endpoint.host);
    EXPECT_EQ(parsed.endpoint.port, contact.endpoint.port);
    // List-end round trip.
    uint64_t count = 0;
    ASSERT_TRUE(bootstrap::parse_list_end(bootstrap::format_list_end(42), count));
    EXPECT_EQ(count, 42u);
}

TEST(IrcFormat, ExtractIrcBody)
{
    const std::string hex = dht::NodeId::from_data(bytes("node-g")).to_hex();
    EXPECT_EQ(bootstrap::extract_irc_body(":nick!u@h PRIVMSG #c :!p33r0x-peer " + hex + " h 1"),
              "!p33r0x-peer " + hex + " h 1");
    EXPECT_EQ(bootstrap::extract_irc_body("NICK foo"), ""); // no trailing param
    // Colons inside the body (IPv6 host) must not truncate it.
    EXPECT_EQ(bootstrap::extract_irc_body(":b PRIVMSG c :!p33r0x-peer " + hex + " 2001:db8::1 1"),
              "!p33r0x-peer " + hex + " 2001:db8::1 1");
    // Server numeric with a trailing param.
    EXPECT_EQ(bootstrap::extract_irc_body(":server 001 nick :Welcome"), "Welcome");
}

// --- End-to-end irc_discover against the mock bot ---

TEST(IrcDiscover, CollectsPeersFromBot)
{
    const std::vector<dht::NodeContact> peers = {
        make_contact("bot-peer-1", "192.168.1.10", 4200),
        make_contact("bot-peer-2", "seed.p33r0x.io", 5000),
    };
    const MockIrcBot        bot(peers);
    bootstrap::IrcDiscovery cfg;
    cfg.enabled = true;
    cfg.server  = "127.0.0.1";
    cfg.port    = bot.port();
    cfg.channel = "#p33r0x";

    const std::vector<dht::NodeContact> contacts = bootstrap::irc_discover(cfg);
    ASSERT_EQ(contacts.size(), 2u);
    EXPECT_EQ(contacts[0].id, peers[0].id);
    EXPECT_EQ(contacts[0].endpoint.host, "192.168.1.10");
    EXPECT_EQ(contacts[0].endpoint.port, 4200);
    EXPECT_EQ(contacts[1].id, peers[1].id);
    EXPECT_EQ(contacts[1].endpoint.host, "seed.p33r0x.io");
    EXPECT_EQ(contacts[1].endpoint.port, 5000);
    // irc_discover must have answered the bot's PING (proves PONG handling).
    EXPECT_TRUE(bot.pong_received());
}

// Audit L6: irc_discover deduplicates by node id and caps the collected
// contacts — a malicious bot server must not make the client accumulate an
// unbounded number of contacts.
TEST(IrcDiscover, DedupsAndCapsCollectedContacts)
{
    constexpr std::size_t         kCap = bootstrap::kMaxDiscoveredContacts;
    std::vector<dht::NodeContact> peers;
    peers.reserve(kCap + 100);
    for (std::size_t i = 0; i < kCap + 60; i++)
        peers.push_back(make_contact("flood-" + std::to_string(i), "10.9.0.1", 4200));
    // Duplicates of existing ids (different endpoints): must be dropped.
    for (int i = 0; i < 40; i++)
        peers.push_back(make_contact("flood-" + std::to_string(i), "10.9.0.2", 4201));
    const MockIrcBot        bot(peers);
    bootstrap::IrcDiscovery cfg;
    cfg.enabled = true;
    cfg.server  = "127.0.0.1";
    cfg.port    = bot.port();
    cfg.channel = "#p33r0x";

    const std::vector<dht::NodeContact> contacts = bootstrap::irc_discover(cfg);
    EXPECT_EQ(contacts.size(), kCap); // the cap: the rest is not collected
    std::set<dht::NodeId> seen;
    for (const dht::NodeContact& c : contacts)
        seen.insert(c.id);
    EXPECT_EQ(seen.size(), contacts.size()); // all ids unique
}

TEST(IrcDiscover, DisabledSourceYieldsNothing)
{
    bootstrap::IrcDiscovery cfg;
    cfg.enabled = false;
    cfg.server  = "127.0.0.1";
    cfg.port    = 1;
    cfg.channel = "#p33r0x";
    EXPECT_TRUE(bootstrap::irc_discover(cfg).empty());
}

TEST(IrcDiscover, UnreachableBotYieldsNothing)
{
    // A bound-then-closed port: nothing listens, connect is refused.
    uint16_t dead_port = 0;
    {
        const net::TcpListener listener = net::TcpListener::listen_on("127.0.0.1", 0);
        dead_port                       = listener.port();
    }
    bootstrap::IrcDiscovery cfg;
    cfg.enabled = true;
    cfg.server  = "127.0.0.1";
    cfg.port    = dead_port;
    cfg.channel = "#p33r0x";
    EXPECT_TRUE(bootstrap::irc_discover(cfg).empty());
}

// A crafted PING carrying an embedded CR must not be echoed verbatim: the
// token would split the PONG into a second IRC line emitted under our own
// (possibly SASL-authenticated) identity (audit). The answer falls back to
// the fixed token; a normal token is echoed unchanged.
TEST(IrcConnection, CraftedPingTokenIsNotEchoed)
{
    const net::TcpListener   listener = net::TcpListener::listen_on("127.0.0.1", 0);
    bootstrap::IrcConnection irc =
            bootstrap::IrcConnection(net::TcpConnection::connect_to("127.0.0.1", listener.port()));
    irc.set_timeouts(1000, 2000);
    bootstrap::IrcConnection peer = bootstrap::IrcConnection(listener.accept_one());
    peer.set_timeouts(1000, 2000);

    // Crafted PING: the embedded CR would spawn "JOIN #evil" as a second line.
    ASSERT_TRUE(irc.answer_ping("PING x\rJOIN #evil"));
    std::string line;
    ASSERT_TRUE(peer.recv_line(line));
    EXPECT_EQ(line, "PONG p33r0x");
    EXPECT_FALSE(peer.recv_line(line)); // no injected second line

    // A normal token is echoed unchanged.
    ASSERT_TRUE(irc.answer_ping("PING :challenge"));
    ASSERT_TRUE(peer.recv_line(line));
    EXPECT_EQ(line, "PONG challenge");
}