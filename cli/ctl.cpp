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

// p33r0x-ctl — the p33r0x console client (phase 1 of PLAN.en.md).
//
// Modes:
//   p33r0x-ctl listen [--port N] [--bind HOST] [identity options]
//   p33r0x-ctl connect [identity options] HOST PORT
//   p33r0x-ctl nodeid [identity options]
//   p33r0x-ctl punch [identity options] PEER_FINGERPRINT
//
// Identity: an encrypted keystore container (password via --password or an
// interactive prompt) or a plaintext PEM (--plaintext, dev only). Created on
// first use. Handshake v1 (mutual signatures + ECDH + HKDF-Streebog) with a
// peer fingerprint check (TOFU prompt / --expect-fp / --yes), then a terminal
// text chat over the encrypted session until either side disconnects.
//
// Punch: hole punching through a rendezvous relay and an addr-echo service
// (PLAN §5.2, steps A-B). Both sides run the same command with each other's
// fingerprint: every attempt registers the observed UDP address (queried
// through the very socket that punches), looks the peer up, punches, and
// exchanges a message over the reliable UDP channel. --attempts repeats the
// cycle and reports the success rate (the phase-2 acceptance statistic); the
// fingerprint pair filters the punches, so there is no trust prompt.
//
// All user-facing strings go through gettext()/i18n::format() (see
// docs/I18N.en.md); msgids are English, translations in po/<lang>.po.

#include "crypto/gost.h"
#include "dht/dht_node.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "i18n.h"
#include "identity/contacts.h"
#include "identity/keystore.h"
#include "identity/name_service.h"
#include "net/addr_echo.h"
#include "net/dht_transport.h"
#include "net/nat_probe.h"
#include "net/rendezvous.h"
#include "net/tcp.h"
#include "net/udp_reliable.h"
#include "onion/onion_chain.h"
#include "onion/onion_connection.h"
#include "onion/onion_descriptor.h"
#include "p33r0x_git_hash.h"
#include "protocol/handshake.h"
#include "protocol/session.h"

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <optional>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace crypto   = p33r0x::crypto;
namespace dht      = p33r0x::dht;
namespace identity = p33r0x::identity;
namespace i18n     = p33r0x::i18n;
namespace net      = p33r0x::net;
namespace onion    = p33r0x::onion;
namespace protocol = p33r0x::protocol;

#ifndef P33R0X_VERSION
#    define P33R0X_VERSION "0.0.0" // NOLINT(cppcoreguidelines-macro-usage)
#endif

#ifndef P33R0X_GIT_HASH
#    define P33R0X_GIT_HASH "" // NOLINT(cppcoreguidelines-macro-usage)
#endif

namespace
{

// Default identity file (relative to the working directory).
constexpr const char* kDefaultIdentity = "p33r0x-identity.pem";

// Strip terminal-control characters from peer-supplied text before printing
// (audit): a malicious peer must not be able to emit escape sequences
// (window titles, OSC 52 clipboard writes) or forge output lines. Newline
// and tab pass; every other C0/C1 control byte (including NUL and DEL) is
// dropped. Printable UTF-8 (>= 0xA0) passes.
std::string sanitize_peer_text(const std::vector<uint8_t>& body)
{
    std::string out;
    out.reserve(body.size());
    for (const uint8_t b : body)
    {
        const bool keep = (b == '\n' || b == '\t') || (b >= 0x20 && (b < 0x7f || b > 0x9f));
        if (keep)
            out.push_back(static_cast<char>(b));
    }
    return out;
}

// Handshake I/O timeout, ms: a peer that stalls mid-handshake must not hang
// the process forever (audit). The session itself then runs without a
// timeout — idle peers are normal.
constexpr int kHandshakeTimeoutMs = 30000;

// The version string shown at runtime: "0.1.0 (abc1234)" — the project
// version plus the git identity of the build (empty outside a checkout).
std::string version_string()
{
    if (P33R0X_GIT_HASH[0] == '\0')
        return P33R0X_VERSION;
    return std::string(P33R0X_VERSION) + " (" + P33R0X_GIT_HASH + ")";
}

// Wall-clock milliseconds (unix epoch) -- for descriptor/name timestamps.
uint64_t now_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

/**
 * \if RUSSIAN
 * \brief Параметры командной строки (один экземпляр на запуск; порядок полей
 * -- по смыслу, выравнивание не важно, поэтому padding ниже подавлен).
 * \else
 * \brief Command-line options (one instance per run; field order is by
 * meaning, layout does not matter, hence the padding suppression below).
 * \endif
 */
struct Options // NOLINT(clang-analyzer-optin.performance.Padding)
{
    /** \if RUSSIAN \brief Режим: listen или connect. \else \brief Mode: listen or connect. \endif */
    std::string mode;
    /** \if RUSSIAN \brief HOST собеседника (connect). \else \brief Peer host (connect). \endif */
    std::string host;
    /** \if RUSSIAN \brief Порт: listen — слушать (0 эфемерный), connect — порт собеседника. \else \brief Port: listen — to listen on (0 = ephemeral), connect — the peer port. \endif */
    uint16_t port = 0;
    /** \if RUSSIAN \brief Адрес для listen. \else \brief Listen address. \endif */
    std::string bind = "0.0.0.0";
    /** \if RUSSIAN \brief Файл идентичности. \else \brief Identity file. \endif */
    std::string identity_path = kDefaultIdentity;
    /** \if RUSSIAN \brief Пароль идентичности (--password). \else \brief Identity password (--password). \endif */
    std::string password;
    /** \if RUSSIAN \brief Пароль задан через --password. \else \brief The password was given via --password. \endif */
    bool have_password = false;
    /** \if RUSSIAN \brief Файл с паролем (--password-file; первая строка). \else \brief The password file (--password-file; first line). \endif */
    std::string password_file;
    /** \if RUSSIAN \brief Пароль взят из --password-file. \else \brief The password came from --password-file. \endif */
    bool have_password_file = false;
    /** \if RUSSIAN \brief Открытый PEM без шифрования. \else \brief Plaintext PEM without encryption. \endif */
    bool plaintext = false;
    /** \if RUSSIAN \brief Ожидаемый отпечаток пира (--expect-fp). \else \brief Expected peer fingerprint (--expect-fp). \endif */
    std::string expect_fp;
    /** \if RUSSIAN \brief Принять любого пира без проверки (--yes). \else \brief Accept any peer without a check (--yes). \endif */
    bool yes = false;
    /** \if RUSSIAN \brief Отпечаток пира (позиционный аргумент, punch). \else \brief The peer fingerprint (positional argument, punch). \endif */
    std::string peer_fp;
    /** \if RUSSIAN \brief Адрес реле HOST:PORT (--relay; обязателен для punch). \else \brief The relay address HOST:PORT (--relay; required for punch). \endif */
    std::string relay;
    /** \if RUSSIAN \brief Адрес addr-echo HOST:PORT (--addr-echo; обязателен для punch). \else \brief The addr-echo address HOST:PORT (--addr-echo; required for punch). \endif */
    std::string addr_echo;
    /** \if RUSSIAN \brief Число попыток punch (--attempts). \else \brief The number of punch attempts (--attempts). \endif */
    uint32_t attempts = 1;
    /** \if RUSSIAN \brief Окно punch, мс (--window). \else \brief The punch window, ms (--window). \endif */
    uint32_t window_ms = 3000;
    /** \if RUSSIAN \brief Секунды ожидания регистрации пира (--wait). \else \brief Seconds to wait for the peer registration (--wait). \endif */
    uint32_t wait_sec = 10;
    /** \if RUSSIAN \brief Второй эндпоинт addr-echo для классификации NAT (--nat-probe; необязательно). \else \brief The second addr-echo endpoint for the NAT classification (--nat-probe; optional). \endif */
    std::string nat_probe;
    /** \if RUSSIAN \brief Onion-режим: сторона B (принимает; --listen). \else \brief Onion mode: the B side (accepts; --listen). \endif */
    bool onion_listen = false;
    /** \if RUSSIAN \brief Имя пира (позиционный аргумент, onion). \else \brief The peer name (positional argument, onion). \endif */
    std::string onion_name;
    /** \if RUSSIAN \brief Адрес seed-реле DHT HOST:PORT (--dht; onion). \else \brief The seed relay DHT address HOST:PORT (--dht; onion). \endif */
    std::string dht_addr;
    /** \if RUSSIAN \brief node_id seed-реле hex64 (--dht-node; onion). \else \brief The seed relay node_id hex64 (--dht-node; onion). \endif */
    std::string dht_node_id;
    /** \if RUSSIAN \brief Доступный host для анонса в onion-дескрипторе (--advertise; onion; по умолчанию 127.0.0.1). \else \brief The reachable host to advertise in the onion descriptor (--advertise; onion; default 127.0.0.1). \endif */
    std::string advertise_host;
};

// Read one line from stdin byte-by-byte (no std::cin buffering, so the same
// fd can also be used by poll()/read() in the chat loop). Echo is disabled
// when hide is true (password input).
std::string read_line(bool hide)
{
    struct termios old{};
    bool           echo_off = false;
    if (hide && ::tcgetattr(STDIN_FILENO, &old) == 0)
    {
        struct termios nt = old;
        nt.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        if (::tcsetattr(STDIN_FILENO, TCSANOW, &nt) == 0)
            echo_off = true;
    }
    std::string line;
    char        c{};
    while (::read(STDIN_FILENO, &c, 1) == 1 && c != '\n')
    {
        if (c != '\r')
            line += c;
    }
    if (echo_off)
        (void)::tcsetattr(STDIN_FILENO, TCSANOW, &old);
    if (hide)
        std::cout << "\n";
    return line;
}

// Ask for the identity password on the terminal (echo off).
std::string prompt_password()
{
    std::cout << gettext("password: ") << std::flush;
    return read_line(true);
}


// Password for an encrypted identity: --password, or an interactive prompt
// when stdin is a terminal.
std::string require_password(const Options& opt)
{
    if (opt.have_password)
    {
        // Audit L7: --password puts the secret in argv, readable via
        // /proc/<pid>/cmdline (and the shell history) by every local user.
        std::cerr << gettext(
                "warning: --password exposes the password in the process list; prefer "
                "--password-file or the prompt")
                  << "\n";
        return opt.password;
    }
    if (opt.have_password_file)
    {
        // Audit L7: a password file keeps the secret out of argv (mode 600
        // recommended); the first line is the password, trailing CR/space trimmed.
        std::ifstream in(opt.password_file);
        if (!in)
            throw std::runtime_error(
                    i18n::format(gettext("cannot read password file: {0}"), opt.password_file));
        std::string line;
        std::getline(in, line);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
            line.pop_back();
        if (line.empty())
            throw std::runtime_error(gettext("password file is empty"));
        return line;
    }
    if (!isatty(STDIN_FILENO))
        throw std::runtime_error(
                gettext("no password given and stdin is not a terminal; use --password-file"));
    // Audit L8: an empty password is almost certainly a mistaken Enter/EOF on
    // the prompt — reject it instead of saving/loading an identity with an
    // empty password. Re-prompt a few times, then give up.
    for (int attempt = 0; attempt < 3; attempt++)
    {
        std::string pw = prompt_password();
        if (!pw.empty())
            return pw;
        std::cerr << gettext("empty password; try again") << "\n";
    }
    throw std::runtime_error(gettext("no password given"));
}

// Load the identity key, creating and saving it on first use.
crypto::KeyPair load_or_create_identity(Options& opt)
{
    std::error_code ec;
    if (!std::filesystem::exists(opt.identity_path, ec))
    {
        std::cout << gettext("identity not found, creating a new one...") << "\n";
        // KeyPair is move-only: returning a const local would need a copy
        // constructor (deleted) unless NRVO applies, so kp stays non-const
        // and is moved out on return.
        crypto::KeyPair kp = crypto::KeyPair::generate(); // NOLINT(misc-const-correctness)
        if (opt.plaintext)
        {
            std::cout << gettext("WARNING: saving identity UNENCRYPTED (plaintext PEM)") << "\n";
            identity::save_key_plaintext(opt.identity_path, kp);
        }
        else
        {
            identity::save_key_encrypted(opt.identity_path, kp, require_password(opt));
        }
        std::cout << i18n::format(gettext("identity created: {0}"), opt.identity_path) << "\n";
        return kp;
    }
    if (identity::is_encrypted_container(opt.identity_path))
    {
        if (opt.plaintext)
            throw std::runtime_error(
                    gettext("identity is encrypted; provide --password (or delete the file to "
                            "recreate it)"));
        return identity::load_key(opt.identity_path, require_password(opt));
    }
    return identity::load_key(opt.identity_path, "");
}

// Peer trust decision (TOFU). Returns true when the handshake must enforce
// the fingerprint check (expected is filled); false when any peer is accepted
// (--yes or an interactive "yes"). Throws when the peer must be rejected
// (fingerprint mismatch, no trust decision available, or the user said no).
bool trust_decision(const std::vector<uint8_t>& peer_fp, Options& opt, std::vector<uint8_t>& expected)
{
    if (!opt.expect_fp.empty())
    {
        expected.assign(32, 0);
        if (!crypto::parse_fingerprint(opt.expect_fp, expected))
        {
            std::vector<uint8_t> hex = identity::hex_to_fingerprint(opt.expect_fp);
            if (hex.size() != 32)
                throw std::runtime_error(i18n::format(gettext("invalid fingerprint: {0}"), opt.expect_fp));
            expected = std::move(hex);
        }
        if (expected != peer_fp)
            throw std::runtime_error(
                    i18n::format(gettext("peer fingerprint mismatch: expected {0}, got {1}"),
                                 crypto::format_fingerprint(expected),
                                 crypto::format_fingerprint(peer_fp)));
        return true;
    }
    if (opt.yes)
    {
        std::cout << gettext("WARNING: peer fingerprint not verified (--yes)") << "\n";
        return false;
    }
    if (!isatty(STDIN_FILENO))
        throw std::runtime_error(
                gettext("peer fingerprint not verified; use --expect-fp or --yes"));
    std::cout << i18n::format(gettext("peer fingerprint: {0}"), crypto::format_fingerprint(peer_fp))
              << "\n";
    std::cout << gettext("trust this peer? [y/N] ") << std::flush;
    const std::string answer = read_line(false);
    // Accept "yes" in English or Russian (first character).
    if (answer.starts_with('y') || answer.starts_with('Y') || answer.starts_with("д")
        || answer.starts_with("Д"))
        return false; // TOFU: the peer is trusted for this session
    throw std::runtime_error(gettext("aborted by user"));
}

// Receiver thread body: print peer messages until disconnect or a protocol
// error. Sets stop when it leaves the loop.
void recv_loop(const net::TcpConnection& conn,
               protocol::Session&        session,
               std::atomic<bool>&        stop,
               std::mutex&               session_mtx,
               std::mutex&               print_mtx)
{
    for (;;)
    {
        std::vector<uint8_t> wire;
        try
        {
            wire = conn.recv_frame();
        }
        catch (const net::NetError&)
        {
            break; // peer disconnected or socket error
        }
        protocol::MessageType type = protocol::MessageType::kMsgText;
        std::vector<uint8_t>  body;
        try
        {
            const std::lock_guard<std::mutex> lk(session_mtx);
            body = session.open(wire, type);
        }
        catch (const std::exception& e)
        {
            const std::lock_guard<std::mutex> lk(print_mtx);
            std::cout << i18n::format(gettext("peer message error: {0}"), e.what()) << "\n";
            break;
        }
        const std::lock_guard<std::mutex> lk(print_mtx);
        if (type == protocol::MessageType::kMsgText)
            std::cout << i18n::format(gettext("peer: {0}"), sanitize_peer_text(body)) << "\n";
        else
            std::cout << i18n::format(gettext("(unsupported message type {0}, {1} bytes)"),
                                      static_cast<int>(type),
                                      body.size())
                      << "\n";
    }
    if (!stop.exchange(true))
    {
        const std::lock_guard<std::mutex> lk(print_mtx);
        std::cout << gettext("peer disconnected") << "\n";
    }
}

// Main thread body: read stdin lines (poll + read on fd 0, no std::cin
// buffering so the same fd can be used after the trust prompt) and send them.
void send_loop(const net::TcpConnection& conn,
               protocol::Session&        session,
               const std::atomic<bool>&  stop,
               std::mutex&               session_mtx,
               std::mutex&               print_mtx)
{
    std::string line;
    for (;;)
    {
        if (stop.load())
            break;
        struct pollfd pfd{};
        pfd.fd       = STDIN_FILENO;
        pfd.events   = POLLIN;
        const int pr = ::poll(&pfd, 1, 100);
        if (pr < 0)
        {
            if (errno == EINTR)
                continue;
            break;
        }
        if ((pfd.revents & POLLIN) == 0)
        {
            if ((pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0)
                break; // stdin EOF or error
            continue;  // poll timeout: re-check stop
        }
        char          c{};
        const ssize_t n = ::read(STDIN_FILENO, &c, 1);
        if (n <= 0)
            break; // stdin EOF
        if (c != '\n')
        {
            if (c != '\r')
                line += c;
            continue;
        }
        if (line.empty())
            continue;
        try
        {
            const std::lock_guard<std::mutex> lk(session_mtx);
            conn.send_frame(session.seal(
                    protocol::MessageType::kMsgText,
                    0,
                    std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(line.data()), line.size())));
        }
        catch (const std::exception& e)
        {
            const std::lock_guard<std::mutex> lk(print_mtx);
            std::cout << i18n::format(gettext("send failed: {0}"), e.what()) << "\n";
            break;
        }
        line.clear();
    }
}

// Chat loop: receiver thread prints peer messages, main thread sends stdin
// lines. Session::seal/open are not thread-safe, so both directions take
// session_mtx; console output is serialized by print_mtx.
void run_chat(net::TcpConnection& conn, protocol::Session& session)
{
    std::atomic<bool> stop{ false };
    std::mutex        session_mtx;
    std::mutex        print_mtx;

    std::thread recv_thread([&] { recv_loop(conn, session, stop, session_mtx, print_mtx); });
    send_loop(conn, session, stop, session_mtx, print_mtx);

    stop.store(true);
    // Wake the receiver thread blocked in recv(): close() alone does not
    // interrupt a blocking recv() on Linux; shutdown() does.
    if (conn.fd() >= 0)
        ::shutdown(conn.fd(), SHUT_RDWR);
    recv_thread.join();
    conn.close();
}

// Onion chat (ONION.md sec. 13): the same loop as run_chat, but over an
// OnionConnection (message-level send/recv with a poll timeout, not blocking
// frames). The receiver polls recv() so it notices stop promptly; the sender
// reads stdin lines. Session::seal/open are not thread-safe, so both directions
// take session_mtx; console output is serialized by print_mtx.
void recv_loop_onion(onion::OnionConnection& conn,
                     protocol::Session&      session,
                     std::atomic<bool>&      stop,
                     std::mutex&             session_mtx,
                     std::mutex&             print_mtx)
{
    for (;;)
    {
        if (stop.load())
            break;
        std::vector<uint8_t> wire;
        if (!conn.recv(wire, 200))
            continue; // poll timeout: re-check stop
        protocol::MessageType type = protocol::MessageType::kMsgText;
        std::vector<uint8_t>  body;
        try
        {
            const std::lock_guard<std::mutex> lk(session_mtx);
            body = session.open(wire, type);
        }
        catch (const std::exception& e)
        {
            const std::lock_guard<std::mutex> lk(print_mtx);
            std::cout << i18n::format(gettext("peer message error: {0}"), e.what()) << "\n";
            break;
        }
        const std::lock_guard<std::mutex> lk(print_mtx);
        if (type == protocol::MessageType::kMsgText)
            std::cout << i18n::format(gettext("peer: {0}"), sanitize_peer_text(body)) << "\n";
        else
            std::cout << i18n::format(gettext("(unsupported message type {0}, {1} bytes)"),
                                      static_cast<int>(type),
                                      body.size())
                      << "\n";
    }
    stop.store(true); // end the sender too (local EOF or a session error)
}

void send_loop_onion(onion::OnionConnection&  conn,
                     protocol::Session&       session,
                     const std::atomic<bool>& stop,
                     std::mutex&              session_mtx,
                     std::mutex&              print_mtx)
{
    std::string line;
    for (;;)
    {
        if (stop.load())
            break;
        struct pollfd pfd{};
        pfd.fd       = STDIN_FILENO;
        pfd.events   = POLLIN;
        const int pr = ::poll(&pfd, 1, 100);
        if (pr < 0)
        {
            if (errno == EINTR)
                continue;
            break;
        }
        if ((pfd.revents & POLLIN) == 0)
        {
            if ((pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0)
                break; // stdin EOF or error
            continue;  // poll timeout: re-check stop
        }
        char          c{};
        const ssize_t n = ::read(STDIN_FILENO, &c, 1);
        if (n <= 0)
            break; // stdin EOF
        if (c != '\n')
        {
            if (c != '\r')
                line += c;
            continue;
        }
        if (line.empty())
            continue;
        try
        {
            const std::lock_guard<std::mutex> lk(session_mtx);
            conn.send(session.seal(protocol::MessageType::kMsgText,
                                   0,
                                   std::span<const uint8_t>(
                                           reinterpret_cast<const uint8_t*>(line.data()), line.size())));
        }
        catch (const std::exception& e)
        {
            const std::lock_guard<std::mutex> lk(print_mtx);
            std::cout << i18n::format(gettext("send failed: {0}"), e.what()) << "\n";
            break;
        }
        line.clear();
    }
}

void run_chat_onion(onion::OnionConnection& conn, protocol::Session& session)
{
    std::atomic<bool> stop{ false };
    std::mutex        session_mtx;
    std::mutex        print_mtx;

    std::thread recv_thread([&] { recv_loop_onion(conn, session, stop, session_mtx, print_mtx); });
    send_loop_onion(conn, session, stop, session_mtx, print_mtx);

    stop.store(true);
    recv_thread.join();
}

// nodeid mode: print the local DHT node id (hex) derived from the identity
// key, for use in bootstrap configs and the DNS-seed manifest.
int do_nodeid(Options& opt)
{
    const crypto::KeyPair id = load_or_create_identity(opt);
    std::cout << i18n::format(gettext("local identity: {0}"), crypto::format_fingerprint(id.fingerprint()))
              << "\n";
    std::cout << i18n::format(gettext("node_id: {0}"), dht::node_id_from_public_key(id).to_hex()) << "\n";
    return 0;
}

// listen mode: accept one connection, run the handshake, then chat.
int do_listen(Options& opt)
{
    const crypto::KeyPair id = load_or_create_identity(opt);
    std::cout << i18n::format(gettext("local identity: {0}"), crypto::format_fingerprint(id.fingerprint()))
              << "\n";

    net::TcpListener listener = net::TcpListener::listen_on(opt.bind, opt.port);
    std::cout << i18n::format(gettext("listening on port {0}..."), listener.port()) << "\n";
    std::cout << gettext("waiting for connection...") << std::flush;

    net::TcpConnection conn = listener.accept_one();
    listener.close();
    // Bound the handshake: a peer that stalls mid-frame must not hang the
    // process (audit); the session itself then runs without a timeout.
    conn.set_timeouts(kHandshakeTimeoutMs, kHandshakeTimeoutMs);

    protocol::HandshakeInitMsg init;
    if (!protocol::parse_init(conn.recv_frame(), init))
        throw std::runtime_error(gettext("malformed handshake message from peer"));
    conn.set_timeouts(0, 0);
    // Terminate the "waiting for connection..." line, then report the peer.
    std::cout << "\n" << gettext("peer connected") << "\n";

    const std::vector<uint8_t>  peer_fp = protocol::init_peer_fingerprint(init);
    std::vector<uint8_t>        expected;
    const std::vector<uint8_t>* expected_ptr = nullptr;
    if (trust_decision(peer_fp, opt, expected))
        expected_ptr = &expected;

    const crypto::KeyPair      epk = crypto::KeyPair::generate();
    protocol::HandshakeRespMsg resp;
    const protocol::SessionKeys keys = protocol::responder_finish(init, id, epk, resp, expected_ptr);
    conn.send_frame(protocol::serialize_resp(resp));

    protocol::Session session(keys, id.fingerprint(), peer_fp);
    run_chat(conn, session);
    return 0;
}

// connect mode: connect to HOST PORT, run the handshake, then chat.
int do_connect(Options& opt)
{
    const crypto::KeyPair id = load_or_create_identity(opt);
    std::cout << i18n::format(gettext("local identity: {0}"), crypto::format_fingerprint(id.fingerprint()))
              << "\n";

    net::TcpConnection conn = net::TcpConnection::connect_to(opt.host, opt.port);
    // Bound the handshake: a peer that stalls mid-frame must not hang the
    // process (audit); the session itself then runs without a timeout.
    conn.set_timeouts(kHandshakeTimeoutMs, kHandshakeTimeoutMs);

    const crypto::KeyPair            epk  = crypto::KeyPair::generate();
    const protocol::HandshakeInitMsg init = protocol::create_hs_init(id, epk);
    conn.send_frame(protocol::serialize_init(init));

    protocol::HandshakeRespMsg resp;
    if (!protocol::parse_resp(conn.recv_frame(), resp))
        throw std::runtime_error(gettext("malformed handshake message from peer"));
    conn.set_timeouts(0, 0);

    const std::vector<uint8_t>  peer_fp = protocol::resp_peer_fingerprint(resp);
    std::vector<uint8_t>        expected;
    const std::vector<uint8_t>* expected_ptr = nullptr;
    if (trust_decision(peer_fp, opt, expected))
        expected_ptr = &expected;

    const protocol::SessionKeys keys = protocol::initiator_finish(init, resp, id, epk, expected_ptr);
    protocol::Session session(keys, id.fingerprint(), peer_fp);
    run_chat(conn, session);
    return 0;
}

uint16_t parse_port(const std::string& s)
{
    unsigned long v = 0;
    try
    {
        v = std::stoul(s);
    }
    catch (const std::exception&)
    {
        throw std::runtime_error(i18n::format(gettext("invalid port: {0}"), s));
    }
    if (v > 65535)
        throw std::runtime_error(i18n::format(gettext("invalid port: {0}"), s));
    return static_cast<uint16_t>(v);
}

// Split "HOST:PORT" (the last colon; the port must be numeric). IPv6
// literals are not supported (v1).
std::pair<std::string, uint16_t> parse_host_port(const std::string& s, const char* name)
{
    const std::size_t colon = s.rfind(':');
    if (colon == std::string::npos || colon == 0)
        throw std::runtime_error(i18n::format(gettext("invalid {0}: {1} (expected HOST:PORT)"), name, s));
    return { s.substr(0, colon), parse_port(s.substr(colon + 1)) };
}

// The passive side's route resolver (ONION.md sec. 11): discover the caller's
// onion route from its handshake init (the first datagram received) -- ikpub ->
// node_id -> the caller's onion descriptor -> intro point; the chain is the
// single seed-relay hop. Runs on the connection's receive thread.
onion::PeerRouteResolver make_route_resolver(dht::DhtNode* dht_node, const onion::OnionHop& hop, uint64_t now)
{
    return [dht_node, hop, now](std::span<const uint8_t> payload) -> std::optional<onion::OnionPeerRoute>
    {
        protocol::HandshakeInitMsg init;
        if (!protocol::parse_init(payload, init))
            return std::nullopt; // not a handshake init
        const dht::NodeId peer_id = dht::node_id_from_public_key(init.ikpub);
        const auto        peer    = onion::resolve_onion_descriptor(*dht_node, peer_id, now);
        if (!peer)
            return std::nullopt; // the caller published no descriptor
        onion::OnionPeerRoute route;
        route.onion_addr = peer->descriptor.onion_addr;
        route.hops       = { hop };
        return route;
    };
}

// onion mode, side B (--listen): register the name, publish the onion
// descriptor, wait for a caller, run the handshake (responder) and chat.
int do_onion_listen(Options&               opt,
                    const crypto::KeyPair& id,
                    dht::DhtNode&          dht_node,
                    const onion::OnionHop& seed_hop,
                    uint64_t               now,
                    const std::string&     advertise)
{
    dht_node.store(identity::make_name_record(id, opt.onion_name, now));
    std::cout << i18n::format(gettext("name registered: {0}"), opt.onion_name) << "\n";

    // Passive onion connection: discovers the caller from its handshake init.
    onion::OnionConnection conn("0.0.0.0", 0, make_route_resolver(&dht_node, seed_hop, now));

    // Publish our onion descriptor (intro = the connection's socket).
    onion::OnionDescriptor desc;
    desc.onion_addr    = dht::Endpoint{ advertise, conn.local_port() };
    desc.advertised_ip = advertise;
    dht_node.store(onion::make_onion_descriptor_record(id, desc, now));
    std::cout << gettext("waiting for connection...") << std::flush;

    // Wait for the caller's handshake init.
    std::vector<uint8_t> init_bytes;
    if (!conn.recv(init_bytes, 120000))
        throw std::runtime_error(gettext("timed out waiting for the peer"));
    protocol::HandshakeInitMsg init;
    if (!protocol::parse_init(init_bytes, init))
        throw std::runtime_error(gettext("malformed handshake message from peer"));
    std::cout << "\n" << gettext("peer connected") << "\n";

    const std::vector<uint8_t>  peer_fp = protocol::init_peer_fingerprint(init);
    std::vector<uint8_t>        expected;
    const std::vector<uint8_t>* expected_ptr = nullptr;
    if (trust_decision(peer_fp, opt, expected))
        expected_ptr = &expected;

    const crypto::KeyPair      epk = crypto::KeyPair::generate();
    protocol::HandshakeRespMsg resp;
    const protocol::SessionKeys keys = protocol::responder_finish(init, id, epk, resp, expected_ptr);
    conn.send(protocol::serialize_resp(resp));

    protocol::Session session(keys, id.fingerprint(), peer_fp);
    run_chat_onion(conn, session);
    return 0;
}

// onion mode, side A (the name): resolve the peer, publish the onion
// descriptor, run the handshake (initiator) and chat.
int do_onion_connect(Options&               opt,
                     const crypto::KeyPair& id,
                     dht::DhtNode&          dht_node,
                     const onion::OnionHop& seed_hop,
                     uint64_t               now,
                     const std::string&     advertise)
{
    // Resolve the peer by name -> pub -> node_id -> onion descriptor.
    const auto peer_pub = identity::resolve_name(dht_node, opt.onion_name, now);
    if (!peer_pub)
        throw std::runtime_error(i18n::format(gettext("name not found: {0}"), opt.onion_name));
    const dht::NodeId peer_node_id = dht::node_id_from_public_key(*peer_pub);
    const auto peer_desc = onion::lookup_onion_descriptor(dht_node, peer_node_id, *peer_pub, now);
    if (!peer_desc)
        throw std::runtime_error(gettext("the peer published no onion descriptor"));

    // Active onion connection: the chain via the seed relay to the peer's intro.
    onion::OnionConnection conn(
            "0.0.0.0", 0, std::vector<onion::OnionHop>{ seed_hop }, peer_desc->onion_addr);

    // Publish our onion descriptor (the peer discovers us from our init via it,
    // to reply).
    onion::OnionDescriptor desc;
    desc.onion_addr    = dht::Endpoint{ advertise, conn.local_port() };
    desc.advertised_ip = advertise;
    dht_node.store(onion::make_onion_descriptor_record(id, desc, now));

    // Handshake: we initiate.
    const crypto::KeyPair            epk  = crypto::KeyPair::generate();
    const protocol::HandshakeInitMsg init = protocol::create_hs_init(id, epk);
    conn.send(protocol::serialize_init(init));

    std::vector<uint8_t> resp_bytes;
    if (!conn.recv(resp_bytes, 120000))
        throw std::runtime_error(gettext("timed out waiting for the peer"));
    protocol::HandshakeRespMsg resp;
    if (!protocol::parse_resp(resp_bytes, resp))
        throw std::runtime_error(gettext("malformed handshake message from peer"));

    const std::vector<uint8_t>  peer_fp = protocol::resp_peer_fingerprint(resp);
    std::vector<uint8_t>        expected;
    const std::vector<uint8_t>* expected_ptr = nullptr;
    if (trust_decision(peer_fp, opt, expected))
        expected_ptr = &expected;

    const protocol::SessionKeys keys = protocol::initiator_finish(init, resp, id, epk, expected_ptr);
    protocol::Session session(keys, id.fingerprint(), peer_fp);
    run_chat_onion(conn, session);
    return 0;
}

// onion mode: chat with a peer by name over onion (ONION.md sec. 11-13). Both
// sides are symmetric p2p nodes; --listen makes this side B (accepts), otherwise
// A (initiates by the peer name). The seed relay (--dht/--dht-node) is the DHT
// contact and the single onion chain hop.
int do_onion(Options& opt)
{
    // The transport owns the identity and signs every DHT request with it (PoP).
    net::TcpTransport      transport(load_or_create_identity(opt));
    const crypto::KeyPair& id          = transport.identity();
    const dht::NodeId      own_node_id = dht::node_id_from_public_key(id);
    std::cout << i18n::format(gettext("local identity: {0}"), crypto::format_fingerprint(id.fingerprint()))
              << "\n";

    const auto [seed_host, seed_port] = parse_host_port(opt.dht_addr, "--dht");
    dht::NodeId seed_node_id;
    if (!dht::NodeId::from_hex(opt.dht_node_id, seed_node_id))
        throw std::runtime_error(gettext("invalid --dht-node (expected 64 hex characters)"));

    // Join the DHT through the seed relay.
    dht::DhtNode dht_node(own_node_id, transport, dht::DhtNode::kDefaultK, nullptr, dht::Endpoint{});
    dht_node.join({ dht::NodeContact{ seed_node_id, dht::Endpoint{ seed_host, seed_port } } });
    std::cout << i18n::format(gettext("joined DHT via seed {0}:{1}"), seed_host, seed_port) << "\n";

    const uint64_t    now       = now_ms();
    const std::string advertise = opt.advertise_host.empty() ? "127.0.0.1" : opt.advertise_host;

    // The seed relay's onion hop: its onion descriptor (published by relayd).
    const auto seed_route = onion::resolve_onion_descriptor(dht_node, seed_node_id, now);
    if (!seed_route)
        throw std::runtime_error(
                gettext("the seed relay published no onion descriptor (enable onion and "
                        "advertise_host in relayd)"));
    const onion::OnionHop seed_hop{
        seed_node_id, seed_route->pub, seed_route->descriptor.onion_addr, seed_route->descriptor.advertised_ip
    };

    if (opt.onion_listen)
        return do_onion_listen(opt, id, dht_node, seed_hop, now, advertise);
    return do_onion_connect(opt, id, dht_node, seed_hop, now, advertise);
}

// Parse an option value as a number in [lo, hi].
uint32_t parse_bounded(const std::string& s, uint32_t lo, uint32_t hi, const char* name)
{
    unsigned long v = 0;
    try
    {
        v = std::stoul(s);
    }
    catch (const std::exception&)
    {
        throw std::runtime_error(i18n::format(gettext("invalid {0}: {1}"), name, s));
    }
    if (v < lo || v > hi)
        throw std::runtime_error(i18n::format(gettext("invalid {0}: {1}"), name, s));
    return static_cast<uint32_t>(v);
}

// The textual form of a raw address (family 4/6 + up to 16 bytes); empty on
// a failure.
std::string addr_to_host(uint8_t family, const std::array<uint8_t, 16>& bytes)
{
    std::array<char, INET6_ADDRSTRLEN> buf{};
    if (family == 4 && ::inet_ntop(AF_INET, bytes.data(), buf.data(), buf.size()) != nullptr)
        return buf.data();
    if (family == 6 && ::inet_ntop(AF_INET6, bytes.data(), buf.data(), buf.size()) != nullptr)
        return buf.data();
    return {};
}

// The PunchState name for an output line (a technical token, not translated).
const char* punch_state_name(net::PunchState s)
{
    switch (s)
    {
        case net::PunchState::NotStarted: return "not started";
        case net::PunchState::Pending: return "pending";
        case net::PunchState::Punched: return "punched";
        case net::PunchState::Failed: return "failed";
    }
    return "?";
}

// A random jitter in ms (0..500): two sides running in lockstep can repeat
// the same miss alignment attempt after attempt; the jitter decorrelates
// their cycles (the settle delay and the inter-attempt pause).
uint32_t jitter_ms()
{
    static std::mt19937 rng{ std::random_device{}() };
    return std::uniform_int_distribution<uint32_t>(0, 500)(rng);
}

// The NatMapping name for an output line (a technical token, not translated).
const char* nat_name(net::NatMapping m)
{
    switch (m)
    {
        case net::NatMapping::Unknown: return "unknown";
        case net::NatMapping::Cone: return "cone";
        case net::NatMapping::Symmetric: return "symmetric";
    }
    return "unknown";
}

// Classify the NAT through a second addr-echo endpoint on the punching
// socket: the endpoint must speak addr-echo (e.g. a second relayd instance
// on the seed host). A dead or empty endpoint degrades to Unknown — a
// diagnostic must never fail the attempt.
net::NatMapping nat_probe(const net::UdpSocket&    sock,
                          const std::string&       probe_host,
                          uint16_t                 probe_port,
                          const net::ObservedAddr& first)
{
    if (probe_host.empty())
        return net::NatMapping::Unknown;
    net::ObservedAddr second;
    try
    {
        static_cast<void>(net::query_observed_addr_on(sock, probe_host, probe_port, 3000, second));
    }
    catch (const std::exception&) // NOLINT(bugprone-empty-catch)
    {
    }
    return net::classify_mapping(first, second);
}

/**
 * \if RUSSIAN
 * \brief Проверить режим и его позиционные аргументы; заполнить Options.
 *        Неизвестный режим или неверное число аргументов — ошибка.
 * \else
 * \brief Validate the mode and its positional arguments; fill the Options.
 *        An unknown mode or a wrong argument count is an error.
 * \endif
 */
void validate_mode(const std::vector<std::string>& pos, Options& o)
{
    if (pos.empty())
        throw std::runtime_error(gettext(
                "missing mode: expected 'listen', 'connect', 'nodeid', 'punch' or 'onion'"));

    const std::string& mode = pos[0];
    if (mode == "listen")
    {
        if (pos.size() != 1)
            throw std::runtime_error(gettext("listen takes no positional arguments"));
    }
    else if (mode == "nodeid")
    {
        if (pos.size() != 1)
            throw std::runtime_error(gettext("nodeid takes no positional arguments"));
    }
    else if (mode == "connect")
    {
        if (pos.size() != 3)
            throw std::runtime_error(gettext("connect requires HOST and PORT"));
        o.host = pos[1];
        o.port = parse_port(pos[2]);
    }
    else if (mode == "punch")
    {
        if (pos.size() != 2)
            throw std::runtime_error(gettext("punch requires the peer fingerprint"));
        o.peer_fp = pos[1];
        if (o.relay.empty() || o.addr_echo.empty())
            throw std::runtime_error(
                    gettext("punch requires --relay HOST:PORT and --addr-echo HOST:PORT"));
    }
    else if (mode == "onion")
    {
        if (pos.size() != 2)
            throw std::runtime_error(gettext("onion requires the peer name"));
        o.onion_name = pos[1];
        if (o.dht_addr.empty() || o.dht_node_id.empty())
            throw std::runtime_error(
                    gettext("onion requires --dht HOST:PORT and --dht-node NODE_ID"));
    }
    else
    {
        throw std::runtime_error(i18n::format(gettext("unknown mode: {0}"), mode));
    }
    o.mode = mode;
}

Options parse_args(const std::vector<std::string>& args)
{
    Options                  o;
    std::vector<std::string> pos;
    for (size_t i = 0; i < args.size(); i++)
    {
        const std::string& a     = args[i];
        const auto         value = [&](const char* opt_name) -> std::string
        {
            if (i + 1 >= args.size())
                throw std::runtime_error(i18n::format(gettext("option {0} requires a value"), opt_name));
            return args[++i];
        };
        if (a == "--identity")
        {
            o.identity_path = value("--identity");
        }
        else if (a == "--port")
        {
            o.port = parse_port(value("--port"));
        }
        else if (a == "--bind")
        {
            o.bind = value("--bind");
        }
        else if (a == "--password")
        {
            o.password      = value("--password");
            o.have_password = true;
        }
        else if (a == "--password-file")
        {
            o.password_file      = value("--password-file");
            o.have_password_file = true;
        }
        else if (a == "--plaintext")
        {
            o.plaintext = true;
        }
        else if (a == "--expect-fp")
        {
            o.expect_fp = value("--expect-fp");
        }
        else if (a == "--yes")
        {
            o.yes = true;
        }
        else if (a == "--relay")
        {
            o.relay = value("--relay");
        }
        else if (a == "--addr-echo")
        {
            o.addr_echo = value("--addr-echo");
        }
        else if (a == "--attempts")
        {
            o.attempts = parse_bounded(value("--attempts"), 1, 1000, "--attempts");
        }
        else if (a == "--window")
        {
            o.window_ms = parse_bounded(value("--window"), 200, 60000, "--window");
        }
        else if (a == "--wait")
        {
            o.wait_sec = parse_bounded(value("--wait"), 1, 300, "--wait");
        }
        else if (a == "--nat-probe")
        {
            o.nat_probe = value("--nat-probe");
        }
        else if (a == "--listen")
        {
            o.onion_listen = true;
        }
        else if (a == "--dht")
        {
            o.dht_addr = value("--dht");
        }
        else if (a == "--dht-node")
        {
            o.dht_node_id = value("--dht-node");
        }
        else if (a == "--advertise")
        {
            o.advertise_host = value("--advertise");
        }
        else
        {
            pos.push_back(a);
        }
    }

    validate_mode(pos, o);
    return o;
}

/**
 * \if RUSSIAN
 * \brief Одна попытка hole punching (PLAN §5.2): до трёх раундов — каждый
 *        это новый UDP-сокет, addr-echo, регистрация, пауза, поиск пира,
 *        punch-окно и обмен сообщением. Раунд повторяется, если окно истекло
 *        или сообщение не дошло: регистрация собеседника может отставать от
 *        нашего поиска (его предыдущий сокет уже закрыт, а в реестре ещё
 *        лежит его старый адрес). Жёсткие сбои (addr-echo, реле, собеседник
 *        не зарегистрировался) — исключение сразу. Возвращает описание
 *        адреса собеседника; бросает runtime_error с причиной сбоя.
 *        Опционально (непустой `probe_host` — --nat-probe) классифицирует
 *        NAT через второй эндпоинт addr-echo тем же сокетом: вердикт
 *        записывается в `nat`.
 * \else
 * \brief One hole-punching attempt (PLAN §5.2): up to three rounds — each
 *        is a fresh UDP socket, addr-echo, registration, settle, peer
 *        lookup, punch window and message exchange. A round is repeated
 *        when the window expires or the message does not arrive: the peer's
 *        registration can lag our lookup (its previous socket is already
 *        closed while the registry still holds its old address). Hard
 *        failures (addr-echo, relay, the peer never registered) throw
 *        immediately. Returns the peer address description; throws
 *        runtime_error with the failure reason. Optionally (a non-empty
 *        `probe_host` — --nat-probe) classifies the NAT through a second
 *        addr-echo endpoint on the same socket: the verdict is written to
 *        `nat`.
 * \endif
 */
std::string punch_attempt(net::RendezvousClient&         client,
                          const std::array<uint8_t, 32>& own_fp,
                          const std::array<uint8_t, 32>& peer_fp,
                          const std::string&             echo_host,
                          uint16_t                       echo_port,
                          uint32_t                       window_ms,
                          uint32_t                       wait_sec,
                          const std::string&             probe_host,
                          uint16_t                       probe_port,
                          net::NatMapping&               nat)
{
    // Rounds of (fresh socket -> register -> lookup -> punch): two sides
    // running in phase can both look up while the other's fresh registration
    // has not landed yet, punching towards the previous (closed) socket —
    // the round then retries with a fresh registration.
    constexpr uint32_t kPunchRounds = 3;
    // Settle delay after our registration, before the lookup: lets an
    // in-phase peer register its fresh address first.
    constexpr uint32_t kSettleMs = 1000;

    std::string last_reason;
    for (uint32_t round = 1; round <= kPunchRounds; round++)
    {
        // A fresh socket per round: a new NAT mapping and a new registration;
        // the destructor stops the connection.
        net::ReliableUdpConnection conn("0.0.0.0", 0);

        // 1. The observed UDP address through the punching socket: the NAT
        //    mapping this exact socket gets is what the peer must punch
        //    towards.
        net::ObservedAddr observed;
        if (!net::query_observed_addr_on(conn.socket(), echo_host, echo_port, 3000, observed))
            throw std::runtime_error(
                    i18n::format(gettext("addr-echo query failed ({0}:{1})"), echo_host, echo_port));

        // Optional NAT classification through the same socket (diagnostic).
        nat = nat_probe(conn.socket(), probe_host, probe_port, observed);

        // 2. Register the fingerprint + the observed address with the relay.
        std::string obs_host;
        uint16_t    obs_port = 0;
        if (!client.register_peer(own_fp, &observed, obs_host, obs_port, 5000))
            throw std::runtime_error(gettext("relay registration failed"));

        // 3. Settle (+ jitter), then wait for the peer's registration (both
        //    sides race).
        std::this_thread::sleep_for(std::chrono::milliseconds(kSettleMs + jitter_ms()));
        net::RendezvousInfo info;
        uint32_t            waited_ms = 0;
        while (waited_ms < wait_sec * 1000)
        {
            const std::optional<net::RendezvousInfo> got = client.request_addr(peer_fp, 1000);
            if (got.has_value() && got->found)
            {
                info = *got;
                break;
            }
            waited_ms += 1000;
        }
        if (!info.found)
            throw std::runtime_error(
                    i18n::format(gettext("the peer did not register within {0} s"), wait_sec));
        if (!info.has_udp)
            throw std::runtime_error(gettext("the peer has no UDP address registered"));
        const std::string peer_host = addr_to_host(info.udp_family, info.udp_addr);
        if (peer_host.empty())
            throw std::runtime_error(gettext("the peer address did not parse"));
        const std::string peer_desc = peer_host + ":" + std::to_string(info.udp_port);

        // 4. Punch: the window thread sends punch datagrams to the peer's
        //    observed address and answers the peer's (the fingerprint filter
        //    is the PunchOptions pair).
        net::PunchOptions po;
        po.own_fp    = own_fp;
        po.peer_fp   = peer_fp;
        po.window_ms = window_ms;
        conn.connect(peer_host, info.udp_port, &po);
        const net::PunchState st = conn.wait_punched(window_ms + 2000);

        // 5. Exchange a message over the punched channel.
        std::string exchange_error;
        if (st == net::PunchState::Punched)
        {
            const std::vector<uint8_t> hello{ 'p', '3', '3', 'r', '0', 'x' };
            conn.send(hello);
            std::vector<uint8_t> got;
            if (!conn.recv(got, 5000))
                exchange_error = gettext("no message from the peer");
        }
        if (st == net::PunchState::Punched && exchange_error.empty())
            return peer_desc;

        // The round failed (the window expired, or the message did not
        // arrive): retry with a fresh registration.
        last_reason = (st == net::PunchState::Punched) ? exchange_error : punch_state_name(st);
    }
    throw std::runtime_error(
            i18n::format(gettext("punch failed after {0} rounds: {1}"), kPunchRounds, last_reason));
}

// punch mode: hole punching through a rendezvous relay and an addr-echo
// service (PLAN §5.2, steps A-B). Both sides run this command with each
// other's fingerprint; --attempts repeats the cycle and reports the success
// rate (the phase-2 acceptance statistic).
int do_punch(Options& opt)
{
    const crypto::KeyPair id = load_or_create_identity(opt);
    std::cout << i18n::format(gettext("local identity: {0}"), crypto::format_fingerprint(id.fingerprint()))
              << "\n";

    std::array<uint8_t, 32> own_fp{};
    {
        const std::vector<uint8_t> fp = id.fingerprint();
        if (fp.size() != own_fp.size())
            throw std::runtime_error(gettext("identity fingerprint has an unexpected size"));
        std::copy(fp.begin(), fp.end(), own_fp.begin());
    }
    std::array<uint8_t, 32> peer_fp{};
    if (!crypto::parse_fingerprint(opt.peer_fp, peer_fp))
    {
        const std::vector<uint8_t> hex = identity::hex_to_fingerprint(opt.peer_fp);
        if (hex.size() != peer_fp.size())
            throw std::runtime_error(i18n::format(gettext("invalid fingerprint: {0}"), opt.peer_fp));
        std::copy(hex.begin(), hex.end(), peer_fp.begin());
    }

    const auto [relay_host, relay_port] = parse_host_port(opt.relay, "--relay");
    const auto [echo_host, echo_port]   = parse_host_port(opt.addr_echo, "--addr-echo");
    std::string probe_host;
    uint16_t    probe_port = 0;
    if (!opt.nat_probe.empty())
    {
        const auto probe = parse_host_port(opt.nat_probe, "--nat-probe");
        probe_host       = probe.first;
        probe_port       = probe.second;
    }
    std::cout << i18n::format(
            gettext("relay: {0}:{1}, addr-echo: {2}:{3}"), relay_host, relay_port, echo_host, echo_port)
              << "\n";
    std::cout << i18n::format(gettext("peer fingerprint: {0}"), crypto::format_fingerprint(peer_fp))
              << "\n";

    // One relay client for the whole run; every attempt re-registers the
    // fresh observed address (the relay keys on the fingerprint). The
    // constructor connects synchronously (NetError on failure).
    net::RendezvousClient client(relay_host, relay_port);

    uint32_t succeeded = 0;
    for (uint32_t attempt = 1; attempt <= opt.attempts; attempt++)
    {
        std::string     failure;
        std::string     peer_desc;
        net::NatMapping nat = net::NatMapping::Unknown;
        try
        {
            peer_desc = punch_attempt(
                    client, own_fp, peer_fp, echo_host, echo_port, opt.window_ms, opt.wait_sec, probe_host, probe_port, nat);
        }
        catch (const std::exception& e)
        {
            failure = e.what();
        }
        if (failure.empty())
        {
            ++succeeded;
            std::cout << i18n::format(gettext("attempt {0}: OK, message exchanged with {1}"), attempt, peer_desc)
                      << "\n";
        }
        else
        {
            std::cout << i18n::format(gettext("attempt {0}: failed - {1}"), attempt, failure) << "\n";
            // The NAT verdict explains the failure: "symmetric" means a
            // direct punch was never going to work (relay fallback, PLAN §5.6).
            if (!probe_host.empty())
                std::cout << i18n::format(gettext("NAT: {0}"), nat_name(nat)) << "\n";
        }
        if (attempt < opt.attempts)
            // Pause (+ jitter): decorrelates the two sides' attempt cycles.
            std::this_thread::sleep_for(std::chrono::milliseconds(1000 + jitter_ms()));
    }

    std::cout << i18n::format(gettext("summary: {0}/{1} attempts succeeded ({2}%)"),
                              succeeded,
                              opt.attempts,
                              succeeded * 100 / opt.attempts)
              << "\n";
    return succeeded > 0 ? 0 : 1;
}

// Print the usage text. The literal must sit inside gettext() so that
// xgettext extracts it (a bare variable literal is not extracted).
void print_usage()
{
    std::cout << gettext(
            "Usage:\n"
            "  p33r0x-ctl listen [options]\n"
            "  p33r0x-ctl connect [options] HOST PORT\n"
            "  p33r0x-ctl nodeid [options]\n"
            "  p33r0x-ctl punch [options] PEER_FINGERPRINT\n"
            "  p33r0x-ctl onion [--listen] NAME [options]   onion chat with a peer by name\n"
            "  p33r0x-ctl --version\n"
            "  p33r0x-ctl --help\n"
            "\n"
            "Options:\n"
            "  --identity FILE     identity file (default: ./p33r0x-identity.pem)\n"
            "  --port N            listen port, 0 = ephemeral (default: 0)\n"
            "  --bind HOST         listen address (default: 0.0.0.0)\n"
            "  --password PW       identity password (INSECURE: visible in the process list; "
            "prefer --password-file)\n"
            "  --password-file F   read the identity password from file F (first line; mode 600)\n"
            "  --plaintext         use or save the identity as plaintext PEM (dev only)\n"
            "  --expect-fp FP      expected peer fingerprint (display format or hex)\n"
            "  --yes               accept any peer fingerprint without checking\n"
            "  --relay HOST:PORT   rendezvous relay (required for punch)\n"
            "  --addr-echo HOST:PORT  addr-echo server (required for punch)\n"
            "  --attempts N        punch attempts, 1..1000 (default: 1)\n"
            "  --window MS         punch window in ms, 200..60000 (default: 3000)\n"
            "  --wait SEC          seconds to wait for the peer registration, 1..300 (default: "
            "10)\n"
            "  --nat-probe HOST:PORT  second addr-echo endpoint: classify the NAT\n"
            "                        (cone/symmetric); printed after failures\n"
            "  --listen            onion mode: this side accepts (B); otherwise it initiates by\n"
            "                        the peer name (A)\n"
            "  --dht HOST:PORT     seed relay DHT address (required for onion)\n"
            "  --dht-node NODE_ID  seed relay node_id, 64 hex chars (required for onion)\n"
            "  --advertise HOST    reachable host to advertise in the onion descriptor\n"
            "                        (default: 127.0.0.1)\n"
            "  --catalog-dir DIR   locale catalog directory (development runs)\n")
              << "\n";
}

} // namespace

int main(int argc, char** argv)
{
    std::vector<std::string> args(argv + 1, argv + argc);

    // --catalog-dir is extracted first: it selects the locale catalogs for
    // the whole run (development builds keep the .mo files in the build tree).
    std::string              catalog_dir;
    std::vector<std::string> rest;
    for (size_t i = 0; i < args.size(); i++)
    {
        if (args[i] == "--catalog-dir" && i + 1 < args.size())
        {
            catalog_dir = args[++i];
        }
        else
        {
            rest.push_back(args[i]);
        }
    }
    p33r0x::i18n::init(catalog_dir);

    for (const std::string& a : rest)
    {
        if (a == "--version" || a == "-V")
        {
            std::cout << i18n::format(gettext("p33r0x-ctl {0}"), version_string()) << "\n";
            return 0;
        }
        if (a == "--help" || a == "-h")
        {
            print_usage();
            return 0;
        }
    }
    if (rest.empty())
    {
        print_usage();
        return 1;
    }

    // The build identity first: which version this is, without --version.
    std::cout << i18n::format(gettext("p33r0x-ctl {0}"), version_string()) << "\n";

    try
    {
        Options opt = parse_args(rest);
        if (opt.mode == "listen")
            return do_listen(opt);
        if (opt.mode == "nodeid")
            return do_nodeid(opt);
        if (opt.mode == "punch")
            return do_punch(opt);
        if (opt.mode == "onion")
            return do_onion(opt);
        return do_connect(opt);
    }
    catch (const std::exception& e)
    {
        std::cerr << i18n::format(gettext("error: {0}"), e.what()) << "\n";
        return 1;
    }
}