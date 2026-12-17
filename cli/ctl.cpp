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
//
// Identity: an encrypted keystore container (password via --password or an
// interactive prompt) or a plaintext PEM (--plaintext, dev only). Created on
// first use. Handshake v1 (mutual signatures + ECDH + HKDF-Streebog) with a
// peer fingerprint check (TOFU prompt / --expect-fp / --yes), then a terminal
// text chat over the encrypted session until either side disconnects.
//
// All user-facing strings go through gettext()/i18n::format() (see
// docs/I18N.en.md); msgids are English, translations in po/<lang>.po.

#include "crypto/gost.h"
#include "dht/node_id.h"
#include "i18n.h"
#include "identity/contacts.h"
#include "identity/keystore.h"
#include "net/tcp.h"
#include "protocol/handshake.h"
#include "protocol/session.h"

#include <poll.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace crypto   = p33r0x::crypto;
namespace dht      = p33r0x::dht;
namespace identity = p33r0x::identity;
namespace i18n     = p33r0x::i18n;
namespace net      = p33r0x::net;
namespace protocol = p33r0x::protocol;

#ifndef P33R0X_VERSION
#    define P33R0X_VERSION "0.0.0" // NOLINT(cppcoreguidelines-macro-usage)
#endif

namespace
{

// Default identity file (relative to the working directory).
constexpr const char* kDefaultIdentity = "p33r0x-identity.pem";

// Magic of the encrypted keystore container (see core/identity/keystore.h).
// Hard-coded here to detect the format without adding a core API.
constexpr const char* kContainerMagic   = "P33R0XKEY";
constexpr uint8_t     kContainerVersion = 0x01;

/**
 * \if RUSSIAN
 * \brief Параметры командной строки.
 * \else
 * \brief Command-line options.
 * \endif
 */
struct Options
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
    /** \if RUSSIAN \brief Открытый PEM без шифрования. \else \brief Plaintext PEM without encryption. \endif */
    bool plaintext = false;
    /** \if RUSSIAN \brief Ожидаемый отпечаток пира (--expect-fp). \else \brief Expected peer fingerprint (--expect-fp). \endif */
    std::string expect_fp;
    /** \if RUSSIAN \brief Принять любого пира без проверки (--yes). \else \brief Accept any peer without a check (--yes). \endif */
    bool yes = false;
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

// True when the file starts with the encrypted keystore container magic
// (see core/identity/keystore.h); a plaintext PEM does not match.
bool is_encrypted_container(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    if (!f)
        return false;
    std::array<char, 10> magic{};
    f.read(magic.data(), static_cast<std::streamsize>(magic.size()));
    return f.gcount() == static_cast<std::streamsize>(magic.size())
           && std::memcmp(magic.data(), kContainerMagic, std::strlen(kContainerMagic)) == 0
           && static_cast<uint8_t>(magic[9]) == kContainerVersion;
}

// Password for an encrypted identity: --password, or an interactive prompt
// when stdin is a terminal.
std::string require_password(const Options& opt)
{
    if (opt.have_password)
        return opt.password;
    if (!isatty(STDIN_FILENO))
        throw std::runtime_error(
                gettext("no password given and stdin is not a terminal; use --password"));
    return prompt_password();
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
    if (is_encrypted_container(opt.identity_path))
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
            std::cout << i18n::format(gettext("peer: {0}"), std::string(body.begin(), body.end())) << "\n";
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

    protocol::HandshakeInitMsg init;
    if (!protocol::parse_init(conn.recv_frame(), init))
        throw std::runtime_error(gettext("malformed handshake message from peer"));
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

    const crypto::KeyPair            epk  = crypto::KeyPair::generate();
    const protocol::HandshakeInitMsg init = protocol::create_hs_init(id, epk);
    conn.send_frame(protocol::serialize_init(init));

    protocol::HandshakeRespMsg resp;
    if (!protocol::parse_resp(conn.recv_frame(), resp))
        throw std::runtime_error(gettext("malformed handshake message from peer"));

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
        else
        {
            pos.push_back(a);
        }
    }

    if (pos.empty())
        throw std::runtime_error(gettext("missing mode: expected 'listen', 'connect' or 'nodeid'"));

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
    else
    {
        throw std::runtime_error(i18n::format(gettext("unknown mode: {0}"), mode));
    }
    o.mode = mode;
    return o;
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
            "  p33r0x-ctl --version\n"
            "  p33r0x-ctl --help\n"
            "\n"
            "Options:\n"
            "  --identity FILE     identity file (default: ./p33r0x-identity.pem)\n"
            "  --port N            listen port, 0 = ephemeral (default: 0)\n"
            "  --bind HOST         listen address (default: 0.0.0.0)\n"
            "  --password PW       identity password (prompted interactively if omitted)\n"
            "  --plaintext         use or save the identity as plaintext PEM (dev only)\n"
            "  --expect-fp FP      expected peer fingerprint (display format or hex)\n"
            "  --yes               accept any peer fingerprint without checking\n"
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
            std::cout << i18n::format(gettext("p33r0x-ctl {0}"), P33R0X_VERSION) << "\n";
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

    try
    {
        Options opt = parse_args(rest);
        if (opt.mode == "listen")
            return do_listen(opt);
        if (opt.mode == "nodeid")
            return do_nodeid(opt);
        return do_connect(opt);
    }
    catch (const std::exception& e)
    {
        std::cerr << i18n::format(gettext("error: {0}"), e.what()) << "\n";
        return 1;
    }
}