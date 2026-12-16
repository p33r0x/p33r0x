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

// p33r0x-relayd — the p33r0x rendezvous relay daemon (PLAN §5.2, step B).
//
// Runs a RendezvousServer: peers keep persistent connections, register with
// their identity fingerprint (+ an optional observed UDP address), and
// exchange observed addresses on request (the second address-exchange
// channel after the DHT). The relay does not authenticate peers and does
// not forward packets (that is phase 3, onion §5.4); an answer's address is
// only a hint for hole punching — authenticity comes from the handshake.
//
// Usage:
//   p33r0x-relayd [--bind HOST] [--port N] [--max-connections N]
//
// Runtime log lines (stdout) are plain English operational telemetry; the
// CLI surface (usage/version/errors) goes through gettext() (docs/I18N.md).

#include "i18n.h"
#include "net/rendezvous.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace net  = p33r0x::net;
namespace i18n = p33r0x::i18n;

#ifndef P33R0X_VERSION
#    define P33R0X_VERSION "0.0.0" // NOLINT(cppcoreguidelines-macro-usage)
#endif

namespace
{

// Default listen port of the rendezvous relay.
constexpr uint16_t kDefaultRelayPort = 4202;

// Default concurrent-connection cap (policy, PLAN §5.3).
constexpr std::size_t kDefaultMaxConnections = 64;

// Poll interval of the shutdown wait loop, ms.
constexpr int kShutdownPollMs = 200;

// Set by the signal handlers: the main loop stops the server gracefully.
// A mutable global is inherent to the signal-handler pattern.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
std::atomic<bool> g_stop{ false };

void handle_signal([[maybe_unused]] int signo)
{ g_stop.store(true); }

/**
 * \if RUSSIAN
 * \brief Параметры командной строки.
 * \else
 * \brief Command-line options.
 * \endif
 */
struct Options
{
    /**
     * \if RUSSIAN
     * \brief Адрес для прослушивания (пусто — все интерфейсы).
     * \else
     * \brief The listen address (empty — all interfaces).
     * \endif
     */
    std::string bind = "0.0.0.0";
    /**
     * \if RUSSIAN
     * \brief Порт прослушивания (0 — эфемерный).
     * \else
     * \brief The listen port (0 — ephemeral).
     * \endif
     */
    uint16_t port = kDefaultRelayPort;
    /**
     * \if RUSSIAN
     * \brief Максимум одновременных соединений.
     * \else
     * \brief The maximum number of concurrent connections.
     * \endif
     */
    std::size_t max_connections = kDefaultMaxConnections;
};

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
    for (std::size_t i = 0; i < args.size(); i++)
    {
        const std::string& a     = args[i];
        const auto         value = [&](const char* opt_name) -> std::string
        {
            if (i + 1 >= args.size())
                throw std::runtime_error(i18n::format(gettext("option {0} requires a value"), opt_name));
            return args[++i];
        };
        if (a == "--bind")
        {
            o.bind = value("--bind");
        }
        else if (a == "--port")
        {
            o.port = parse_port(value("--port"));
        }
        else if (a == "--max-connections")
        {
            const std::string v = value("--max-connections");
            unsigned long     n = 0;
            try
            {
                n = std::stoul(v);
            }
            catch (const std::exception&)
            {
                throw std::runtime_error(i18n::format(gettext("invalid number: {0}"), v));
            }
            if (n == 0 || n > 1000000)
                throw std::runtime_error(i18n::format(gettext("invalid number: {0}"), v));
            o.max_connections = static_cast<std::size_t>(n);
        }
        else
        {
            pos.push_back(a);
        }
    }
    if (!pos.empty())
        throw std::runtime_error(gettext("relayd takes no positional arguments"));
    return o;
}

// Print the usage text. The literal must sit inside gettext() so that
// xgettext extracts it (a bare variable literal is not extracted).
void print_usage()
{
    std::cout << gettext(
            "Usage:\n"
            "  p33r0x-relayd [options]\n"
            "  p33r0x-relayd --version\n"
            "  p33r0x-relayd --help\n"
            "\n"
            "Options:\n"
            "  --bind HOST            listen address (default: 0.0.0.0)\n"
            "  --port N               listen port, 0 = ephemeral (default: 4202)\n"
            "  --max-connections N    concurrent connection cap (default: 64)\n"
            "  --catalog-dir DIR      locale catalog directory (development runs)\n")
              << "\n";
}

} // namespace

int main(int argc, char** argv)
{
    std::vector<std::string> args(argv + 1, argv + argc);

    // --catalog-dir is extracted first: it selects the locale catalogs for
    // the whole run (development builds keep the .mo files in the build
    // tree).
    std::string              catalog_dir;
    std::vector<std::string> rest;
    for (std::size_t i = 0; i < args.size(); i++)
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
            std::cout << i18n::format(gettext("p33r0x-relayd {0}"), P33R0X_VERSION) << "\n";
            return 0;
        }
        if (a == "--help" || a == "-h")
        {
            print_usage();
            return 0;
        }
    }

    try
    {
        const Options                opt = parse_args(rest);
        net::RendezvousServerOptions sopts;
        sopts.max_connections = opt.max_connections;
        net::RendezvousServer server(opt.bind, opt.port, sopts);
        // Operational telemetry: plain English (not a user-facing UI string).
        std::cout << "p33r0x-relayd " << P33R0X_VERSION << " listening on "
                  << (opt.bind.empty() ? "0.0.0.0" : opt.bind) << ":" << server.port() << "\n";
        static_cast<void>(std::signal(SIGINT, handle_signal));
        static_cast<void>(std::signal(SIGTERM, handle_signal));
        while (!g_stop.load())
            std::this_thread::sleep_for(std::chrono::milliseconds(kShutdownPollMs));
        server.stop();
        std::cout << "stopped\n";
        return 0;
    }
    catch (const std::exception& e)
    {
        std::cerr << i18n::format(gettext("error: {0}"), e.what()) << "\n";
        return 1;
    }
}