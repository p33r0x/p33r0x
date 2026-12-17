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
// Configuration: a YAML file (default /etc/p33r0x/relayd.yaml; the built-in
// defaults are used when the file is missing). A missing explicit --config
// PATH is an error. See config/relayd.yaml.
//
// Usage:
//   p33r0x-relayd [--config PATH]
//
// Runtime log lines (stdout) are plain English operational telemetry; the
// CLI surface (usage/version/errors) goes through gettext() (docs/I18N.en.md).

#include "i18n.h"
#include "net/rendezvous.h"

#include <yaml-cpp/yaml.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <filesystem>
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

// The sysconfdir baked in at build time (the default config location).
#ifndef P33R0X_SYSCONFDIR
#    define P33R0X_SYSCONFDIR "/etc" // NOLINT(cppcoreguidelines-macro-usage)
#endif

namespace
{

// Default listen host / port of the rendezvous relay.
constexpr const char* kDefaultRelayHost = "0.0.0.0";
constexpr uint16_t    kDefaultRelayPort = 4202;
// Default concurrent-connection cap (policy, PLAN §5.3).
constexpr std::size_t kDefaultMaxConnections = 64;
// Default per-connection I/O timeout, ms.
constexpr uint32_t kDefaultIoTimeoutMs = 5000;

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
 * \brief Параметры демона (из YAML-конфига).
 * \else
 * \brief The daemon parameters (from the YAML config).
 * \endif
 */
struct RelaydConfig
{
    /**
     * \if RUSSIAN
     * \brief Адрес для прослушивания (пусто — все интерфейсы).
     * \else
     * \brief The listen address (empty — all interfaces).
     * \endif
     */
    std::string host = kDefaultRelayHost;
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
    /**
     * \if RUSSIAN
     * \brief Таймаут ввода-вывода соединения, мс.
     * \else
     * \brief The per-connection I/O timeout, ms.
     * \endif
     */
    uint32_t io_timeout_ms = kDefaultIoTimeoutMs;
};

// Read a YAML scalar as T; a wrong type is a config error.
template <typename T>
T yaml_as(const YAML::Node& node, const std::string& field, const std::string& path)
{
    try
    {
        return node.as<T>();
    }
    catch (const YAML::BadConversion&)
    {
        throw std::runtime_error(i18n::format(gettext("invalid {0} in config {1}"), field, path));
    }
}

// Range-check a config value; out of range is a config error.
uint64_t require_range(uint64_t v, uint64_t lo, uint64_t hi, const std::string& field,
                       const std::string& path)
{
    if (v < lo || v > hi)
        throw std::runtime_error(i18n::format(gettext("invalid {0} in config {1}"), field, path));
    return v;
}

// The default config path (the sysconfdir baked in at build time).
std::string default_config_path()
{
    return std::string(P33R0X_SYSCONFDIR "/p33r0x/relayd.yaml");
}

/**
 * \if RUSSIAN
 * \brief Загрузить YAML-конфиг демона. Все ключи необязательны (отсутствующие
 *        — дефолты). Файл отсутствует: для явного пути — ошибка, для пути по
 *        умолчанию — предупреждение и дефолты. Повреждённый/неверный конфиг —
 *        ошибка.
 * \else
 * \brief Load the daemon's YAML config. All keys are optional (missing ones
 *        keep the defaults). A missing file: an error for an explicit path,
 *        a warning + the defaults for the default path. A malformed/invalid
 *        config is an error.
 * \endif
 */
RelaydConfig load_config(const std::string& path, bool explicit_path)
{
    RelaydConfig cfg;
    if (!std::filesystem::exists(path))
    {
        if (explicit_path)
        {
            throw std::runtime_error(
                i18n::format(gettext("cannot load config {0}: {1}"), path, "file not found"));
        }
        std::cout << "no config at " << path << ", using defaults\n";
        return cfg;
    }
    YAML::Node root;
    try
    {
        root = YAML::LoadFile(path);
    }
    catch (const YAML::Exception& e)
    {
        throw std::runtime_error(i18n::format(gettext("cannot load config {0}: {1}"), path,
                                              e.what()));
    }
    const YAML::Node listen = root["listen"];
    if (listen["host"])
        cfg.host = yaml_as<std::string>(listen["host"], "listen.host", path);
    if (listen["port"])
    {
        const uint64_t port = require_range(yaml_as<uint64_t>(listen["port"], "listen.port", path),
                                             0, 65535, "listen.port", path);
        cfg.port = static_cast<uint16_t>(port);
    }
    const YAML::Node policy = root["policy"];
    if (policy["max_connections"])
    {
        const uint64_t max_conn =
            require_range(yaml_as<uint64_t>(policy["max_connections"], "policy.max_connections",
                                             path),
                          1, 1000000, "policy.max_connections", path);
        cfg.max_connections = static_cast<std::size_t>(max_conn);
    }
    if (policy["io_timeout_ms"])
    {
        const uint64_t timeout =
            require_range(yaml_as<uint64_t>(policy["io_timeout_ms"], "policy.io_timeout_ms", path),
                          100, 600000, "policy.io_timeout_ms", path);
        cfg.io_timeout_ms = static_cast<uint32_t>(timeout);
    }
    return cfg;
}

// Print the usage text. The literal must sit inside gettext() so that
// xgettext extracts it (a bare variable literal is not extracted).
void print_usage(const std::string& config_path)
{
    std::cout << i18n::format(
            gettext(
            "Usage:\n"
            "  p33r0x-relayd [options]\n"
            "  p33r0x-relayd --version\n"
            "  p33r0x-relayd --help\n"
            "\n"
            "Options:\n"
            "  --config PATH         config file (default: {0}; the built-in\n"
            "                        defaults are used when it is missing)\n"
            "  --catalog-dir DIR     locale catalog directory (development runs)\n"),
            config_path)
              << "\n";
}

} // namespace

int main(int argc, char** argv)
{
    std::vector<std::string> args(argv + 1, argv + argc);

    // --catalog-dir and --config are extracted first: the catalog dir selects
    // the locale catalogs for the whole run; the config path decides where
    // the settings come from.
    std::string              catalog_dir;
    std::string              config_path;
    bool                     explicit_config = false;
    std::vector<std::string> rest;
    for (std::size_t i = 0; i < args.size(); i++)
    {
        if (args[i] == "--catalog-dir" && i + 1 < args.size())
        {
            catalog_dir = args[++i];
        }
        else if (args[i] == "--config" && i + 1 < args.size())
        {
            config_path     = args[++i];
            explicit_config = true;
        }
        else
        {
            rest.push_back(args[i]);
        }
    }
    p33r0x::i18n::init(catalog_dir);
    if (config_path.empty())
        config_path = default_config_path();

    for (const std::string& a : rest)
    {
        if (a == "--version" || a == "-V")
        {
            std::cout << i18n::format(gettext("p33r0x-relayd {0}"), P33R0X_VERSION) << "\n";
            return 0;
        }
        if (a == "--help" || a == "-h")
        {
            // config_path is already the explicit one or the default.
            print_usage(config_path);
            return 0;
        }
    }
    if (!rest.empty())
    {
        print_usage(config_path);
        std::cerr << i18n::format(gettext("error: {0}"),
                                  gettext("relayd takes no positional arguments"))
                  << "\n";
        return 1;
    }

    try
    {
        const RelaydConfig            cfg = load_config(config_path, explicit_config);
        net::RendezvousServerOptions sopts;
        sopts.max_connections = cfg.max_connections;
        sopts.io_timeout_ms   = cfg.io_timeout_ms;
        net::RendezvousServer server(cfg.host, cfg.port, sopts);
        // Operational telemetry: plain English (not a user-facing UI string).
        std::cout << "p33r0x-relayd " << P33R0X_VERSION << " listening on "
                  << (cfg.host.empty() ? "0.0.0.0" : cfg.host) << ":" << server.port() << "\n";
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