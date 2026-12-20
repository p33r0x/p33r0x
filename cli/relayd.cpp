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

// p33r0x-relayd — the p33r0x seed node daemon (multi-role; PLAN §5.2–5.3).
//
// Roles, each optionally enabled in the YAML config:
//   - rendezvous relay (always on): peers keep persistent connections, register
//     with their identity fingerprint (+ an optional observed UDP address), and
//     exchange observed addresses on request (PLAN §5.2 step B). The relay does
//     not authenticate peers and does not forward packets (phase 3, onion §5.4);
//     an answer's address is only a hint for hole punching.
//   - DHT node (`dht.enabled`): serves a DhtNode over TCP (FIND_NODE/STORE/GET)
//     and actively maintains its routing table — a background thread refreshes it
//     periodically (discovering/evicting nodes), seeded from `dht.bootstrap`. Its
//     identity (node_id) is derived from the account key at `identity.path` — the
//     same hex64 that goes into the DNS-seed manifest.
//   - addr-echo (`addr_echo.enabled`): a STUN-like UDP observed-address service
//     (PLAN §5.2 step A).
//   - onion-hop (`onion.enabled`, ONION.md §9): receives onion packets on a UDP
//     port, peels its own layer and forwards the inner to the next hop. When
//     the DHT role is on and `dht.advertise_host` is set, the relay also
//     publishes its own onion descriptor (ONION.md §10-11) under a derived key,
//     so clients can sample it as a guard relay.
//
// Configuration: a YAML file (default /etc/p33r0x/relayd.yaml; the built-in
// defaults are used when the file is missing). A missing explicit --config PATH
// is an error. See config/relayd.yaml.
//
// The identity is loaded non-interactively (a daemon has no tty): an encrypted
// container needs a password from the environment (P33R0X_IDENTITY_PASSWORD,
// supplied by the systemd unit's EnvironmentFile) or from identity.password_file;
// a plaintext PEM loads directly (protected by its 0600 file mode). The daemon
// never creates the identity — make it first with `p33r0x-ctl nodeid`.
//
// Usage:
//   p33r0x-relayd [--config PATH]
//
// Runtime log lines (stdout) are plain English operational telemetry; the CLI
// surface (usage/version/errors) goes through gettext() (docs/I18N.en.md).

#include "crypto/gost.h"
#include "dht/dht_node.h"
#include "dht/node_id.h"
#include "dht/transport.h"
#include "i18n.h"
#include "identity/keystore.h"
#include "log.h"
#include "net/addr_echo.h"
#include "net/dht_transport.h"
#include "net/peer_addr.h"
#include "net/rendezvous.h"
#include "net/tcp.h"
#include "onion/onion_descriptor.h"
#include "onion/onion_relay.h"
#include "p33r0x_git_hash.h"

#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_sinks.h>
#include <spdlog/sinks/syslog_sink.h>
#include <spdlog/spdlog.h>
#include <yaml-cpp/yaml.h>

#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace crypto   = p33r0x::crypto;
namespace dht      = p33r0x::dht;
namespace identity = p33r0x::identity;
namespace net      = p33r0x::net;
namespace onion    = p33r0x::onion;
namespace i18n     = p33r0x::i18n;
namespace logging  = p33r0x::log;

#ifndef P33R0X_VERSION
#    define P33R0X_VERSION "0.0.0" // NOLINT(cppcoreguidelines-macro-usage)
#endif

#ifndef P33R0X_GIT_HASH
#    define P33R0X_GIT_HASH "" // NOLINT(cppcoreguidelines-macro-usage)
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

// Default ports of the optional seed-node roles: DHT RPC (TCP), addr-echo
// (UDP) and onion-hop (UDP).
constexpr uint16_t kDefaultDhtPort      = 4203;
constexpr uint16_t kDefaultAddrEchoPort = 4204;
constexpr uint16_t kDefaultOnionPort    = 4205;
// Default onion-hop packet rate limit per second (0 — no limit).
constexpr uint16_t kDefaultOnionRateLimit = 1000;
// Default interval of the DHT routing-table maintenance (background refresh), ms.
constexpr uint32_t kDefaultDhtRefreshMs = 60000;

// Default identity location (the acct-user/p33r0x home) and the environment
// variable the systemd unit fills with the identity password.
constexpr const char* kDefaultIdentityPath = "/var/lib/p33r0x/identity.pem";
constexpr const char* kDefaultPasswordEnv  = "P33R0X_IDENTITY_PASSWORD";

// Poll interval of the shutdown wait loop, ms.
constexpr int kShutdownPollMs = 200;

// The version string shown at runtime: "0.1.0 (abc1234)" — the project
// version plus the git identity of the build (empty outside a checkout).
std::string version_string()
{
    if (P33R0X_GIT_HASH[0] == '\0')
        return P33R0X_VERSION;
    return std::string(P33R0X_VERSION) + " (" + P33R0X_GIT_HASH + ")";
}

// Set by the signal handlers: the main loop stops the servers gracefully.
// A mutable global is inherent to the signal-handler pattern.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
std::atomic<bool> g_stop{ false };

void handle_signal([[maybe_unused]] int signo)
{ g_stop.store(true); }

/**
 * \if RUSSIAN
 * \brief Настройки аккаунта (идентичности) узла: путь и способ получить пароль.
 * \else
 * \brief The node account (identity) settings: the path and how to get the password.
 * \endif
 */
struct IdentityConfig
{
    /**
     * \if RUSSIAN \brief Путь к файлу аккаунта. \else \brief The identity file path. \endif
     */
    std::string path = kDefaultIdentityPath;
    /**
     * \if RUSSIAN \brief Имя переменной окружения с паролем. \else \brief The environment variable holding the password. \endif
     */
    std::string password_env = kDefaultPasswordEnv;
    /**
     * \if RUSSIAN \brief Файл с паролем (альтернатива окружению). \else \brief A password file (alternative to the environment). \endif
     */
    std::string password_file;
};

/**
 * \if RUSSIAN
 * \brief Настройки роли DHT-узла (обслуживание FIND_NODE/STORE/GET и фоновая
 *        поддержка таблицы маршрутизации).
 * \else
 * \brief The DHT node role settings (serving FIND_NODE/STORE/GET and background
 *        routing-table maintenance).
 * \endif
 */
struct DhtConfig
{
    /**
     * \if RUSSIAN \brief Включать ли роль DHT-узла. \else \brief Whether to enable the DHT node role. \endif
     */
    bool enabled = false;
    /**
     * \if RUSSIAN \brief Адрес прослушивания DHT-RPC (пусто — все интерфейсы). \else \brief The DHT-RPC listen address (empty — all interfaces). \endif
     */
    std::string host = kDefaultRelayHost;
    /**
     * \if RUSSIAN \brief Порт DHT-RPC (0 — эфемерный). \else \brief The DHT-RPC port (0 — ephemeral). \endif
     */
    uint16_t port = kDefaultDhtPort;
    /**
     * \if RUSSIAN \brief Размер bucket таблицы маршрутизации. \else \brief The routing-table bucket size. \endif
     */
    std::size_t k = dht::DhtNode::kDefaultK;
    /**
     * \if RUSSIAN \brief Статичные bootstrap-контакты в таблицу маршрутизации. \else \brief Static bootstrap contacts for the routing table. \endif
     */
    std::vector<dht::NodeContact> bootstrap;
    /**
     * \if RUSSIAN \brief Интервал фонового обслуживания таблицы (refresh), мс. \else \brief The background table-maintenance (refresh) interval, ms. \endif
     */
    uint32_t refresh_interval_ms = kDefaultDhtRefreshMs;
    /**
     * \if RUSSIAN \brief Публичный адрес seed-узла для активной публикации своей
     *        addr-записи в DHT (пусто — активный стор выключен). IP-литерал.
     * \else \brief The seed node's public address for actively publishing its own addr record in the DHT (empty — active store off). An IP literal. \endif
     */
    std::string advertise_host;
    /**
     * \if RUSSIAN \brief Порт в публикуемой addr-записи (0 — порт DHT). \else \brief The port in the published addr record (0 — the DHT port). \endif
     */
    uint16_t advertise_port = 0;
};

/**
 * \if RUSSIAN
 * \brief Настройки роли addr-echo (STUN-подобный UDP-сервис).
 * \else
 * \brief The addr-echo role settings (a STUN-like UDP service).
 * \endif
 */
struct AddrEchoConfig
{
    /**
     * \if RUSSIAN \brief Включать ли роль addr-echo. \else \brief Whether to enable the addr-echo role. \endif
     */
    bool enabled = false;
    /**
     * \if RUSSIAN \brief Адрес прослушивания (пусто — все интерфейсы). \else \brief The listen address (empty — all interfaces). \endif
     */
    std::string host = kDefaultRelayHost;
    /**
     * \if RUSSIAN \brief Порт addr-echo (UDP; 0 — эфемерный). \else \brief The addr-echo port (UDP; 0 — ephemeral). \endif
     */
    uint16_t port = kDefaultAddrEchoPort;
};

/**
 * \if RUSSIAN
 * \brief Настройки роли onion-hop (ONION.md §9).
 * \else
 * \brief The onion-hop role settings (ONION.md §9).
 * \endif
 */
struct OnionConfig
{
    /**
     * \if RUSSIAN \brief Включать ли роль onion-hop. \else \brief Whether to enable the onion-hop role. \endif
     */
    bool enabled = false;
    /**
     * \if RUSSIAN \brief Адрес прослушивания onion-порта (пусто — все интерфейсы). \else \brief The onion-port listen address (empty — all interfaces). \endif
     */
    std::string host = kDefaultRelayHost;
    /**
     * \if RUSSIAN \brief Порт onion-hop (UDP; 0 — эфемерный). \else \brief The onion-hop port (UDP; 0 — ephemeral). \endif
     */
    uint16_t port = kDefaultOnionPort;
    /**
     * \if RUSSIAN \brief Лимит пакетов в секунду (0 — без лимита). \else \brief The packet rate limit per second (0 — no limit). \endif
     */
    uint16_t rate_limit_per_sec = kDefaultOnionRateLimit;
};

/**
 * \if RUSSIAN
 * \brief Настройки журналирования демона: уровень, стоки вывода, файл.
 * \else
 * \brief The daemon's logging settings: level, output sinks, file.
 * \endif
 */
struct LoggingConfig
{
    /**
     * \if RUSSIAN \brief Минимальный уровень важности (trace..off). \else \brief The minimum severity (trace..off). \endif
     */
    std::string level = "info";
    /**
     * \if RUSSIAN \brief Стоки вывода: console (stdout), syslog или both. \else \brief The output sinks: console (stdout), syslog or both. \endif
     */
    std::string sink = "console";
    /**
     * \if RUSSIAN \brief Путь ротируемого файла логов (пусто — выключен). \else \brief The rotating log file path (empty — off). \endif
     */
    std::string file;
    /**
     * \if RUSSIAN \brief Размер файла до ротации, МБ. \else \brief The file size before rotation, MB. \endif
     */
    std::size_t file_size_mb = 10;
    /**
     * \if RUSSIAN \brief Число хранимых ротаций. \else \brief The number of rotated files kept. \endif
     */
    std::size_t file_count = 5;
};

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
     * \if RUSSIAN \brief Адрес прослушивания реле (пусто — все интерфейсы). \else \brief The relay listen address (empty — all interfaces). \endif
     */
    std::string host = kDefaultRelayHost;
    /**
     * \if RUSSIAN \brief Порт прослушивания реле (0 — эфемерный). \else \brief The relay listen port (0 — ephemeral). \endif
     */
    uint16_t port = kDefaultRelayPort;
    /**
     * \if RUSSIAN \brief Максимум одновременных соединений реле. \else \brief The relay maximum number of concurrent connections. \endif
     */
    std::size_t max_connections = kDefaultMaxConnections;
    /**
     * \if RUSSIAN \brief Таймаут ввода-вывода соединения реле, мс. \else \brief The relay per-connection I/O timeout, ms. \endif
     */
    uint32_t io_timeout_ms = kDefaultIoTimeoutMs;
    /**
     * \if RUSSIAN \brief Аккаунт узла (для роли DHT). \else \brief The node account (for the DHT role). \endif
     */
    IdentityConfig identity;
    /**
     * \if RUSSIAN \brief Роль DHT-узла. \else \brief The DHT node role. \endif
     */
    DhtConfig dht;
    /**
     * \if RUSSIAN \brief Роль addr-echo. \else \brief The addr-echo role. \endif
     */
    AddrEchoConfig addr_echo;
    /**
     * \if RUSSIAN \brief Роль onion-hop. \else \brief The onion-hop role. \endif
     */
    OnionConfig onion;
    /**
     * \if RUSSIAN \brief Журналирование. \else \brief Logging. \endif
     */
    LoggingConfig logging;
};

// Read a YAML scalar as T; a wrong type is a config error.
template<typename T>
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
uint64_t require_range(uint64_t v, uint64_t lo, uint64_t hi, const std::string& field, const std::string& path)
{
    if (v < lo || v > hi)
        throw std::runtime_error(i18n::format(gettext("invalid {0} in config {1}"), field, path));
    return v;
}

// Parse a logging level name (lowercase) to a core level; nullopt = unknown.
std::optional<logging::Level> parse_log_level(const std::string& s)
{
    if (s == "trace")
        return logging::Level::Trace;
    if (s == "debug")
        return logging::Level::Debug;
    if (s == "info")
        return logging::Level::Info;
    if (s == "warn")
        return logging::Level::Warn;
    if (s == "error")
        return logging::Level::Error;
    if (s == "critical")
        return logging::Level::Critical;
    if (s == "off")
        return logging::Level::Off;
    return std::nullopt;
}

/**
 * \if RUSSIAN
 * \brief Разобрать секцию `logging:` YAML-конфига. Все ключи необязательны;
 *        неверный уровень или сток — ошибка конфига (демон падает явно).
 * \else
 * \brief Parse the `logging:` section of the YAML config. All keys are
 *        optional; a wrong level or sink is a config error (the daemon
 *        fails loudly).
 * \endif
 */
void parse_logging(const YAML::Node& logging, LoggingConfig& out, const std::string& path)
{
    if (logging["level"])
    {
        out.level = yaml_as<std::string>(logging["level"], "logging.level", path);
        if (!parse_log_level(out.level))
            throw std::runtime_error(
                    i18n::format(gettext("invalid {0} in config {1}"), "logging.level", path));
    }
    if (logging["sink"])
    {
        out.sink = yaml_as<std::string>(logging["sink"], "logging.sink", path);
        if (out.sink != "console" && out.sink != "syslog" && out.sink != "both")
            throw std::runtime_error(
                    i18n::format(gettext("invalid {0} in config {1}"), "logging.sink", path));
    }
    if (logging["file"])
        out.file = yaml_as<std::string>(logging["file"], "logging.file", path);
    if (logging["file_size_mb"])
    {
        const uint64_t mb =
                require_range(yaml_as<uint64_t>(logging["file_size_mb"], "logging.file_size_mb", path),
                              1,
                              1024,
                              "logging.file_size_mb",
                              path);
        out.file_size_mb = static_cast<std::size_t>(mb);
    }
    if (logging["file_count"])
    {
        const uint64_t n =
                require_range(yaml_as<uint64_t>(logging["file_count"], "logging.file_count", path),
                              1,
                              100,
                              "logging.file_count",
                              path);
        out.file_count = static_cast<std::size_t>(n);
    }
}

// The default config path (the sysconfdir baked in at build time).
std::string default_config_path()
{ return std::string(P33R0X_SYSCONFDIR "/p33r0x/relayd.yaml"); }

/**
 * \if RUSSIAN
 * \brief Разобрать список bootstrap-контактов DHT (`dht.bootstrap`): каждый
 *        элемент — map с node_id (hex64), host и port. Некорректная запись —
 *        ошибка конфига (демон должен падать явно, а не молча терять контакт).
 * \else
 * \brief Parse a list of DHT bootstrap contacts (`dht.bootstrap`): each entry is
 *        a map with node_id (hex64), host and port. A malformed entry is a config
 *        error (the daemon must fail loudly, not silently drop a contact).
 * \endif
 */
std::vector<dht::NodeContact> parse_contacts(const YAML::Node& seq, const std::string& path)
{
    std::vector<dht::NodeContact> out;
    if (!seq.IsDefined() || !seq.IsSequence())
        return out;
    for (const YAML::Node& entry : seq)
    {
        const YAML::Node id_node   = entry["node_id"];
        const YAML::Node host_node = entry["host"];
        const YAML::Node port_node = entry["port"];
        if (!entry.IsMap() || !id_node.IsDefined() || !host_node.IsDefined() || !port_node.IsDefined())
        {
            throw std::runtime_error(i18n::format(
                    gettext("bootstrap entry needs node_id, host, port (config {0})"), path));
        }
        dht::NodeId id;
        if (!dht::NodeId::from_hex(id_node.Scalar(), id))
        {
            throw std::runtime_error(
                    i18n::format(gettext("invalid node_id in bootstrap entry (config {0})"), path));
        }
        const uint64_t port = require_range(
                yaml_as<uint64_t>(port_node, "bootstrap.port", path), 0, 65535, "bootstrap.port", path);
        dht::NodeContact c;
        c.id            = id;
        c.endpoint.host = host_node.Scalar();
        c.endpoint.port = static_cast<uint16_t>(port);
        out.push_back(std::move(c));
    }
    return out;
}

/**
 * \if RUSSIAN
 * \brief Загрузить YAML-конфиг демона. Все ключи необязательны (отсутствующие —
 *        дефолты). Файл отсутствует: для явного пути — ошибка, для пути по
 *        умолчанию — предупреждение и дефолты. Повреждённый/неверный конфиг —
 *        ошибка.
 * \else
 * \brief Load the daemon's YAML config. All keys are optional (missing ones keep
 *        the defaults). A missing file: an error for an explicit path, a warning
 *        + the defaults for the default path. A malformed/invalid config is an
 *        error.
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
        // main() reports the missing file through the logger (after the
        // logging setup), so load_config stays silent about it.
        return cfg;
    }
    YAML::Node root;
    try
    {
        root = YAML::LoadFile(path);
    }
    catch (const YAML::Exception& e)
    {
        throw std::runtime_error(i18n::format(gettext("cannot load config {0}: {1}"), path, e.what()));
    }
    const YAML::Node listen = root["listen"];
    if (listen["host"])
        cfg.host = yaml_as<std::string>(listen["host"], "listen.host", path);
    if (listen["port"])
    {
        const uint64_t port = require_range(
                yaml_as<uint64_t>(listen["port"], "listen.port", path), 0, 65535, "listen.port", path);
        cfg.port = static_cast<uint16_t>(port);
    }
    const YAML::Node policy = root["policy"];
    if (policy["max_connections"])
    {
        const uint64_t max_conn = require_range(
                yaml_as<uint64_t>(policy["max_connections"], "policy.max_connections", path),
                1,
                1000000,
                "policy.max_connections",
                path);
        cfg.max_connections = static_cast<std::size_t>(max_conn);
    }
    if (policy["io_timeout_ms"])
    {
        const uint64_t timeout =
                require_range(yaml_as<uint64_t>(policy["io_timeout_ms"], "policy.io_timeout_ms", path),
                              100,
                              600000,
                              "policy.io_timeout_ms",
                              path);
        cfg.io_timeout_ms = static_cast<uint32_t>(timeout);
    }

    const YAML::Node ident = root["identity"];
    if (ident["path"])
        cfg.identity.path = yaml_as<std::string>(ident["path"], "identity.path", path);
    if (ident["password_env"])
        cfg.identity.password_env =
                yaml_as<std::string>(ident["password_env"], "identity.password_env", path);
    if (ident["password_file"])
        cfg.identity.password_file =
                yaml_as<std::string>(ident["password_file"], "identity.password_file", path);

    const YAML::Node dht_node = root["dht"];
    if (dht_node["enabled"])
        cfg.dht.enabled = yaml_as<bool>(dht_node["enabled"], "dht.enabled", path);
    if (dht_node["host"])
        cfg.dht.host = yaml_as<std::string>(dht_node["host"], "dht.host", path);
    if (dht_node["port"])
    {
        const uint64_t port = require_range(
                yaml_as<uint64_t>(dht_node["port"], "dht.port", path), 0, 65535, "dht.port", path);
        cfg.dht.port = static_cast<uint16_t>(port);
    }
    if (dht_node["k"])
    {
        const uint64_t k =
                require_range(yaml_as<uint64_t>(dht_node["k"], "dht.k", path), 1, 4096, "dht.k", path);
        cfg.dht.k = static_cast<std::size_t>(k);
    }
    if (dht_node["bootstrap"])
        cfg.dht.bootstrap = parse_contacts(dht_node["bootstrap"], path);
    if (dht_node["refresh_interval_ms"])
    {
        const uint64_t refresh = require_range(
                yaml_as<uint64_t>(dht_node["refresh_interval_ms"], "dht.refresh_interval_ms", path),
                1000,
                86400000,
                "dht.refresh_interval_ms",
                path);
        cfg.dht.refresh_interval_ms = static_cast<uint32_t>(refresh);
    }
    if (dht_node["advertise_host"])
        cfg.dht.advertise_host =
                yaml_as<std::string>(dht_node["advertise_host"], "dht.advertise_host", path);
    if (dht_node["advertise_port"])
    {
        const uint64_t aport =
                require_range(yaml_as<uint64_t>(dht_node["advertise_port"], "dht.advertise_port", path),
                              0,
                              65535,
                              "dht.advertise_port",
                              path);
        cfg.dht.advertise_port = static_cast<uint16_t>(aport);
    }

    const YAML::Node echo = root["addr_echo"];
    if (echo["enabled"])
        cfg.addr_echo.enabled = yaml_as<bool>(echo["enabled"], "addr_echo.enabled", path);
    if (echo["host"])
        cfg.addr_echo.host = yaml_as<std::string>(echo["host"], "addr_echo.host", path);
    if (echo["port"])
    {
        const uint64_t port = require_range(
                yaml_as<uint64_t>(echo["port"], "addr_echo.port", path), 0, 65535, "addr_echo.port", path);
        cfg.addr_echo.port = static_cast<uint16_t>(port);
    }

    const YAML::Node onion_node = root["onion"];
    if (onion_node["enabled"])
        cfg.onion.enabled = yaml_as<bool>(onion_node["enabled"], "onion.enabled", path);
    if (onion_node["host"])
        cfg.onion.host = yaml_as<std::string>(onion_node["host"], "onion.host", path);
    if (onion_node["port"])
    {
        const uint64_t port = require_range(
                yaml_as<uint64_t>(onion_node["port"], "onion.port", path), 0, 65535, "onion.port", path);
        cfg.onion.port = static_cast<uint16_t>(port);
    }
    if (onion_node["rate_limit_per_sec"])
    {
        const uint64_t rl = require_range(
                yaml_as<uint64_t>(onion_node["rate_limit_per_sec"], "onion.rate_limit_per_sec", path),
                0,
                65535,
                "onion.rate_limit_per_sec",
                path);
        cfg.onion.rate_limit_per_sec = static_cast<uint16_t>(rl);
    }

    parse_logging(root["logging"], cfg.logging, path);
    return cfg;
}

// Map a core log level to its spdlog counterpart.
spdlog::level::level_enum spdlog_level(logging::Level l)
{
    switch (l)
    {
        case logging::Level::Off: return spdlog::level::off;
        case logging::Level::Trace: return spdlog::level::trace;
        case logging::Level::Debug: return spdlog::level::debug;
        case logging::Level::Info: return spdlog::level::info;
        case logging::Level::Warn: return spdlog::level::warn;
        case logging::Level::Error: return spdlog::level::err;
        case logging::Level::Critical: return spdlog::level::critical;
    }
    return spdlog::level::off; // unreachable: the switch is exhaustive
}

/**
 * \if RUSSIAN
 * \brief Настроить журналирование демона: собрать стоки spdlog по конфигу
 *        (консоль stdout, syslog и/или опциональный ротируемый файл),
 *        установить порог ядра и обработчик, перенаправляющий сообщения
 *        p33r0x::log в логгеры. Бросает spdlog_ex, если файл не открывается.
 * \else
 * \brief Set up the daemon's logging: build the spdlog sinks from the config
 *        (console stdout, syslog and/or an optional rotating file), set the
 *        core threshold and install the handler that forwards p33r0x::log
 *        messages to the loggers. Throws spdlog_ex when the file cannot be
 *        opened.
 * \endif
 */
void init_logging(const LoggingConfig& lc)
{
    // The level/sink strings are validated by load_config; the fallback is
    // defensive only.
    const logging::Level core_level = parse_log_level(lc.level).value_or(logging::Level::Info);
    const spdlog::level::level_enum              spd_level = spdlog_level(core_level);
    std::vector<std::shared_ptr<spdlog::logger>> loggers;

    const bool                    use_console = (lc.sink == "console" || lc.sink == "both");
    const bool                    use_syslog  = (lc.sink == "syslog" || lc.sink == "both");
    std::vector<spdlog::sink_ptr> sinks;
    if (use_console)
        sinks.push_back(std::make_shared<spdlog::sinks::stdout_sink_mt>());
    if (use_syslog)
        sinks.push_back(std::make_shared<spdlog::sinks::syslog_sink_mt>("p33r0x-relayd", 0, LOG_USER, false));
    if (!sinks.empty())
    {
        // Console pattern: the message as-is — under systemd the journal adds
        // the timestamp and the unit identity.
        std::vector<spdlog::sink_ptr> console_sinks = std::move(sinks);
        auto                          logger =
                std::make_shared<spdlog::logger>("relayd", console_sinks.begin(), console_sinks.end());
        logger->set_pattern("%v");
        logger->set_level(spd_level);
        logger->flush_on(spdlog::level::trace); // the journal sees every line at once
        loggers.push_back(std::move(logger));
    }
    if (!lc.file.empty())
    {
        // File pattern: timestamp + level (a plain file has no journal metadata).
        std::vector<spdlog::sink_ptr> file_sinks;
        file_sinks.push_back(std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
                lc.file, lc.file_size_mb * 1024 * 1024, lc.file_count));
        auto logger =
                std::make_shared<spdlog::logger>("relayd-file", file_sinks.begin(), file_sinks.end());
        logger->set_pattern("[%Y-%m-%d %H:%M:%S.%e %z] [%l] %v");
        logger->set_level(spd_level);
        logger->flush_on(spdlog::level::trace);
        loggers.push_back(std::move(logger));
    }

    logging::set_level(core_level);
    logging::set_handler(
            [loggers](logging::Level l, const std::string& msg)
            {
                const spdlog::level::level_enum sl = spdlog_level(l);
                for (const std::shared_ptr<spdlog::logger>& logger : loggers)
                    logger->log(sl, "{}", msg);
            });
}

/**
 * \if RUSSIAN
 * \brief Достать пароль аккаунта: из password_file (первая строка) либо из
 *        переменной окружения password_env. Если ни то и другое не дало пароль
 *        — ошибка (зашифрованный контейнер без пароля не загрузить).
 * \else
 * \brief Get the account password: from password_file (first line) or from the
 *        password_env environment variable. If neither yields a password — an
 *        error (an encrypted container cannot load without one).
 * \endif
 */
std::string identity_password(const IdentityConfig& icfg)
{
    if (!icfg.password_file.empty())
    {
        std::ifstream f(icfg.password_file);
        if (!f)
        {
            throw std::runtime_error(i18n::format(
                    gettext("cannot read identity password file: {0}"), icfg.password_file));
        }
        std::string line;
        std::getline(f, line);
        return line;
    }
    const char* env = std::getenv(icfg.password_env.c_str());
    if (env != nullptr && *env != '\0')
        return std::string(env);
    throw std::runtime_error(i18n::format(
            gettext("identity is encrypted but no password is set (set {0} via EnvironmentFile "
                    "or identity.password_file)"),
            icfg.password_env));
}

/**
 * \if RUSSIAN
 * \brief Загрузить идентичность узла без интерактива (у демона нет tty):
 *        зашифрованный контейнер требует пароль (identity_password), открытый
 *        PEM грузится напрямую. Демон не создаёт идентичность — её делают
 *        заранее (`p33r0x-ctl nodeid`).
 * \else
 * \brief Load the node identity non-interactively (a daemon has no tty): an
 *        encrypted container needs a password (identity_password), a plaintext
 *        PEM loads directly. The daemon never creates the identity — it is made
 *        beforehand (`p33r0x-ctl nodeid`).
 * \endif
 */
crypto::KeyPair load_identity(const IdentityConfig& icfg)
{
    std::error_code ec;
    if (!std::filesystem::exists(icfg.path, ec))
    {
        throw std::runtime_error(i18n::format(gettext("identity file not found: {0}"), icfg.path));
    }
    if (identity::is_encrypted_container(icfg.path))
    {
        // Audit: wipe the password after use — a heap copy that survives until
        // process exit would be readable in a core dump / swap / hibernation
        // image. The environment variable itself is not ours to cleanse.
        std::string     password = identity_password(icfg);
        crypto::KeyPair kp       = identity::load_key(icfg.path, password);
        crypto::secure_zeroize(password);
        return kp;
    }
    return identity::load_key(icfg.path, "");
}

// Wall-clock milliseconds since the epoch (for record timestamps).
uint64_t now_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

// The " advertise HOST" log suffix (empty when the active store is off).
std::string advertise_log_suffix(const std::string& host)
{ return host.empty() ? std::string() : " advertise " + host; }

/**
 * \if RUSSIAN
 * \brief Параметры фонового потока обслуживания DHT-узла.
 * \else
 * \brief Parameters of the DHT node's background maintenance thread.
 * \endif
 */
struct DhtMaintParams
{
    /** \if RUSSIAN \brief Обслуживаемый узел. \else \brief The node being served. \endif */
    dht::DhtNode* node;
    /** \if RUSSIAN \brief Идентичность — для подписи своей addr-записи. \else \brief The identity, for signing the seed's own addr record. \endif */
    const crypto::KeyPair* identity;
    /** \if RUSSIAN \brief Публичный адрес для активного стора (пусто — выключен). \else \brief Public address for the active store (empty — off). \endif */
    std::string advertise_host;
    /** \if RUSSIAN \brief Порт в addr-записи (0 — dht_port). \else \brief The port in the addr record (0 — dht_port). \endif */
    uint16_t advertise_port;
    /** \if RUSSIAN \brief Порт DHT (запасной для advertise_port). \else \brief The DHT port (fallback for advertise_port). \endif */
    uint16_t dht_port;
    /** \if RUSSIAN \brief Интервал цикла обслуживания, мс. \else \brief The maintenance-cycle interval, ms. \endif */
    uint32_t interval_ms;
    /** \if RUSSIAN \brief Публиковать ли свой onion-дескриптор (DHT + onion роли включены, advertise_host задан). \else \brief Whether to publish the relay's own onion descriptor (DHT + onion roles on, advertise_host set). \endif */
    bool publish_onion_descriptor = false;
    /** \if RUSSIAN \brief Идентичность onion-роли — для подписи своего дескриптора (nullptr — не публиковать). \else \brief The onion role's identity, for signing its own descriptor (nullptr — do not publish). \endif */
    const crypto::KeyPair* onion_identity = nullptr;
    /** \if RUSSIAN \brief Порт onion-роли (фактический забинченный). \else \brief The onion role's port (the actually bound one). \endif */
    uint16_t onion_port = 0;
};

/**
 * \if RUSSIAN
 * \brief Опубликовать (и подписать) свою addr-запись seed-узла в DHT, чтобы
 *        клиенты находили его по node_id. Адрес разбирается из `host`
 *        (IP-литерал). Ложь, если хост не разбирается. Бросает CryptoError /
 *        NetError при сбое.
 * \else
 * \brief Publish (and sign) the seed node's own addr record in the DHT so clients
 *        find it by node_id. The address is parsed from `host` (an IP literal).
 *        False if the host does not parse. Throws CryptoError / NetError on failure.
 * \endif
 */
bool publish_seed_address(dht::DhtNode&          node,
                          const crypto::KeyPair& identity,
                          const std::string&     host,
                          uint16_t               port,
                          uint64_t               ts_ms)
{
    uint8_t                 family = 0;
    std::array<uint8_t, 16> addr{};
    if (!net::parse_host_to_bytes(host, family, addr))
        return false;
    net::ObservedAddr observed;
    observed.host   = host;
    observed.family = family;
    observed.addr   = addr;
    observed.port   = port;
    node.store(net::make_addr_record(identity, observed, ts_ms));
    return true;
}

/**
 * \if RUSSIAN
 * \brief Фоновое обслуживание DHT-узла: каждый цикл обновляет таблицу
 *        маршрутизации (refresh), ре-реплицирует хранимые записи и (если задан
 *        advertise_host) заново публикует свою addr-запись (раз в TTL/2).
 *        Переходные ошибки пропускают цикл (демон не должен умирать от капризного
 *        пира). Спит мелкими шагами, чтобы остановка была отзывчивой. DhtNode
 *        потокобезопасен: всё идёт параллельно с обслуживанием RPC.
 * \else
 * \brief Background DHT node maintenance: each cycle refreshes the routing table,
 *        re-replicates the stored records and (when advertise_host is set)
 *        re-publishes the seed's own addr record (once per TTL/2). Transient
 *        errors skip the cycle (the daemon must not die on a flaky peer). Sleeps in
 *        small increments so shutdown stays prompt. DhtNode is thread-safe: this
 *        runs concurrently with RPC serving.
 * \endif
 */
void dht_maintenance_loop(const DhtMaintParams& p)
{
    constexpr uint32_t kPollMs      = 200;
    uint64_t           next_publish = 0; // publish on the first cycle (prompt at startup)
    uint64_t           next_onion   = 0; // onion descriptor: first cycle too
    while (!g_stop.load())
    {
        try
        {
            p.node->refresh();
            const uint64_t now = now_ms();
            if (!p.advertise_host.empty() && now >= next_publish)
            {
                const uint16_t port = p.advertise_port != 0 ? p.advertise_port : p.dht_port;
                if (publish_seed_address(*p.node, *p.identity, p.advertise_host, port, now))
                {
                    // Operational telemetry (plain English): the seed's own
                    // addr record is live in the DHT again.
                    if (logging::enabled(logging::Level::Debug))
                        logging::debug(std::format(
                                "dht: published own addr record {}:{}", p.advertise_host, port));
                }
                else
                {
                    logging::warn(std::format(
                            "dht: cannot publish addr record: bad advertise_host {}", p.advertise_host));
                }
                next_publish = now + net::kPeerAddrRefreshMs;
            }
            if (p.publish_onion_descriptor && p.onion_identity != nullptr && now >= next_onion)
            {
                // The relay's own onion descriptor (ONION.md §10-11), under a
                // derived key so it does not collide with the addr record above
                // (one value per key in the DHT store). Clients resolve it by
                // the relay's node_id and sample it as a guard.
                onion::OnionDescriptor descriptor;
                descriptor.onion_addr    = dht::Endpoint{ p.advertise_host, p.onion_port };
                descriptor.advertised_ip = p.advertise_host;
                p.node->store(onion::make_onion_descriptor_record(
                        *p.onion_identity, descriptor, now, onion::kOnionDescriptorTtlMs));
                // Operational telemetry (plain English): the descriptor is live.
                if (logging::enabled(logging::Level::Debug))
                    logging::debug(std::format("dht: published onion descriptor {}: {}:{}",
                                               dht::node_id_from_public_key(*p.onion_identity).to_hex(),
                                               p.advertise_host,
                                               p.onion_port));
                next_onion = now + (onion::kOnionDescriptorTtlMs / 2);
            }
            p.node->replicate_stored();
        }
        catch (const std::exception& e)
        {
            // Transient network/transport error (a flaky peer, a timeout): skip
            // this cycle; the next one retries. The daemon must not die on a
            // maintenance error, so it is deliberately not re-thrown.
            if (logging::enabled(logging::Level::Debug))
                logging::debug(std::format("dht: maintenance cycle error: {}", e.what()));
        }
        // Wait out the interval in small increments so shutdown stays prompt.
        for (uint32_t elapsed = 0; elapsed < p.interval_ms && !g_stop.load(); elapsed += kPollMs)
            std::this_thread::sleep_for(std::chrono::milliseconds(kPollMs));
    }
}

// Start the DHT serving and maintenance threads. If the second creation throws,
// stop and join the first (destroying a joinable thread would terminate).
void start_dht_threads(net::DhtTcpServer*    server,
                       const DhtMaintParams& maint,
                       std::thread&          serving,
                       std::thread&          maintenance)
{
    serving = std::thread([server] { server->run(); });
    try
    {
        maintenance = std::thread([maint] { dht_maintenance_loop(maint); });
    }
    catch (...)
    {
        server->stop();
        serving.join();
        throw;
    }
}

// Print the usage text. The literal must sit inside gettext() so that
// xgettext extracts it (a bare variable literal is not extracted).
void print_usage(const std::string& config_path)
{
    std::cout << i18n::format(
            gettext("Usage:\n"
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

// The listen host for a log line: an empty host means "all interfaces".
const char* display_host(const std::string& host)
{ return host.empty() ? "0.0.0.0" : host.c_str(); }

// Handle --version/--help: print the answer and report "exit now" (the
// process ends with code 0). config_path is the explicit one or the default.
bool handle_version_help(const std::vector<std::string>& rest, const std::string& config_path)
{
    for (const std::string& a : rest)
    {
        if (a == "--version" || a == "-V")
        {
            std::cout << i18n::format(gettext("p33r0x-relayd {0}"), version_string()) << "\n";
            return true;
        }
        if (a == "--help" || a == "-h")
        {
            print_usage(config_path);
            return true;
        }
    }
    return false;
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

    if (handle_version_help(rest, config_path))
        return 0;
    if (!rest.empty())
    {
        print_usage(config_path);
        std::cerr << i18n::format(gettext("error: {0}"), gettext("relayd takes no positional arguments"))
                  << "\n";
        return 1;
    }

    // The logger is up: fatal errors go through it (the configured sinks).
    bool logging_active = false;
    try
    {
        // The missing-default-config warning goes through the logger, so it is
        // reported after the logging setup (load_config stays silent about it).
        const bool         config_missing = !std::filesystem::exists(config_path);
        const RelaydConfig cfg            = load_config(config_path, explicit_config);
        init_logging(cfg.logging);
        logging_active = true;
        if (config_missing)
            logging::warn(std::format("no config at {}, using defaults", config_path));

        // DHT node role FIRST (optional): a bad identity or a missing/wrong password
        // must fail before any port is bound, so the daemon never half-starts.
        // Everything fallible is constructed here; the threads start only after all
        // servers are up (below), so a bind failure cannot strand a running thread.
        // Destruction order: the transport outlives the node, the node the server.
        // The transport owns the node's signing identity (PoP); maintenance borrows it.
        std::unique_ptr<net::TcpTransport> dht_transport;
        std::unique_ptr<dht::DhtNode>      dht_node;
        std::unique_ptr<net::DhtTcpServer> dht_server;
        std::thread                        dht_thread;       // serving RPCs
        std::thread                        dht_maint_thread; // background maintenance
        if (cfg.dht.enabled)
        {
            // The transport owns the identity and signs every request with it
            // (PoP), so peers the seed queries (and the seed itself, when others
            // query it) learn its node_id and can verify it.
            dht_transport = std::make_unique<net::TcpTransport>(load_identity(cfg.identity));
            const dht::NodeId   node_id = dht::node_id_from_public_key(dht_transport->identity());
            const dht::Endpoint endpoint{ cfg.dht.host, cfg.dht.port };
            dht_node = std::make_unique<dht::DhtNode>(node_id, *dht_transport, cfg.dht.k, nullptr, endpoint);
            const std::size_t joined   = dht_node->join(cfg.dht.bootstrap);
            net::TcpListener  listener = net::TcpListener::listen_on(cfg.dht.host, cfg.dht.port);
            dht_server = std::make_unique<net::DhtTcpServer>(*dht_node, std::move(listener), cfg.dht.host);
            logging::info(
                    std::format("p33r0x-relayd dht on {}:{} node_id {} contacts {} refresh_ms {}{}",
                                display_host(cfg.dht.host),
                                dht_server->port(),
                                node_id.to_hex(),
                                joined,
                                cfg.dht.refresh_interval_ms,
                                advertise_log_suffix(cfg.dht.advertise_host)));
        }

        // Rendezvous relay (always on).
        net::RendezvousServerOptions sopts;
        sopts.max_connections = cfg.max_connections;
        sopts.io_timeout_ms   = cfg.io_timeout_ms;
        net::RendezvousServer server(cfg.host, cfg.port, sopts);
        // Operational telemetry: plain English (not a user-facing UI string).
        logging::info(std::format("p33r0x-relayd {} rendezvous on {}:{}",
                                  version_string(),
                                  display_host(cfg.host),
                                  server.port()));

        // addr-echo role (optional; UDP). The destructor stops the background thread.
        std::unique_ptr<net::AddrEchoServer> addr_echo;
        if (cfg.addr_echo.enabled)
        {
            addr_echo = std::make_unique<net::AddrEchoServer>(cfg.addr_echo.host, cfg.addr_echo.port);
            logging::info(std::format("p33r0x-relayd addr-echo (udp) on {}:{}",
                                      display_host(cfg.addr_echo.host),
                                      addr_echo->port()));
        }

        // Onion-hop role (optional; UDP, ONION §9): peels its own layer and
        // forwards the inner to the next hop. The relay's identity is loaded
        // here (the same file the DHT role uses); onion_identity is declared
        // first so it outlives the server (the server borrows the key). When
        // the DHT role is on and dht.advertise_host is set, the maintenance
        // loop also publishes the relay's own onion descriptor (ONION §10-11)
        // under a derived key, so clients can sample it as a guard.
        std::unique_ptr<crypto::KeyPair>       onion_identity;
        std::unique_ptr<onion::OnionHopServer> onion_server;
        if (cfg.onion.enabled)
        {
            onion_identity = std::make_unique<crypto::KeyPair>(load_identity(cfg.identity));
            const dht::NodeId      onion_node_id = dht::node_id_from_public_key(*onion_identity);
            onion::OnionHopOptions onion_opts;
            onion_opts.rate_limit_per_sec = cfg.onion.rate_limit_per_sec;
            onion_server                  = std::make_unique<onion::OnionHopServer>(
                    cfg.onion.host, cfg.onion.port, *onion_identity, onion_node_id, onion_opts);
            logging::info(std::format("p33r0x-relayd onion (udp) on {}:{} node_id {}",
                                      display_host(cfg.onion.host),
                                      onion_server->port(),
                                      onion_node_id.to_hex()));
        }

        // All fallible construction is done; start the DHT threads.
        if (dht_server)
        {
            // The onion descriptor is published only when both roles are on and
            // a public advertise_host is set (the descriptor needs a reachable
            // onion address). onion_server->port() is the actually bound port
            // (the config port may be 0 = ephemeral).
            const bool publish_onion =
                    cfg.onion.enabled && onion_server != nullptr && !cfg.dht.advertise_host.empty();
            const DhtMaintParams maint{ dht_node.get(),
                                        &dht_transport->identity(),
                                        cfg.dht.advertise_host,
                                        cfg.dht.advertise_port,
                                        cfg.dht.port,
                                        cfg.dht.refresh_interval_ms,
                                        publish_onion,
                                        publish_onion ? onion_identity.get() : nullptr,
                                        static_cast<uint16_t>(publish_onion ? onion_server->port() : 0) };
            start_dht_threads(dht_server.get(), maint, dht_thread, dht_maint_thread);
        }

        static_cast<void>(std::signal(SIGINT, handle_signal));
        static_cast<void>(std::signal(SIGTERM, handle_signal));
        while (!g_stop.load())
            std::this_thread::sleep_for(std::chrono::milliseconds(kShutdownPollMs));

        // Graceful shutdown: stop the DHT serving thread and the background
        // maintenance thread (both observe g_stop; an in-flight refresh finishes,
        // bounded by the transport timeout), stop addr-echo and onion-hop, stop
        // the relay.
        if (dht_server)
            dht_server->stop();
        if (dht_thread.joinable())
            dht_thread.join();
        if (dht_maint_thread.joinable())
            dht_maint_thread.join();
        addr_echo.reset();
        onion_server.reset();
        server.stop();
        logging::info("stopped");
        return 0;
    }
    catch (const std::exception& e)
    {
        const std::string msg = i18n::format(gettext("error: {0}"), e.what());
        if (logging_active)
            logging::error(msg); // through the configured sinks (the journal sees it)
        else
            std::cerr << msg << "\n"; // the logger is not up yet
        return 1;
    }
}