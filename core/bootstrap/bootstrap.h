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

/**
 * \if RUSSIAN
 * \file
 * \brief Бутстрап DHT: откуда клиент берёт начальный список узлов оверлея.
 *
 * Чтобы войти в оверлей, узлу нужен хотя бы один известный контакт (NodeId +
 * адрес). Источники, по порядку цепочки: локальный список контактов из YAML-
 * конфига -> DNS-seed -> IRC-анонсы -> mDNS (LAN). Каждый сетевой источник
 * включается/выключается **в конфиге** (секция `discovery`), поэтому способы
 * дискваери отключаемы. `discover()` пробует включённые источники и возвращает
 * первый непустой список.
 *
 * Бутстрап доставляет лишь *кандидатов*, а не якорь доверия: доверие узлу
 * устанавливается сверкой отпечатка в handshake (§3.4/§5.8), поэтому даже
 * скомпрометированный источник не подменит ключ пользователя.
 * \else
 * \file
 * \brief DHT bootstrap: where a client gets the initial list of overlay nodes.
 *
 * To join the overlay, a node needs at least one known contact (NodeId +
 * address). Sources, in chain order: the local contact list from the YAML config
 * -> DNS seed -> IRC announcements -> mDNS (LAN). Each network source is enabled/
 * disabled **in the config** (the `discovery` section), so discovery methods are
 * toggleable. `discover()` tries the enabled sources and returns the first
 * non-empty list.
 *
 * Bootstrap delivers only *candidates*, not a trust anchor: trust in a node is
 * established by fingerprint verification in the handshake (§3.4/§5.8), so even
 * a compromised source cannot substitute a user's key.
 * \endif
 */
#ifndef P33R0X_CORE_BOOTSTRAP_BOOTSTRAP_H
#define P33R0X_CORE_BOOTSTRAP_BOOTSTRAP_H

#include "dht/endpoint.h"
#include "dht/node_id.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace p33r0x::bootstrap
{

/**
 * \if RUSSIAN
 * \brief Валиден ли хост-токен из ненадёжного источника бутстрапа.
 *
 * Ограниченная печатная ASCII-строка (без управляющих символов, пробела,
 * не-ASCII, <= 255 байт — в соответствии с форматами mDNS/DNS-seed). Хост
 * сохраняется и возвращается каждому опрашивающему, поэтому невалидный
 * токен может нести терминальные escape-последовательности (CR, ESC, NUL)
 * или раздувать ответ (аудит M4). Общий для IRC/mDNS/DNS-seed.
 * \else
 * \brief Whether a host token from an untrusted bootstrap source is valid.
 *
 * A bounded printable-ASCII string (no control characters, no space, no
 * non-ASCII, <= 255 bytes — aligning with the mDNS/DNS-seed formats). The
 * host is stored and echoed to every querier, so an unvalidated one could
 * carry terminal escapes (CR, ESC, NUL) or bloat the list response
 * (audit M4). Shared by the IRC/mDNS/DNS-seed sources.
 * \endif
 */
inline bool valid_host_token(std::string_view tok)
{
    if (tok.empty() || tok.size() > 255)
        return false;
    return std::ranges::all_of(tok,
                               [](char c)
                               {
                                   const unsigned uc = static_cast<unsigned char>(c);
                                   return uc >= 0x21 && uc <= 0x7e; // printable, no space, no DEL, ASCII only
                               });
}

/**
 * \if RUSSIAN
 * \brief Настройки DNS-seed: включён ли источник + домен манифеста.
 * \else
 * \brief DNS-seed settings: whether the source is on + the manifest domain.
 * \endif
 */
struct DnsDiscovery
{
    /**
     * \if RUSSIAN
     * \brief Использовать ли DNS-seed (по умолчанию выключен).
     * \else
     * \brief Whether to use the DNS seed (off by default).
     * \endif
     */
    bool enabled = false;
    /**
     * \if RUSSIAN
     * \brief Домен с TXT-манифестом (пусто — источник пропускается).
     * \else
     * \brief The domain carrying the TXT manifest (empty — source skipped).
     * \endif
     */
    std::string domain;
};

/**
 * \if RUSSIAN
 * \brief Настройки IRC-rendezvous: сервер, порт, канал.
 * \else
 * \brief IRC-rendezvous settings: server, port, channel.
 * \endif
 */
struct IrcDiscovery
{
    /**
     * \if RUSSIAN
     * \brief Использовать ли IRC (по умолчанию выключен — канал не зарегистрирован).
     * \else
     * \brief Whether to use IRC (off by default — the channel is not registered yet).
     * \endif
     */
    bool enabled = false;
    /**
     * \if RUSSIAN
     * \brief Хост IRC-сервера.
     * \else
     * \brief The IRC server host.
     * \endif
     */
    std::string server;
    /**
     * \if RUSSIAN
     * \brief Порт IRC-сервера (обычно 6667).
     * \else
     * \brief The IRC server port (usually 6667).
     * \endif
     */
    uint16_t port = 6667;
    /**
     * \if RUSSIAN
     * \brief Канал с анонсами (например, "#p33r0x").
     * \else
     * \brief The announcements channel (e.g. "#p33r0x").
     * \endif
     */
    std::string channel;
};

/**
 * \if RUSSIAN
 * \brief Настройки mDNS (LAN): включён ли источник. Реализация — UDP-multicast,
 *        собирается при P33R0X_ENABLE_MDNS.
 * \else
 * \brief mDNS (LAN) settings: whether the source is on. Implementation is UDP
 *        multicast, built with P33R0X_ENABLE_MDNS.
 * \endif
 */
struct MdnsDiscovery
{
    /**
     * \if RUSSIAN
     * \brief Использовать ли mDNS (по умолчанию выключен).
     * \else
     * \brief Whether to use mDNS (off by default).
     * \endif
     */
    bool enabled = false;
};

/**
 * \if RUSSIAN
 * \brief Полная конфигурация бутстрапа: локальный список контактов + настройки
 *        каждого сетевого источника. Читается из YAML (`discovery:` + `bootstrap:`).
 * \else
 * \brief The full bootstrap configuration: the local contact list + per-source
 *        settings. Read from YAML (`discovery:` + `bootstrap:`).
 * \endif
 */
struct BootstrapConfig
{
    /**
     * \if RUSSIAN
     * \brief Локальный список контактов из YAML (`bootstrap:`); первый источник,
     *        если непуст.
     * \else
     * \brief The local contact list from YAML (`bootstrap:`); the first source,
     *        if non-empty.
     * \endif
     */
    std::vector<dht::NodeContact> contacts;
    /**
     * \if RUSSIAN
     * \brief Настройки DNS-seed.
     * \else
     * \brief DNS-seed settings.
     * \endif
     */
    DnsDiscovery dns;
    /**
     * \if RUSSIAN
     * \brief Настройки IRC-rendezvous.
     * \else
     * \brief IRC-rendezvous settings.
     * \endif
     */
    IrcDiscovery irc;
    /**
     * \if RUSSIAN
     * \brief Настройки mDNS (LAN).
     * \else
     * \brief mDNS (LAN) settings.
     * \endif
     */
    MdnsDiscovery mdns;
};

/**
 * \if RUSSIAN
 * \brief Разобрать текст YAML-конфига бутстрапа (секции `discovery` и
 *        `bootstrap`) в BootstrapConfig.
 * \else
 * \brief Parse bootstrap config YAML text (the `discovery` and `bootstrap`
 *        sections) into a BootstrapConfig.
 * \endif
 */
BootstrapConfig parse_bootstrap_config(std::string_view text);

/**
 * \if RUSSIAN
 * \brief Прочитать и разобрать YAML-файл бутстрапа по пути `path`. Пустая
 *        конфигурация, если файл не читается.
 * \else
 * \brief Read and parse the bootstrap YAML file at `path`. Empty configuration
 *        if the file cannot be read.
 * \endif
 */
BootstrapConfig load_bootstrap_config(std::string_view path);

/**
 * \if RUSSIAN
 * \brief Найти начальные контакты бутстрапа: локальный список, затем включённые
 *        сетевые источники по цепочке (DNS -> IRC -> mDNS). Возвращает первый
 *        непустой список или пустой (входить некуда).
 * \else
 * \brief Discover initial bootstrap contacts: the local list, then the enabled
 *        network sources in chain order (DNS -> IRC -> mDNS). Returns the first
 *        non-empty list or empty (nowhere to join).
 * \endif
 */
std::vector<dht::NodeContact> discover(const BootstrapConfig& cfg);

} // namespace p33r0x::bootstrap

#endif // P33R0X_CORE_BOOTSTRAP_BOOTSTRAP_H