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
 * \brief mDNS/LAN-обнаружение: самописный multicast-маяк (PLAN §5.8).
 *
 * Вспомогательный способ войти в оверлей в локальной сети: узел держит
 * multicast-маяк (периодически анонсирует себя и отвечает на запросы), а
 * клиент за ограниченное время собирает анонсы соседей. Свой бинарный протокол
 * в отдельную multicast-группу/порт (не 5353) — нет конфликтов с системным
 * mDNS/avahi и его cache-flush-семантики, ноль внешних зависимостей, тот же
 * код переносим на Android.
 *
 * Пакет: `{magic u32, version u8, type u8, ...}`; type = Announce (несёт
 * `{node_id, host, port}`) или Query («кто здесь?», ответ — одиночный
 * Announce отправителю). Анонсы не подписываются: обнаружение доставляет лишь
 * кандидатов, доверие — сверка отпечатка в handshake (§3.4/§5.8).
 *
 * Формат пакета — чистые функции (собирается/разбирается без сети), поэтому
 * проверяется юнит-тестами. `MdnsBeacon` — непрерывный маяк узла,
 * `mdns_discover` — разовая выборка соседей для бутстрапа.
 * \else
 * \file
 * \brief mDNS/LAN discovery: a self-contained multicast beacon (PLAN §5.8).
 *
 * An auxiliary way to join the overlay on a local network: a node runs a
 * multicast beacon (periodically announces itself and answers queries), and a
 * client collects neighbours' announcements for a bounded time. A private
 * binary protocol on a separate multicast group/port (not 5353) — no clashes
 * with the system mDNS/avahi or its cache-flush semantics, zero external
 * dependencies, and the same code is portable to Android.
 *
 * Packet: `{magic u32, version u8, type u8, ...}`; type = Announce (carries
 * `{node_id, host, port}`) or Query ("who is here?", answered with a unicast
 * Announce to the sender). Announcements are unsigned: discovery delivers only
 * candidates, trust comes from fingerprint verification in the handshake
 * (§3.4/§5.8).
 *
 * The packet format is pure functions (built/parsed without a network), so it
 * is unit-tested. `MdnsBeacon` is a node's continuous beacon, `mdns_discover`
 * is a one-shot neighbour sweep for bootstrap.
 * \endif
 */
#ifndef P33R0X_CORE_BOOTSTRAP_MDNS_H
#define P33R0X_CORE_BOOTSTRAP_MDNS_H

#include "dht/endpoint.h"
#include "dht/node_id.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace p33r0x::bootstrap
{

/**
 * \if RUSSIAN
 * \brief Магическое число в начале каждого пакета маяка (идентифицирует
 *        протокол p33r0x и отсеивает чужой UDP-трафик на порту).
 * \else
 * \brief Magic number at the start of every beacon packet (identifies the
 *        p33r0x protocol and filters out foreign UDP traffic on the port).
 * \endif
 */
inline constexpr uint32_t kMdnsMagic = 0x50335258;

/**
 * \if RUSSIAN
 * \brief Версия протокола пакета (для эволюции формата).
 * \else
 * \brief Packet protocol version (for format evolution).
 * \endif
 */
inline constexpr uint8_t kMdnsVersion = 1;

/**
 * \if RUSSIAN
 * \brief Multicast-группа маяка (административно-область 239.0.0.0/8,
 *        вне диапазона системного mDNS).
 * \else
 * \brief The beacon's multicast group (administrative scope 239.0.0.0/8,
 *        outside the system mDNS range).
 * \endif
 */
inline constexpr std::string_view kMdnsMulticastGroup = "239.192.0.251";

/**
 * \if RUSSIAN
 * \brief Multicast-порт маяка (не 5353 — чтобы не пересекаться с системным
 *        mDNS).
 * \else
 * \brief The beacon's multicast port (not 5353 — to avoid clashing with the
 *        system mDNS).
 * \endif
 */
inline constexpr uint16_t kMdnsMulticastPort = 4201;

/**
 * \if RUSSIAN
 * \brief Кап таблицы пиров маяка/дискавери: LAN-флуд с уникальными node_id
 *        не растит таблицу сверх капа (аудит L5). Сверх капа новые записи
 *        отклоняются; существующие (повторный анонс) — обновляются.
 * \else
 * \brief The peer-table cap of the beacon/discovery: a LAN flood with unique
 *        node ids cannot grow the table beyond the cap (audit L5). New
 *        entries beyond the cap are rejected; existing ones (re-announce)
 *        still refresh.
 * \endif
 */
inline constexpr std::size_t kMaxPeers = 1024;

/**
 * \if RUSSIAN
 * \brief Интервал периодического переанонса маяка, мс.
 * \else
 * \brief The beacon's periodic re-announce interval, ms.
 * \endif
 */
inline constexpr uint64_t kDefaultAnnounceIntervalMs = 10000;

/**
 * \if RUSSIAN
 * \brief Время жизни услышанного пира в списке маяка, мс (пир устаревает,
 *        если не переанонсировался за это время).
 * \else
 * \brief Lifetime of a heard peer in the beacon's list, ms (a peer goes stale
 *        if it has not re-announced within this time).
 * \endif
 */
inline constexpr uint64_t kDefaultPeerTtlMs = 60000;

/**
 * \if RUSSIAN
 * \brief Сколько времени mdns_discover ждёт ответы на запрос, мс.
 * \else
 * \brief How long mdns_discover waits for query answers, ms.
 * \endif
 */
inline constexpr uint64_t kDefaultDiscoverTimeoutMs = 3000;

/**
 * \if RUSSIAN
 * \brief Тип пакета маяка.
 * \else
 * \brief The type of a beacon packet.
 * \endif
 */
enum class MdnsType : uint8_t
{
    /**
     * \if RUSSIAN
     * \brief Анонс узла: неёт `{node_id, host, port}`.
     * \else
     * \brief A node announcement: carries `{node_id, host, port}`.
     * \endif
     */
    Announce = 1,
    /**
     * \if RUSSIAN
     * \brief Запрос «кто здесь?»: ответ — одиночный Announce отправителю.
     * \else
     * \brief A "who is here?" query: answered with a unicast Announce to the
     *        sender.
     * \endif
     */
    Query = 2
};

/**
 * \if RUSSIAN
 * \brief Разобранный пакет маяка.
 * \else
 * \brief A parsed beacon packet.
 * \endif
 */
struct MdnsMessage
{
    /**
     * \if RUSSIAN
     * \brief Тип пакета (Announce или Query).
     * \else
     * \brief The packet type (Announce or Query).
     * \endif
     */
    MdnsType type = MdnsType::Query;
    /**
     * \if RUSSIAN
     * \brief Контакт узла; заполнен при type == Announce.
     * \else
     * \brief The node contact; filled when type == Announce.
     * \endif
     */
    dht::NodeContact contact;
};

/**
 * \if RUSSIAN
 * \brief Разобрать бинарный пакет маяка в MdnsMessage.
 *
 * Ложь при несовпадении magic/version, неизвестном type или нехватке данных
 * (в том числе для полей Announce); `out` не меняется при ошибке.
 * \else
 * \brief Parse a binary beacon packet into an MdnsMessage.
 *
 * False on a magic/version mismatch, an unknown type, or insufficient data
 * (including for the Announce fields); `out` is left unchanged on error.
 * \endif
 */
bool decode_mdns_message(std::span<const uint8_t> data, MdnsMessage& out);

/**
 * \if RUSSIAN
 * \brief Собрать бинарный пакет-аннонс `{magic, ver, Announce, node_id,
 *        host_len, host, port}` (зеркало decode_mdns_message).
 * \else
 * \brief Build a binary announcement packet
 *        `{magic, ver, Announce, node_id, host_len, host, port}` (mirror of
 *        decode_mdns_message).
 * \endif
 */
std::vector<uint8_t> encode_announce(const dht::NodeContact& contact);

/**
 * \if RUSSIAN
 * \brief Собрать бинарный пакет-запрос `{magic, ver, Query}` (зеркало
 *        decode_mdns_message).
 * \else
 * \brief Build a binary query packet `{magic, ver, Query}` (mirror of
 *        decode_mdns_message).
 * \endif
 */
std::vector<uint8_t> encode_query();

/**
 * \if RUSSIAN
 * \brief Непрерывный multicast-маяк узла: периодически анонсует себя,
 *        отвечает одиночными анонсами на запросы соседей и копит услышанных
 *        пиров (с устареванием по TTL).
 *
 * Работает в собственном потоке (start/stop). `interface` — необязательное
 * имя/адрес интерфейса для join и отправки (пусто — интерфейс ядра по
 * умолчанию). Не копируется (владеет сокетом и потоком).
 * \else
 * \brief A node's continuous multicast beacon: periodically announces itself,
 *        answers neighbours' queries with unicast announcements, and keeps
 *        heard peers (expiring them by TTL).
 *
 * Runs in its own thread (start/stop). `interface` is an optional interface
 * name/address for join and send (empty — the kernel default interface).
 * Non-copyable (owns the socket and thread).
 * \endif
 */
class MdnsBeacon
{
public:
    /**
     * \if RUSSIAN
     * \brief Построить маяк: локальный контакт, интерфейс (пусто — по
     *        умолчанию), интервал переанонса и TTL пиров, мс.
     * \else
     * \brief Build a beacon: the local contact, the interface (empty — kernel
     *        default), the re-announce interval and the peer TTL, ms.
     * \endif
     */
    MdnsBeacon(dht::NodeId   local_id,
               dht::Endpoint local_endpoint,
               std::string   interface            = "",
               uint64_t      announce_interval_ms = kDefaultAnnounceIntervalMs,
               uint64_t      peer_ttl_ms          = kDefaultPeerTtlMs);

    /**
     * \if RUSSIAN
     * \brief Останавливает маяк (идемпотентно); ждёт поток.
     * \else
     * \brief Stops the beacon (idempotent); joins the thread.
     * \endif
     */
    ~MdnsBeacon();

    /**
     * \if RUSSIAN
     * \brief Копирование запрещено (владеет сокетом и потоком).
     * \else
     * \brief Copying is disabled (owns the socket and thread).
     * \endif
     */
    MdnsBeacon(const MdnsBeacon&) = delete;
    /**
     * \if RUSSIAN
     * \brief Копирование запрещено.
     * \else
     * \brief Copying is disabled.
     * \endif
     */
    MdnsBeacon& operator=(const MdnsBeacon&) = delete;

    /**
     * \if RUSSIAN
     * \brief Создать сокет, войти в группу и запустить поток маяка. Бросает
     *        NetError, если сокет/группа недоступны.
     * \else
     * \brief Create the socket, join the group and start the beacon thread.
     *        Throws NetError if the socket/group is unavailable.
     * \endif
     */
    void start();

    /**
     * \if RUSSIAN
     * \brief Остановить маяк: флаг + ожидание потока. Идемпотентен.
     * \else
     * \brief Stop the beacon: a flag + joining the thread. Idempotent.
     * \endif
     */
    void stop();

    /**
     * \if RUSSIAN
     * \brief Текущие свежие пиры, услышанные маяком (без устаревших).
     * \else
     * \brief The current fresh peers the beacon has heard (stale ones
     *        excluded).
     * \endif
     */
    std::vector<dht::NodeContact> peers() const;

private:
    /**
     * \if RUSSIAN
     * \brief Цикл потока: переанонс по расписанию + приём/обработка пакетов
     *        (с таймаутом приёма, чтобы вовремя видеть флаг остановки).
     * \else
     * \brief The thread loop: scheduled re-announce + receive/handle packets
     *        (with a receive timeout so the stop flag is noticed in time).
     * \endif
     */
    void run();

    /**
     * \if RUSSIAN
     * \brief Обработать один принятый пакет: чужой Announce — записать пира,
     *        Query — ответить анонсом в группу (как mDNS-ответы, без
     *        неоднозначности unicast на общем порту). Свои пакеты (свой
     *        node_id) игнорируются.
     * \else
     * \brief Handle one received packet: a foreign Announce records a peer, a
     *        Query is answered with an announcement to the group (as mDNS
     *        answers do, avoiding unicast ambiguity on the shared port). Own
     *        packets (own node_id) are ignored.
     * \endif
     */
    void handle_packet(const uint8_t* data, std::size_t len);

    /**
     * \if RUSSIAN
     * \brief Дескриптор multicast-сокета (-1 если не создан).
     * \else
     * \brief The multicast socket descriptor (-1 if not created).
     * \endif
     */
    int fd_ = -1;
    /**
     * \if RUSSIAN
     * \brief Локальный идентификатор узла (для отсева своих пакетов).
     * \else
     * \brief The local node identifier (to filter out own packets).
     * \endif
     */
    dht::NodeId local_id_;
    /**
     * \if RUSSIAN
     * \brief Локальный контакт (хост/порт, анонсируемый соседям).
     * \else
     * \brief The local contact (host/port announced to neighbours).
     * \endif
     */
    dht::Endpoint local_endpoint_;
    /**
     * \if RUSSIAN
     * \brief Интерфейс для join/отправки (пусто — по умолчанию).
     * \else
     * \brief The interface for join/send (empty — kernel default).
     * \endif
     */
    std::string interface_;
    /**
     * \if RUSSIAN
     * \brief Интервал периодического переанонса, мс.
     * \else
     * \brief The periodic re-announce interval, ms.
     * \endif
     */
    uint64_t announce_interval_ms_;
    /**
     * \if RUSSIAN
     * \brief Время жизни пиров, мс.
     * \else
     * \brief The peer lifetime, ms.
     * \endif
     */
    uint64_t peer_ttl_ms_;
    /**
     * \if RUSSIAN
     * \brief Поток маяка.
     * \else
     * \brief The beacon thread.
     * \endif
     */
    std::thread thread_;
    /**
     * \if RUSSIAN
     * \brief Флаг «маяк работает» (атомарный; stop() его ставит).
     * \else
     * \brief The "beacon is running" flag (atomic; stop() sets it).
     * \endif
     */
    std::atomic<bool> stop_{ false };
    /**
     * \if RUSSIAN
     * \brief Мьютекс списка пиров (пишет поток, читает peers()).
     * \else
     * \brief The peers-list mutex (the thread writes, peers() reads).
     * \endif
     */
    mutable std::mutex mutex_;
    /**
     * \if RUSSIAN
     * \brief Услышанные пиры с временем последнего анонса.
     * \else
     * \brief Heard peers with their last-announcement time.
     * \endif
     */
    std::map<dht::NodeId, std::pair<dht::Endpoint, uint64_t>> peers_;
};

/**
 * \if RUSSIAN
 * \brief Разово собрать контакты соседей по LAN: войти в группу, рассылат
 *        Query и собирать Announce в течение `timeout_ms`. Пустой список при
 *        любой ошибке (нет multicast-интерфейса и т.п.) — функция не бросает.
 *
 * `interface` — необязательный интерфейс для join/отправки (пусто — по
 * умолчанию); в тестах передаётся loopback.
 * \else
 * \brief Collect neighbours' contacts on the LAN in one shot: join the group,
 *        send a Query and collect Announce for `timeout_ms`. An empty list on
 *        any error (no multicast interface, etc.) — the function does not
 *        throw.
 *
 * `interface` is an optional interface for join/send (empty — kernel default);
 * tests pass the loopback.
 * \endif
 */
std::vector<dht::NodeContact> mdns_discover(const std::string& interface = "",
                                            uint64_t timeout_ms = kDefaultDiscoverTimeoutMs);

} // namespace p33r0x::bootstrap

#endif // P33R0X_CORE_BOOTSTRAP_MDNS_H