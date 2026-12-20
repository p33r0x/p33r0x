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
 * \brief Хранилище guard-реле onion-цепочки и их подбор (ONION.md §11).
 *
 * Guard — реле первого хопы, выбранные заранее и держимые в файле состояния
 * (паттерн ContactStore): полный набор {node_id, pub, onion_addr,
 * advertised_ip, selected_ms}, чтобы цепочка строилась без повторного поиска.
 * ensure_guards обновляет набор: выбрасывает просроченные (TTL), добирает до
 * цели N самодостаточным разрешением onion-дескрипторов реле из DHT
 * (resolve_onion_descriptor) и /24-разнообразным выбором (select_onion_hops).
 * Сэмплинг самих реле из DHT (какие node_id пробовать) — на вызывающей
 * стороне (bootstrap/DNS-seed; шаг 8 в p33r0x-ctl).
 * \else
 * \file
 * \brief The onion chain's guard-relay store and selection (ONION.md sec. 11).
 *
 * A guard is a first-hop relay chosen in advance and kept in a state file (the
 * ContactStore pattern): the full set {node_id, pub, onion_addr,
 * advertised_ip, selected_ms}, so the chain is built without re-lookup.
 * ensure_guards refreshes the set: drops the expired (TTL), tops up to the
 * target N by self-contained resolution of the relays' onion descriptors from
 * the DHT (resolve_onion_descriptor) and the /24-diverse selection
 * (select_onion_hops). Sampling the relays themselves from the DHT (which
 * node_ids to try) is on the caller's side (bootstrap/DNS-seed; step 8 in
 * p33r0x-ctl).
 * \endif
 */
#ifndef P33R0X_CORE_ONION_GUARD_STORE_H
#define P33R0X_CORE_ONION_GUARD_STORE_H

#include "dht/dht_node.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "identity/error.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace p33r0x::onion
{

/**
 * \if RUSSIAN
 * \brief Целевой размер набора guard'ов по умолчанию (ONION.md §11: небольшой
 *        набор, ~3).
 * \else
 * \brief The default guard set size (ONION.md sec. 11: a small set, ~3).
 * \endif
 */
inline constexpr std::size_t kDefaultGuardCount = 3;

/**
 * \if RUSSIAN
 * \brief TTL guard'а по умолчанию: 7 дней (набор стабилен, обновляется редко;
 *        ONION.md §11 — дни-недели).
 * \else
 * \brief The default guard TTL: 7 days (the set is stable, refreshed rarely;
 *        ONION.md sec. 11 — days to weeks).
 * \endif
 */
inline constexpr uint64_t kDefaultGuardTtlMs = 604'800'000;

/**
 * \if RUSSIAN
 * \brief Guard-реле: полный набор для построения цепочки без повторного поиска
 *        + время выбора (для TTL). Значение-тип (копируется).
 * \else
 * \brief A guard relay: the full set for building a chain without re-lookup +
 *        the selection time (for the TTL). A value type (copied).
 * \endif
 */
struct OnionGuard
{
    /** \if RUSSIAN \brief node_id реле (= ключ DHT и адрес дескриптора). \else \brief The relay's node_id (= the DHT key and the descriptor address). \endif */
    dht::NodeId node_id;
    /** \if RUSSIAN \brief Публичный ключ реле: raw x||y, 128 байт (wire-формат). \else \brief The relay's public key: raw x||y, 128 bytes (wire format). \endif */
    std::vector<uint8_t> pub;
    /** \if RUSSIAN \brief Onion-адрес реле (host:port его onion-порта) — next-hop для клиента. \else \brief The relay's onion address (host:port of its onion port) — the next hop for the client. \endif */
    dht::Endpoint onion_addr;
    /** \if RUSSIAN \brief Публичный IP реле — для /24-разнообразия выбора. \else \brief The relay's public IP — for /24 diversity of the selection. \endif */
    std::string advertised_ip;
    /** \if RUSSIAN \brief Время выбора, unix-мс (точка отсчёта TTL). \else \brief The selection time, unix-ms (the TTL reference point). \endif */
    uint64_t selected_ms = 0;
};

/**
 * \if RUSSIAN
 * \brief Локальное хранилище guard'ов.
 *
 * Текстовый файл, по одному guard'у в строке:
 *   node_id-hex \\t pub-hex \\t onion_host \\t onion_port \\t advertised_ip
 *   \\t selected_ms
 * Пустые строки и строки на '#' игнорируются. Повреждённая строка —
 * IdentityError (паттерн ContactStore).
 * \else
 * \brief A local store of guards.
 *
 * A text file, one guard per line:
 *   node_id-hex \\t pub-hex \\t onion_host \\t onion_port \\t advertised_ip
 *   \\t selected_ms
 * Empty lines and lines starting with '#' are ignored. A damaged line throws
 * IdentityError (the ContactStore pattern).
 * \endif
 */
class GuardStore
{
public:
    /**
     * \if RUSSIAN
     * \brief Загрузить из файла; false — если файла нет.
     *
     * Бросает IdentityError на повреждённых данных.
     * \else
     * \brief Load from a file; false if the file does not exist.
     *
     * Throws IdentityError on corrupted data.
     * \endif
     */
    bool load(const std::string& path);

    /**
     * \if RUSSIAN
     * \brief Сохранить в файл (перезаписав существующий).
     * \else
     * \brief Save to a file (overwriting any existing one).
     * \endif
     */
    bool save(const std::string& path) const;

    /** \if RUSSIAN \brief Все guard'ы в порядке вставки. \else \brief All guards in insertion order. \endif */
    const std::vector<OnionGuard>& guards() const { return guards_; }

    /** \if RUSSIAN \brief Число guard'ов. \else \brief Number of guards. \endif */
    std::size_t size() const { return guards_.size(); }

    /**
     * \if RUSSIAN
     * \brief Выбросить guard'ы старше ttl_ms на момент now_ms (возраст
     *        отсчитывается от selected_ms; выбранные в будущем — возраст 0).
     * \else
     * \brief Drop guards older than ttl_ms as of now_ms (the age counts from
     *        selected_ms; ones selected in the future have age 0).
     * \endif
     */
    void drop_expired(uint64_t now_ms, uint64_t ttl_ms);

    /**
     * \if RUSSIAN
     * \brief Добавить или заменить guard по node_id (на месте).
     * \else
     * \brief Add or replace a guard by node_id (in place).
     * \endif
     */
    void add(OnionGuard guard);

    /**
     * \if RUSSIAN
     * \brief Есть ли guard с таким node_id.
     * \else
     * \brief Whether a guard with this node_id is present.
     * \endif
     */
    bool contains(const dht::NodeId& node_id) const;

private:
    /**
     * \if RUSSIAN
     * \brief Guard'ы в порядке вставки.
     * \else
     * \brief Guards in insertion order.
     * \endif
     */
    std::vector<OnionGuard> guards_;
};

/**
 * \if RUSSIAN
 * \brief Обновить набор guard'ов в store (только в памяти; load/save — на
 *        вызывающем): выбросить просроченные, а если их меньше n — добрать.
 *
 * Кандидаты: для каждого node_id из known_relays — самодостаточное разрешение
 * onion-дескриптора из DHT (resolve_onion_descriptor: подпись + node_id(pub) +
 * срок; уже имеющиеся в store пропускаются; ошибка транспорта — пропуск
 * кандидата). Выбор — /24-разнообразный (select_onion_hops) из разрешённых,
 * selected_ms = now_ms. Возвращает итоговый набор (копию). Бросает
 * IdentityError от store-операций; NetError из DHT не пробрасывает.
 * \else
 * \brief Refresh the guard set in store (in memory only; load/save are on the
 *        caller): drop the expired, and if fewer than n — top up.
 *
 * Candidates: for each node_id in known_relays — a self-contained resolution of
 * the onion descriptor from the DHT (resolve_onion_descriptor: signature +
 * node_id(pub) + expiry; those already in the store are skipped; a transport
 * error skips the candidate). The selection is /24-diverse
 * (select_onion_hops) from the resolved ones, selected_ms = now_ms. Returns the
 * final set (a copy). Throws IdentityError from the store operations; does not
 * propagate NetError from the DHT.
 * \endif
 */
std::vector<OnionGuard> ensure_guards(dht::DhtNode&                   node,
                                      const std::vector<dht::NodeId>& known_relays,
                                      GuardStore&                     store,
                                      std::size_t                     n,
                                      uint64_t                        ttl_ms,
                                      uint64_t                        now_ms);

} // namespace p33r0x::onion

#endif // P33R0X_CORE_ONION_GUARD_STORE_H