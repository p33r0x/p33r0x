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
 * \brief Транспорт DHT: RPC-вызовы к соседним узлам.
 *
 * Абстракция сети для DhtNode: FIND_NODE (ближайшие к цели узлы), STORE
 * (положить запись), GET (достать запись по ключу). Реализации: in-memory
 * (тесты) и TCP поверх core/net (фаза 2a). DhtNode не знает, как доставляется
 * RPC — только что и куда отправить.
 * \else
 * \file
 * \brief The DHT transport: RPC calls to neighbouring nodes.
 *
 * The network abstraction for DhtNode: FIND_NODE (nodes closest to a
 * target), STORE (put a record), GET (fetch a record by key).
 * Implementations: in-memory (tests) and TCP over core/net (phase 2a).
 * DhtNode does not know how an RPC is delivered — only what to send and
 * where.
 * \endif
 */
#ifndef P33R0X_CORE_DHT_TRANSPORT_H
#define P33R0X_CORE_DHT_TRANSPORT_H

#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "dht/record.h"

#include <cstddef>
#include <vector>

namespace p33r0x::dht
{

/**
 * \if RUSSIAN
 * \brief Интерфейс транспорта DHT (RPC к пирам).
 *
 * Пир задаётся контактом NodeContact (идентификатор + адрес): адрес нужен
 * для соединения, идентификатор — для сверки. Все методы должны быть
 * терпимы к недоступности пира (возвращать пустой ответ / false, а не
 * бросать) — lookup переживает недоступные узлы.
 * \else
 * \brief The DHT transport interface (RPC to peers).
 *
 * A peer is a NodeContact (identifier + address): the address is used to
 * connect, the identifier for verification. All methods must tolerate an
 * unreachable peer (return an empty response / false rather than throw) —
 * lookup must survive offline nodes.
 * \endif
 */
class Transport
{
public:
    /**
     * \if RUSSIAN
     * \brief Виртуальный деструктор.
     * \else
     * \brief Virtual destructor.
     * \endif
     */
    virtual ~Transport() = default;

    /**
     * \if RUSSIAN
     * \brief FIND_NODE: k контактов из таблицы пира, ближайших к `target`
     *        (от ближайшего к дальнему, с адресами). Пусто, если пир недоступен.
     * \else
     * \brief FIND_NODE: the k contacts from the peer's table closest to
     *        `target` (nearest first, with addresses). Empty if the peer is
     *        unreachable.
     * \endif
     */
    virtual std::vector<NodeContact> find_nodes(const NodeContact& peer,
                                                const NodeId&      target,
                                                std::size_t        k) = 0;

    /**
     * \if RUSSIAN
     * \brief STORE: попросить пира положить запись. True — принят.
     * \else
     * \brief STORE: ask the peer to put a record. True — accepted.
     * \endif
     */
    virtual bool store(const NodeContact& peer, const Record& record) = 0;

    /**
     * \if RUSSIAN
     * \brief GET: запросить у пира запись по `key`. True + out — найдена.
     * \else
     * \brief GET: ask the peer for the record with `key`. True + out — found.
     * \endif
     */
    virtual bool get_record(const NodeContact& peer, const NodeId& key, Record& out) = 0;
};

} // namespace p33r0x::dht

#endif // P33R0X_CORE_DHT_TRANSPORT_H