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
 * \brief Таблица маршрутизации Kademlia: k-bucket узлов.
 *
 * 256 бакетов по префиксному расстоянию от локального идентификатора
 * (bucket i — узлы, совпадающие с локальным в первых i битах). В бакете не
 * более k узлов; при переполнении вытесняется давно не видевшийся (в
 * настоящей Kademlia перед вытеснением шлётся ping — это уровень транспорта,
 * здесь упрощённая политика). closest_contacts собирает все контакты и
 * сортирует по XOR-расстоянию до цели. Потокобезопасности нет.
 * \else
 * \file
 * \brief A Kademlia routing table: k-bucket of nodes.
 *
 * 256 buckets by prefix distance from the local identifier (bucket i = nodes
 * matching the local ID in the first i bits). A bucket holds at most k nodes;
 * when full, the least recently seen node is evicted (real Kademlia pings
 * before evicting — that is the transport layer; here it is a simplified
 * policy). closest_contacts gathers all contacts and sorts by XOR distance to
 * the target. Not thread-safe.
 * \endif
 */
#ifndef P33R0X_CORE_DHT_ROUTING_TABLE_H
#define P33R0X_CORE_DHT_ROUTING_TABLE_H

#include "dht/endpoint.h"
#include "dht/node_id.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace p33r0x::dht
{

/**
 * \if RUSSIAN
 * \brief Таблица маршрутизации узла DHT (k-buckets).
 * \else
 * \brief A DHT node's routing table (k-buckets).
 * \endif
 */
class RoutingTable
{
public:
    /**
     * \if RUSSIAN
     * \brief Размер бакета по умолчанию (k в Kademlia).
     * \else
     * \brief Default bucket size (Kademlia's k).
     * \endif
     */
    static constexpr std::size_t kDefaultBucketSize = 20;

    /**
     * \if RUSSIAN
     * \brief Число бакетов (по битам идентификатора): 256.
     * \else
     * \brief Number of buckets (per identifier bit): 256.
     * \endif
     */
    static constexpr int kNumBuckets = static_cast<int>(NodeId::kSize) * 8;

    /**
     * \if RUSSIAN
     * \brief Построить таблицу для локального идентификатора, бакет размером k.
     * \else
     * \brief Build a table for the local identifier, bucket size k.
     * \endif
     */
    explicit RoutingTable(NodeId local, std::size_t k = kDefaultBucketSize);

    /**
     * \if RUSSIAN
     * \brief Добавить или обновить узел (отметив «увиденным», обновив адрес).
     *        Возвращает false, если id совпадает с локальным. При переполнении
     *        бакета вытесняется давно не видевшийся узел.
     * \else
     * \brief Add or update a node (marking it seen, updating its address).
     *        Returns false if id equals the local one. When the bucket is full,
     *        the least recently seen node is evicted.
     * \endif
     */
    bool add_node(const NodeId& id, const Endpoint& endpoint = Endpoint{});

    /**
     * \if RUSSIAN
     * \brief Удалить узел (подтверждённо недоступен). Возвращает true, если
     *        узел был в таблице.
     * \else
     * \brief Remove a node (confirmed unreachable). Returns true if the node
     *        was in the table.
     * \endif
     */
    bool remove_node(const NodeId& id);

    /**
     * \if RUSSIAN
     * \brief Известен ли узел таблице.
     * \else
     * \brief Whether the node is known to the table.
     * \endif
     */
    bool known(const NodeId& id) const;

    /**
     * \if RUSSIAN
     * \brief k контактов таблицы, ближайших к `target` (по XOR-расстоянию), от
     *        ближайшего к дальнему. Меньше k, если в таблице меньше узлов.
     * \else
     * \brief The k table contacts closest to `target` (by XOR distance), from
     *        nearest to farthest. Fewer than k if the table holds fewer.
     * \endif
     */
    std::vector<NodeContact> closest_contacts(const NodeId& target, std::size_t k) const;

    /**
     * \if RUSSIAN
     * \brief Все контакты таблицы (порядок не гарантирован).
     * \else
     * \brief All contacts in the table (order not guaranteed).
     * \endif
     */
    std::vector<NodeContact> all_contacts() const;

    /**
     * \if RUSSIAN
     * \brief Всего узлов в таблице.
     * \else
     * \brief Total number of nodes in the table.
     * \endif
     */
    std::size_t size() const { return size_; }

    /**
     * \if RUSSIAN
     * \brief Локальный идентификатор.
     * \else
     * \brief The local identifier.
     * \endif
     */
    const NodeId& local_id() const { return local_; }

    /**
     * \if RUSSIAN
     * \brief Размер бакета k.
     * \else
     * \brief The bucket size k.
     * \endif
     */
    std::size_t bucket_size() const { return k_; }

private:
    /**
     * \if RUSSIAN
     * \brief Запись бакета: идентификатор + адрес + счётчик «последнего визита»
     *        (монотонный, для вытеснения давно не видевшихся).
     * \else
     * \brief A bucket entry: identifier + address + a "last seen" counter
     *        (monotonic, used to evict the least recently seen).
     * \endif
     */
    struct Entry
    {
        /**
         * \if RUSSIAN
         * \brief Идентификатор узла.
         * \else
         * \brief The node identifier.
         * \endif
         */
        NodeId id;
        /**
         * \if RUSSIAN
         * \brief Сетевой адрес узла (обновляется при ре-добавлении).
         * \else
         * \brief The node's network address (updated on re-add).
         * \endif
         */
        Endpoint endpoint;
        /**
         * \if RUSSIAN
         * \brief Монотонный счётчик последнего визита.
         * \else
         * \brief The monotonic last-seen counter.
         * \endif
         */
        uint64_t last_seen = 0;
    };

    /**
     * \if RUSSIAN
     * \brief Индекс бакета для чужого узла (по common_prefix_bits с локальным).
     * \else
     * \brief The bucket index for a foreign node (via common_prefix_bits with
     *        the local ID).
     * \endif
     */
    std::size_t bucket_of(const NodeId& id) const;

    /**
     * \if RUSSIAN
     * \brief Локальный идентификатор.
     * \else
     * \brief The local identifier.
     * \endif
     */
    NodeId local_;
    /**
     * \if RUSSIAN
     * \brief Размер бакета k.
     * \else
     * \brief The bucket size k.
     * \endif
     */
    std::size_t k_;
    /**
     * \if RUSSIAN
     * \brief Бакеты (kNumBuckets штук).
     * \else
     * \brief The buckets (kNumBuckets of them).
     * \endif
     */
    std::vector<std::vector<Entry>> buckets_;
    /**
     * \if RUSSIAN
     * \brief Всего узлов в таблице.
     * \else
     * \brief Total number of nodes in the table.
     * \endif
     */
    std::size_t size_ = 0;
    /**
     * \if RUSSIAN
     * \brief Монотонный счётчик для last_seen.
     * \else
     * \brief Monotonic counter for last_seen.
     * \endif
     */
    uint64_t tick_ = 0;
};

} // namespace p33r0x::dht

#endif // P33R0X_CORE_DHT_ROUTING_TABLE_H