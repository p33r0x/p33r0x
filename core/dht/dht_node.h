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
 * \brief Узел DHT (Kademlia): таблица маршрутизации, локальное хранилище,
 *        store/lookup с репликацией и RPC-обработчики.
 *
 * DhtNode связывает воедино NodeId, RoutingTable, Record и Transport. Он
 * хранит записи, за которые отвечает (входит в k ближайших к ключу среди
 * себя и известных узлов), реплицирует их ближайшим пирам и ищет записи
 * итеративным FIND_NODE + GET. Время — внедряемые часы (каждый узел сверяет
 * срок жизни по своим часам; в тестах подменяются). Потокобезопасен: все
 * публичные методы можно вызывать из нескольких потоков (например, поток
 * обслуживания RPC и фоновый поток поддержки таблицы); мьютекс защищает
 * таблицу и хранилище, а сетевой I/O выполняется вне блокировки, поэтому
 * медленный пир не задерживает диспетч RPC.
 * \else
 * \file
 * \brief A DHT node (Kademlia): routing table, local store, store/lookup with
 *        replication, and RPC handlers.
 *
 * DhtNode ties together NodeId, RoutingTable, Record and Transport. It stores
 * the records it is responsible for (among the k closest to the key, counting
 * itself and the known nodes), replicates them to the closest peers, and finds
 * records with an iterative FIND_NODE + GET. Time is an injected clock (each
 * node checks expiry against its own clock; tests substitute it). Thread-safe:
 * every public method may be called concurrently from several threads (e.g. an
 * RPC-serving thread and a background table-maintenance thread); a mutex guards
 * the table and the store, and network I/O runs outside the lock, so a slow
 * peer does not stall RPC dispatch.
 * \endif
 */
#ifndef P33R0X_CORE_DHT_DHT_NODE_H
#define P33R0X_CORE_DHT_DHT_NODE_H

#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "dht/record.h"
#include "dht/routing_table.h"
#include "dht/transport.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <vector>

namespace p33r0x::dht
{

/**
 * \if RUSSIAN
 * \brief Максимальный размер значения записи, байт.
 *
 * Защита от неаутентифицированного исчерпания памяти (RPC-Store открыт
 * любому пиру): легитимные записи v1 — адресные (десятки байт), 64 КиБ —
 * щедрый потолок. Значение выше — запись отклоняется.
 * \else
 * \brief The maximum stored record value size, bytes.
 *
 * Unauthenticated memory-exhaustion protection (the RPC Store is open to
 * any peer): legitimate v1 records are addr records (tens of bytes), so
 * 64 KiB is a generous ceiling. A larger value is rejected.
 * \endif
 */
inline constexpr std::size_t kMaxRecordValueSize = std::size_t{ 64 } * 1024;

/**
 * \if RUSSIAN
 * \brief Максимум записей в локальном хранилище узла.
 *
 * Капит на число записей (та же модель защиты, что и в ARQ): при заполнении
 * новые ключи отклоняются, существующие — обновляются. Просроченные записи
 * вычищаются при репликации (replicate_stored).
 * \else
 * \brief The maximum number of records in the node's local store.
 *
 * A record-count cap (the same protection model as the ARQ): when full,
 * new keys are rejected while existing ones may still be refreshed.
 * Expired records are purged during replication (replicate_stored).
 * \endif
 */
inline constexpr std::size_t kMaxStoredRecords = 4096;

/**
 * \if RUSSIAN
 * \brief Узел DHT: хранилище записей, репликация и поиск (Kademlia).
 *
 * Роль узла в оверлее — хранить записи, за которые он отвечает, и помогать
 * их искать. Сетевое взаимодействие идёт через абстракцию Transport (in-memory
 * в тестах, TCP поверх core/net в работе); DhtNode не знает, как доставляется
 * RPC. Публичные rpc_* — обработчики входящих запросов от других узлов.
 * \else
 * \brief A DHT node: record store, replication and lookup (Kademlia).
 *
 * The node's role in the overlay is to store the records it is responsible
 * for and to help find them. Network interaction goes through the Transport
 * abstraction (in-memory in tests, TCP over core/net in progress); DhtNode
 * does not know how an RPC is delivered. The public rpc_* are handlers for
 * incoming requests from other nodes.
 * \endif
 */
class DhtNode
{
public:
    /**
     * \if RUSSIAN
     * \brief Часы узла: функция, возвращающая текущее время в unix-мс.
     *        Используется для сверки срока жизни записей; в тестах подменяется
     *        на управляемые. Пустая (nullptr) в конструкторе — системные часы.
     * \else
     * \brief The node's clock: a function returning the current time in
     *        unix-ms. Used to check record expiry; tests substitute a
     *        controllable one. Empty (nullptr) in the constructor means the
     *        system clock.
     * \endif
     */
    using Clock = std::function<uint64_t()>;

    /**
     * \if RUSSIAN
     * \brief Размер бакета и число реплик по умолчанию (k в Kademlia).
     * \else
     * \brief Default bucket size and replica count (Kademlia's k).
     * \endif
     */
    static constexpr std::size_t kDefaultK = RoutingTable::kDefaultBucketSize;

    /**
     * \if RUSSIAN
     * \brief Параллелизм поиска α: сколько узлов опрашивать за раунд.
     * \else
     * \brief Lookup concurrency α: how many nodes to query per round.
     * \endif
     */
    static constexpr std::size_t kDefaultAlpha = 3;

    /**
     * \if RUSSIAN
     * \brief Ограничение числа раундов итеративного поиска (от противоядия
     *        к зацикливанию на графе узлов).
     * \else
     * \brief Cap on the iterative lookup rounds (an anti-loop guard on the
     *        node graph).
     * \endif
     */
    static constexpr int kDefaultMaxRounds = 8;

    /**
     * \if RUSSIAN
     * \brief Построить узел: локальный идентификатор, транспорт, размер k,
     *        часы (пусто — системные) и локальный адрес (пусто — неизвестен).
     * \else
     * \brief Build a node: local identifier, transport, bucket size k, a clock
     *        (empty — the system clock) and the local address (empty — unknown).
     * \endif
     */
    DhtNode(NodeId      local,
            Transport&  transport,
            std::size_t k              = kDefaultK,
            Clock       clock          = nullptr,
            Endpoint    local_endpoint = {});

    /** \if RUSSIAN \brief Копирование запрещено (владеет ссылкой на транспорт). \else \brief Copying is disabled (holds a transport reference). \endif */
    DhtNode(const DhtNode&) = delete;
    /** \if RUSSIAN \brief Копирование запрещено. \else \brief Copying is disabled. \endif */
    DhtNode& operator=(const DhtNode&) = delete;
    /** \if RUSSIAN \brief Перемещение запрещено (идентичность узла). \else \brief Moving is disabled (the node has an identity). \endif */
    DhtNode(DhtNode&&) = delete;
    /** \if RUSSIAN \brief Перемещение запрещено. \else \brief Moving is disabled. \endif */
    DhtNode& operator=(DhtNode&&) = delete;

    /**
     * \if RUSSIAN
     * \brief Добавить соседа (bootstrap или обнаруженный узел) с адресом в
     *        таблицу. Возвращает false, если id совпадает с локальным.
     * \else
     * \brief Add a neighbour (bootstrap or discovered node) with its address to
     *        the table. Returns false if id equals the local one.
     * \endif
     */
    bool add_neighbor(const NodeId& id, const Endpoint& endpoint);

    /**
     * \if RUSSIAN
     * \brief Войти в оверлей: добавить все bootstrap-контакты в таблицу
     *        маршрутизации. Возвращает число добавленных контактов (локальный
     *        идентификатор пропускается). Integration-логика (self-lookup) — позже.
     * \else
     * \brief Join the overlay: add all bootstrap contacts to the routing table.
     *        Returns the number of contacts added (the local identifier is
     *        skipped). Integration logic (self-lookup) comes later.
     * \endif
     */
    std::size_t join(const std::vector<NodeContact>& contacts);

    /**
     * \if RUSSIAN
     * \brief Таблица маршрутизации узла (только чтение). Возвращает внутреннюю
     *        ссылку: не безопасна при одновременной мутации узла (инспекция
     *        однопотоком); операционные методы потокобезопасны.
     * \else
     * \brief The node's routing table (read-only). Returns an internal reference:
     *        not safe under concurrent mutation (single-threaded inspection); the
     *        operational methods are thread-safe.
     * \endif
     */
    const RoutingTable& routing_table() const;

    /**
     * \if RUSSIAN
     * \brief Извест ли узел таблице маршрутизации. Потокобезопасный вариант
     *        (в отличие от routing_table().known): под мьютексом, поэтому его
     *        можно звать из другого потока, пока узел обслуживает запросы.
     * \else
     * \brief Whether the node is known to the routing table. A thread-safe
     *        variant (unlike routing_table().known): taken under the mutex, so
     *        it can be called from another thread while the node serves requests.
     * \endif
     */
    bool has_neighbor(const NodeId& id) const;

    /**
     * \if RUSSIAN
     * \brief Локальный идентификатор узла.
     * \else
     * \brief The node's local identifier.
     * \endif
     */
    const NodeId& local_id() const;

    /**
     * \if RUSSIAN
     * \brief Локальный сетевой адрес узла (пусто, если не задан).
     * \else
     * \brief The node's local network address (empty if not set).
     * \endif
     */
    const Endpoint& local_endpoint() const;

    /**
     * \if RUSSIAN
     * \brief Положить запись: если узел отвечает за ключ (входит в k ближайших
     *        к нему среди себя и известных узлов) — класть локально; реплицировать
     *        на k ближайших пиров через транспорт. Истёкшие записи отклоняются.
     *        Возвращает число пиров, принявших STORE (без учёта локальной копии).
     * \else
     * \brief Put a record: if the node is responsible for the key (among the k
     *        closest to it, counting itself and the known nodes) — store it
     *        locally; replicate to the k closest peers via the transport.
     *        Expired records are rejected. Returns the number of peers that
     *        accepted the STORE (excluding the local copy).
     * \endif
     */
    std::size_t store(const Record& record);

    /**
     * \if RUSSIAN
     * \brief Найти запись по ключу: сначала локальное хранилище, затем
     *        итеративный поиск (FIND_NODE к ближайшим неизвестным узлам, затем
     *        GET у k ближайших известных). Возвращает первую неистёкшую запись
     *        или std::nullopt. Подпись не проверяет — это делает потребитель.
     * \else
     * \brief Find a record by key: first the local store, then an iterative
     *        lookup (FIND_NODE to the closest not-yet-known nodes, then GET
     *        from the k closest known ones). Returns the first non-expired
     *        record or std::nullopt. Does not verify the signature — that is
     *        the consumer's job.
     * \endif
     */
    std::optional<Record> lookup(const NodeId& key);

    /**
     * \if RUSSIAN
     * \brief Есть ли запись с таким ключом в локальном хранилище.
     * \else
     * \brief Whether the local store holds a record with this key.
     * \endif
     */
    bool has_local(const NodeId& key) const;

    /**
     * \if RUSSIAN
     * \brief Указатель на локальную запись по ключу или nullptr (без проверки
     *        срока жизни — срок проверяет вызывающий при необходимости). Указатель
     *        во внутреннее хранилище: не безопасен при одновременной мутации
     *        (инспекция однопотоком); для потокобезопасного чтения — lookup().
     * \else
     * \brief Pointer to the local record by key or nullptr (no expiry check —
     *        the caller checks expiry if needed). Points into the internal store:
     *        not safe under concurrent mutation (single-threaded inspection); for
     *        a thread-safe read use lookup().
     * \endif
     */
    const Record* find_local(const NodeId& key) const;

    /**
     * \if RUSSIAN
     * \brief Число записей в локальном хранилище.
     * \else
     * \brief Number of records in the local store.
     * \endif
     */
    std::size_t local_record_count() const;

    /**
     * \if RUSSIAN
     * \brief RPC FIND_NODE: k контактов таблицы, ближайших к target (от
     *        ближайшего, с адресами).
     * \else
     * \brief RPC FIND_NODE: the k table contacts closest to target (nearest
     *        first, with addresses).
     * \endif
     */
    std::vector<NodeContact> rpc_find_nodes(const NodeId& target, std::size_t k) const;

    /**
     * \if RUSSIAN
     * \brief RPC STORE: принять запись от пира. True — принята (не истекла).
     *        DHT — хранилище, поэтому ответственность не перепроверяется.
     * \else
     * \brief RPC STORE: accept a record from a peer. True — accepted (not
     *        expired). The DHT is a store, so responsibility is not re-checked.
     * \endif
     */
    bool rpc_store(const Record& record);

    /**
     * \if RUSSIAN
     * \brief RPC GET: отдать локальную запись по ключу. True + out — найдена
     *        и не истекла.
     * \else
     * \brief RPC GET: return the local record by key. True + out — found and
     *        not expired.
     * \endif
     */
    bool rpc_get(const NodeId& key, Record& out) const;

    /**
     * \if RUSSIAN
     * \brief Активное обслуживание таблицы маршрутизации: случайная цель и
     *        итеративный опрос известных узлов, ближайших к ней; обнаруженные
     *        добавляются в таблицу (переполненный бакет вытесняет давно не
     *        видевшийся узел). Сетевой I/O — вне блокировки (медленный пир не
     *        задерживает диспетч RPC). Потокобезопасно. Возвращает число новых
     *        узлов.
     * \else
     * \brief Actively maintain the routing table: a random target and iterative
     *        queries to the known nodes closest to it; discovered nodes are added
     *        to the table (a full bucket evicts the least recently seen node).
     *        Network I/O runs outside the lock (a slow peer does not stall RPC
     *        dispatch). Thread-safe. Returns the number of newly discovered
     *        nodes.
     * \endif
     */
    std::size_t refresh();

    /**
     * \if RUSSIAN
     * \brief Активное поддержание хранимых записей: для каждой неистёкшей
     *        записи локального хранилища заново реплицирует её на k ближайших
     *        ответственных узлов (через транспорт), чтобы запись оставалась
     *        доступной, даже если исходные реплики offline. Истёкшие записи
     *        пропускаются. Сетевой I/O — вне блокировки. Потокобезопасно.
     *        Возвращает суммарное число принятых пиром STORE.
     * \else
     * \brief Active maintenance of stored records: for each non-expired record
     *        in the local store, re-replicates it to the k closest responsible
     *        nodes (via the transport) so the record stays available even if the
     *        original replicas went offline. Expired records are skipped. Network
     *        I/O runs outside the lock. Thread-safe. Returns the total number of
     *        STOREs accepted by peers.
     * \endif
     */
    std::size_t replicate_stored();

private:
    /**
     * \if RUSSIAN
     * \brief Итеративный сбор контактов, близких к ключу: раунды FIND_NODE к α
     *        ещё не опрошенным известным узлам; обнаруженные добавляются в
     *        таблицу и в `known` (id -> адрес). Останавливается, когда новых
     *        узлов нет или исчерпан лимит раундов.
     * \else
     * \brief Iteratively gather contacts close to the key: rounds of FIND_NODE
     *        to the α not-yet-queried known nodes; discovered nodes are added to
     *        the table and to `known` (id -> address). Stops when there are no
     *        new nodes or the round limit is reached.
     * \endif
     */
    void discover_peers(const NodeId& key, std::map<NodeId, Endpoint>& known, std::set<NodeId>& contacted);

    /**
     * \if RUSSIAN
     * \brief GET у k ближайших к ключу известных контактов; первая неистёкшая
     *        запись с совпадающим ключом — результат, иначе std::nullopt.
     * \else
     * \brief GET from the k known contacts closest to the key; the first
     *        non-expired record with a matching key is the result, otherwise
     *        std::nullopt.
     * \endif
     */
    std::optional<Record> fetch_from_closest(const NodeId&                     key,
                                             const std::map<NodeId, Endpoint>& known,
                                             uint64_t                          now) const;

    /**
     * \if RUSSIAN
     * \brief Локальный идентификатор узла.
     * \else
     * \brief The node's local identifier.
     * \endif
     */
    NodeId local_;
    /**
     * \if RUSSIAN
     * \brief Транспорт для RPC к пирам (владелец не передаётся).
     * \else
     * \brief Transport for RPC to peers (ownership is not transferred).
     * \endif
     */
    Transport& transport_;
    /**
     * \if RUSSIAN
     * \brief Таблица маршрутизации (k-buckets).
     * \else
     * \brief The routing table (k-buckets).
     * \endif
     */
    RoutingTable table_;
    /**
     * \if RUSSIAN
     * \brief Локальное хранилище записей по ключу.
     * \else
     * \brief The local record store, by key.
     * \endif
     */
    std::map<NodeId, Record> local_store_;
    /**
     * \if RUSSIAN
     * \brief Размер бакета и число реплик k.
     * \else
     * \brief The bucket size and replica count k.
     * \endif
     */
    std::size_t k_;
    /**
     * \if RUSSIAN
     * \brief Часы узла (всегда заданы: конструктор подставляет системные).
     * \else
     * \brief The node's clock (always set: the constructor substitutes the
     *        system clock).
     * \endif
     */
    Clock clock_;
    /**
     * \if RUSSIAN
     * \brief Локальный сетевой адрес узла (может быть пустым).
     * \else
     * \brief The node's local network address (may be empty).
     * \endif
     */
    Endpoint local_endpoint_;
    /**
     * \if RUSSIAN
     * \brief Мьютекс: защищает table_ и local_store_. Сетевой I/O выполняется
     *        вне его блокировки (см. store/lookup/discover_peers/refresh).
     * \else
     * \brief The mutex: guards table_ and local_store_. Network I/O runs outside
     *        the lock (see store/lookup/discover_peers/refresh).
     * \endif
     */
    mutable std::mutex mutex_;
};

} // namespace p33r0x::dht

#endif // P33R0X_CORE_DHT_DHT_NODE_H