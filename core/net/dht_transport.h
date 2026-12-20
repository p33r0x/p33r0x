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
 * \brief DHT-транспорт поверх TCP: клиент (TcpTransport) и сервер (DhtTcpServer).
 *
 * Конкретная реализация абстракции dht::Transport над net::TcpConnection.
 * Клиент на каждый RPC открывает соединение (подключить -> запрос -> ответ ->
 * закрыть); недоступный пир даёт пустой ответ / false, а не исключение.
 * Сервер слушает TcpListener и диспетчеризует входящие RPC в rpc_*-обработчики
 * DhtNode. Кадр: [msg_type u8][body] поверх фрейминга [u32 LE][payload].
 * \else
 * \file
 * \brief The DHT transport over TCP: client (TcpTransport) and server
 *        (DhtTcpServer).
 *
 * A concrete dht::Transport implementation over net::TcpConnection. The client
 * opens a connection per RPC (connect -> request -> response -> close); an
 * unreachable peer yields an empty answer / false, not an exception. The server
 * listens on a TcpListener and dispatches incoming RPCs to the DhtNode's rpc_*
 * handlers. Frame: [msg_type u8][body] over the [u32 LE][payload] framing.
 * \endif
 */
#ifndef P33R0X_CORE_NET_DHT_TRANSPORT_H
#define P33R0X_CORE_NET_DHT_TRANSPORT_H

#include "crypto/gost.h"
#include "dht/dht_node.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "dht/record.h"
#include "dht/transport.h"
#include "net/tcp.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace p33r0x::net
{

/**
 * \if RUSSIAN
 * \brief Типы сообщений RPC-протокола DHT поверх TCP.
 * \else
 * \brief Message types of the DHT-over-TCP RPC protocol.
 * \endif
 */
enum class DhtRpcType : uint8_t
{
    /**
     * \if RUSSIAN
     * \brief Запрос: k контактов, ближайших к цели (цель + k).
     * \else
     * \brief Request: the k contacts closest to a target (target + k).
     * \endif
     */
    FindNodeReq = 1,
    /**
     * \if RUSSIAN
     * \brief Ответ на FIND_NODE: список контактов.
     * \else
     * \brief FIND_NODE response: a list of contacts.
     * \endif
     */
    FindNodeResp = 2,
    /**
     * \if RUSSIAN
     * \brief Запрос: положить запись (запись в wire-формате).
     * \else
     * \brief Request: put a record (the record in wire format).
     * \endif
     */
    StoreReq = 3,
    /**
     * \if RUSSIAN
     * \brief Ответ на STORE: принята ли запись.
     * \else
     * \brief STORE response: whether the record was accepted.
     * \endif
     */
    StoreResp = 4,
    /**
     * \if RUSSIAN
     * \brief Запрос: достать запись по ключу.
     * \else
     * \brief Request: fetch a record by key.
     * \endif
     */
    GetReq = 5,
    /**
     * \if RUSSIAN
     * \brief Ответ на GET: найдена ли запись (+ она, если найдена).
     * \else
     * \brief GET response: whether a record was found (+ it, if found).
     * \endif
     */
    GetResp = 6,
    /**
     * \if RUSSIAN
     * \brief Явный отказ: версия запроса вне окна приёмки.
     *        Payload: `[min u8][max u8]` — окно поддерживаемых версий
     *        отправителя. Отправляется только для структурно корректного
     *        запроса; битым запросам ответа нет (VERSIONING §2.1).
     * \else
     * \brief Explicit rejection: the request version is outside the
     *        acceptance window. Payload: `[min u8][max u8]` — the sender's
     *        supported-version window. Sent only for a structurally correct
     *        request; malformed requests get no answer (VERSIONING §2.1).
     * \endif
     */
    ErrorUnsupportedVersion = 8
};

/**
 * \if RUSSIAN
 * \brief Клиент DHT-транспорта поверх TCP (реализация dht::Transport).
 *
 * На каждый RPC — новое соединение к адресу пира (v1: просто и stateless;
 * пул соединений — оптимизация на будущее). Каждый запрос сопровождается
 * доказательством владения node_id (PoP): сервер присылает одноразовый
 * nonce, клиент подписывает nonce||pub закрытым ключом; невалидная подпись —
 * тихое закрытие соединения. Все методы терпимы к недоступности пира: при
 * ошибке сети возвращают пустой ответ / false.
 * \else
 * \brief A DHT transport client over TCP (a dht::Transport implementation).
 *
 * One new connection per RPC to the peer's address (v1: simple and stateless;
 * a connection pool is a future optimization). Every request carries a
 * proof-of-possession of the node_id (PoP): the server sends a one-time
 * nonce, the client signs nonce||pub with the private key; an invalid
 * signature gets a silent connection close. All methods tolerate an
 * unreachable peer: on a network error they return an empty answer / false.
 * \endif
 */
class TcpTransport final : public dht::Transport
{
public:
    /**
     * \if RUSSIAN
     * \brief Таймаут соединения/обмена по умолчанию, мс.
     * \else
     * \brief Default connect/exchange timeout, ms.
     * \endif
     */
    static constexpr int kDefaultTimeoutMs = 5000;

    /**
     * \if RUSSIAN
     * \brief Построить клиент: идентичность узла (владеет ею; node_id выводится
     *        из открытого ключа и вставляется в каждый запрос) и таймаут RPC, мс.
     *
     * Пара ключей перемещается в клиент. Каждый запрос сопровождается
     * доказательством владения node_id (PoP): сервер присылает одноразовый
     * nonce, клиент подписывает nonce||pub закрытым ключом.
     * \else
     * \brief Build a client: the node's identity (owned by the client; the
     *        node_id is derived from the public key and inserted into every
     *        request) and the RPC timeout, ms.
     *
     * The key pair is moved into the client. Every request carries a
     * proof-of-possession of the node_id (PoP): the server sends a one-time
     * nonce, the client signs nonce||pub with the private key.
     * \endif
     */
    explicit TcpTransport(crypto::KeyPair identity, int timeout_ms = kDefaultTimeoutMs);

    /**
     * \if RUSSIAN
     * \brief FIND_NODE у пира: контакты таблицы пира, ближайшие к цели.
     *        Пусто, если пир недоступен или ответ повреждён.
     * \else
     * \brief FIND_NODE at the peer: the peer's table contacts closest to the
     *        target. Empty if the peer is unreachable or the answer is malformed.
     * \endif
     */
    std::vector<dht::NodeContact> find_nodes(const dht::NodeContact& peer,
                                             const dht::NodeId&      target,
                                             std::size_t             k) override;

    /**
     * \if RUSSIAN
     * \brief STORE: попросить пира положить запись. False — пир недоступен
     *        или не принял.
     * \else
     * \brief STORE: ask the peer to put a record. False — the peer is
     *        unreachable or did not accept.
     * \endif
     */
    bool store(const dht::NodeContact& peer, const dht::Record& record) override;

    /**
     * \if RUSSIAN
     * \brief GET: запросить у пира запись по ключу. True + out — получена.
     * \else
     * \brief GET: ask the peer for the record by key. True + out — received.
     * \endif
     */
    bool get_record(const dht::NodeContact& peer, const dht::NodeId& key, dht::Record& out) override;

    /**
     * \if RUSSIAN
     * \brief Идентичность узла (закрытый+открытый ключ), которой подписаны
     *        запросы. Доступна для обслуживания (например, подпись addr-записи).
     * \else
     * \brief The node's identity (private+public key) that signs the requests.
     *        Exposed for maintenance (e.g. signing the addr record).
     * \endif
     */
    const crypto::KeyPair& identity() const { return identity_; }

private:
    /**
     * \if RUSSIAN
     * \brief Идентичность узла — владеется клиентом; node_id выводится из её
     *        открытого ключа (node_id_from_public_key), подпись запроса — её
     *        закрытым ключом.
     * \else
     * \brief The node's identity — owned by the client; the node_id is derived
     *        from its public key (node_id_from_public_key), the request
     *        signature uses its private key.
     * \endif
     */
    crypto::KeyPair identity_;
    /**
     * \if RUSSIAN
     * \brief Таймаут RPC, мс (0 — без таймаута).
     * \else
     * \brief The RPC timeout, ms (0 — no timeout).
     * \endif
     */
    int timeout_ms_;
};

/**
 * \if RUSSIAN
 * \brief Сервер DHT-транспорта: обслуживает один DhtNode поверх TCP.
 *
 * Запускается в собственном потоке (run() — блокирующий цикл приёма). На
 * каждое соединение заводится отдельный поток (не более kMaxConnections
 * одновременно; сверх капа соединение принимается и сразу закрывается):
 * принять -> прислать одноразовый nonce (PoP) -> прочитать один RPC ->
 * проверить владение node_id -> диспетчеризовать в DhtNode -> записать
 * ответ. Невалидный PoP закрывает соединение тихо (без ответа).
 * Диспетчеризация rpc_* сериализуется node_mutex_ (DhtNode не
 * потокобезопасен), а чтение кадра и запись ответа — вне блокировки, поэтому
 * молчащий пир не задерживает остальные соединения (аудит M3). Останавливается
 * через stop() (атомарный флаг + пробное соединение, разблокирующее accept);
 * run() перед возвратом дожидаётся всех потоков соединений.
 *
 * Поток, в котором работает run(), принадлежит вызывающей стороне: перед
 * уничтожением сервера вызовите stop() и дождитесь потока. Деструктор не
 * присоединяет поток (он не член класса), поэтому уничтожение сервера во
 * время выполнения run() — use-after-free.
 * \else
 * \brief A DHT transport server: serves one DhtNode over TCP.
 *
 * Runs in its own thread (run() is a blocking accept loop). Each connection
 * gets its own thread (at most kMaxConnections at once; beyond the cap a
 * connection is accepted and immediately closed): accept -> send a one-time
 * nonce (PoP) -> read one RPC -> verify node_id possession -> dispatch to the
 * DhtNode -> write the response. A failed PoP closes the connection silently
 * (no answer). The rpc_* dispatch is
 * serialized by node_mutex_ (the DhtNode is not thread-safe), while the frame
 * read and the response write stay outside the lock, so a silent peer cannot
 * hold up the other connections (audit M3). Stopped via stop() (an atomic
 * flag + a probe connection that unblocks accept); run() joins all
 * connection threads before returning.
 *
 * The thread running run() is owned by the caller: call stop() and join it
 * before destroying the server. The destructor does not join (it cannot — the
 * thread is not a member), so destroying a server while run() is still
 * executing is a use-after-free.
 * \endif
 */
class DhtTcpServer
{
public:
    /**
     * \if RUSSIAN
     * \brief Максимум одновременно обслуживаемых соединений; сверх капа
     *        входящее соединение принимается и сразу закрывается.
     * \else
     * \brief The maximum number of connections served at once; beyond the
     *        cap an incoming connection is accepted and immediately closed.
     * \endif
     */
    static constexpr std::size_t kMaxConnections = 64;

    /**
     * \if RUSSIAN
     * \brief Построить сервер: обслуживаемый узел, слушающий сокет и хост
     *        для пробного соединения при остановке.
     * \else
     * \brief Build a server: the node to serve, the listening socket, and the
     *        host for the probe connection used at shutdown.
     * \endif
     */
    DhtTcpServer(dht::DhtNode& node, TcpListener listener, std::string host);

    /** \if RUSSIAN \brief Копирование запрещено (владеет слушателем). \else \brief Copying is disabled (owns the listener). \endif */
    DhtTcpServer(const DhtTcpServer&) = delete;
    /** \if RUSSIAN \brief Копирование запрещено. \else \brief Copying is disabled. \endif */
    DhtTcpServer& operator=(const DhtTcpServer&) = delete;

    /**
     * \if RUSSIAN
     * \brief Фактический порт слушателя (port=0 -> эфемерный).
     * \else
     * \brief The listener's actual port (port=0 -> ephemeral).
     * \endif
     */
    uint16_t port() const;

    /**
     * \if RUSSIAN
     * \brief Блокирующий цикл приёма; запускать в своём потоке. Возвращается
     *        после stop().
     * \else
     * \brief The blocking accept loop; run it in its own thread. Returns after
     *        stop().
     * \endif
     */
    void run();

    /**
     * \if RUSSIAN
     * \brief Остановить сервер: флаг + пробное соединение, разблокирующее
     *        accept. Идемпотентна.
     * \else
     * \brief Stop the server: a flag + a probe connection that unblocks accept.
     *        Idempotent.
     * \endif
     */
    void stop();

private:
    /**
     * \if RUSSIAN
     * \brief Тело потока соединения: обслужить один запрос, затем зарегистрировать
     *        завершение и закрыть соединение. Ошибки связи удерживаются внутри
     *        (поток не должен бросать исключение).
     * \else
     * \brief The connection thread body: serve one request, then register the
     *        completion and close the connection. Connection errors are
     *        contained (a thread must not throw).
     * \endif
     */
    void handle_connection(TcpConnection conn, std::size_t conn_id);

    /**
     * \if RUSSIAN
     * \brief Обработать одно соединение: прислать одноразовый nonce (PoP),
     *        дождаться кадр запроса (гейт poll()), проверить владение node_id,
     *        диспетчеризовать под node_mutex_, записать ответ. Бросает NetError
     *        на ошибке связи; при повреждённом/неизвестном запросе или провале
     *        PoP просто возвращает управление (ответа нет).
     * \else
     * \brief Serve one connection: send a one-time nonce (PoP), wait for the
     *        request frame (poll-gated), verify node_id possession, dispatch
     *        under node_mutex_, write the response. Throws NetError on a
     *        connection error; on a malformed/unknown request or a failed PoP
     *        it simply returns (no response).
     * \endif
     */
    void serve_one_request(TcpConnection& conn);

    /**
     * \if RUSSIAN
     * \brief Разобрать запрос и выполнить RPC: заполнить ответ. Возвращает
     *        false, если ответ не нужен (пустой/неизвестный/повреждённый
     *        запрос). Вызывается под node_mutex_ (без ввода-вывода).
     * \else
     * \brief Parse the request and perform the RPC: fill the response.
     *        Returns false when no answer is due (empty/unknown/malformed
     *        request). Called under node_mutex_ (no I/O).
     * \endif
     */
    bool dispatch_request(const std::vector<uint8_t>& req, std::vector<uint8_t>& resp) const;

    /**
     * \if RUSSIAN
     * \brief Подрезать завершившиеся потоки соединений (join + erase).
     * \else
     * \brief Prune the finished connection threads (join + erase).
     * \endif
     */
    void prune_finished_threads();

    /**
     * \if RUSSIAN
     * \brief Пробное соединение, разблокирующее блокирующий accept(), чтобы
     *        поток run() увидел флаг остановки. Возвращает false, если сервер
     *        уже остановлен (соединение отклонено) — это нормально.
     * \else
     * \brief A probe connection that unblocks the blocking accept() so the run()
     *        thread sees the stop flag. Returns false if the server is already
     *        down (the connection is refused) — that is fine.
     * \endif
     */
    bool wake_accept() const;

    /**
     * \if RUSSIAN
     * \brief Обслуживаемый узел DHT.
     * \else
     * \brief The DHT node being served.
     * \endif
     */
    dht::DhtNode& node_;
    /**
     * \if RUSSIAN
     * \brief Слушающий сокет.
     * \else
     * \brief The listening socket.
     * \endif
     */
    TcpListener listener_;
    /**
     * \if RUSSIAN
     * \brief Хост для пробного соединения при остановке.
     * \else
     * \brief The host for the shutdown probe connection.
     * \endif
     */
    std::string host_;
    /**
     * \if RUSSIAN
     * \brief Флаг «сервер работает» (атомарный). Установлен при построении;
     *        сбрасывается stop() и при выходе run() из цикла. run(), вызванный
     *        после stop(), сразу возвращается (иначе гонка: stop() до старта
     *        потока терялся бы, а пробное соединение принималось как обычное).
     * \else
     * \brief The "server is running" flag (atomic). Set at construction;
     *        reset by stop() and when run() leaves the loop. run() called
     *        after stop() returns immediately (otherwise a stop() before the
     *        run thread starts would be lost and the probe connection would
     *        be accepted as a regular one).
     * \endif
     */
    std::atomic<bool> running_{ true };
    /**
     * \if RUSSIAN
     * \brief Число соединений, сейчас обслуживаемых потоками.
     * \else
     * \brief The number of connections currently served by threads.
     * \endif
     */
    std::atomic<std::size_t> live_connections_{ 0 };
    /**
     * \if RUSSIAN
     * \brief Следующий идентификатор соединения.
     * \else
     * \brief The next connection id.
     * \endif
     */
    std::atomic<std::size_t> next_conn_id_{ 0 };
    /**
     * \if RUSSIAN
     * \brief Мьютекс потоков соединений и списка завершившихся.
     * \else
     * \brief The mutex of the connection threads and the finished list.
     * \endif
     */
    std::mutex mutex_;
    /**
     * \if RUSSIAN
     * \brief Сериализация rpc_*-диспетчеризации (DhtNode не потокобезопасен).
     * \else
     * \brief Serializes the rpc_* dispatch (the DhtNode is not thread-safe).
     * \endif
     */
    std::mutex node_mutex_;
    /**
     * \if RUSSIAN
     * \brief Потоки обработки соединений по идентификатору (под mutex_).
     * \else
     * \brief The connection handling threads by id (under mutex_).
     * \endif
     */
    std::map<std::size_t, std::thread> conn_threads_;
    /**
     * \if RUSSIAN
     * \brief Идентификаторы завершившихся соединений (под mutex_; подрезаются
     *        в цикле приёма).
     * \else
     * \brief The ids of the finished connections (under mutex_; pruned in the
     *        accept loop).
     * \endif
     */
    std::vector<std::size_t> finished_conns_;
};

} // namespace p33r0x::net

#endif // P33R0X_CORE_NET_DHT_TRANSPORT_H