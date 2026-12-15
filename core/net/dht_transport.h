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

#include "dht/dht_node.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "dht/record.h"
#include "dht/transport.h"
#include "net/tcp.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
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
    GetResp = 6
};

/**
 * \if RUSSIAN
 * \brief Клиент DHT-транспорта поверх TCP (реализация dht::Transport).
 *
 * На каждый RPC — новое соединение к адресу пира (v1: просто и stateless;
 * пул соединений — оптимизация на будущее). Все методы терпимы к недоступности
 * пира: при ошибке сети возвращают пустой ответ / false.
 * \else
 * \brief A DHT transport client over TCP (a dht::Transport implementation).
 *
 * One new connection per RPC to the peer's address (v1: simple and stateless;
 * a connection pool is a future optimization). All methods tolerate an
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
     * \brief Построить клиент с заданным таймаутом RPC, мс.
     * \else
     * \brief Build a client with the given RPC timeout, ms.
     * \endif
     */
    explicit TcpTransport(int timeout_ms = kDefaultTimeoutMs);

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

private:
    /**
     * \if RUSSIAN
     * \brief Таймаут RPC, мс (0 — без таймаута).
     * \else
     * \brief The RPC timeout, ms (0 = no timeout).
     * \endif
     */
    int timeout_ms_;
};

/**
 * \if RUSSIAN
 * \brief Сервер DHT-транспорта: обслуживает один DhtNode поверх TCP.
 *
 * Запускается в собственном потоке (run() — блокирующий цикл приёма). На
 * каждое соединение: принять -> прочитать один RPC -> диспетчеризовать в
 * DhtNode -> записать ответ. Останавливается через stop() (атомарный флаг + пробное соединение,
 * разблокирующее accept). DhtNode не потокобезопасен, но трогает его только
 * поток сервера.
 * \else
 * \brief A DHT transport server: serves one DhtNode over TCP.
 *
 * Runs in its own thread (run() is a blocking accept loop). For each connection:
 * accept -> read one RPC -> dispatch to the DhtNode -> write the response.
 * Stopped via stop() (an atomic flag + a probe connection that unblocks
 * accept). The DhtNode is not thread-safe, but only the server thread touches
 * it.
 * \endif
 */
class DhtTcpServer
{
public:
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
     * \brief Обработать одно соединение: прочитать RPC, диспетчеризовать,
     *        записать ответ. Бросает NetError на ошибке связи.
     * \else
     * \brief Handle one connection: read the RPC, dispatch, write the response.
     *        Throws NetError on a connection error.
     * \endif
     */
    void handle_connection(TcpConnection& conn) const;

    /**
     * \if RUSSIAN
     * \brief Обработать соединение, удержав ошибки внутри: одна плохая связь
     *        (таймаут / EOF / повреждённый запрос) не должна ронять сервер.
     *        Возвращает false, если связь оборвалась (ответ не отправлен).
     * \else
     * \brief Handle a connection, containing its errors: one bad connection
     *        (timeout / EOF / malformed request) must not bring the server down.
     *        Returns false if the connection failed (no response was sent).
     * \endif
     */
    bool try_handle_connection(TcpConnection& conn) const;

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
     * \brief Флаг «сервер работает» (атомарный; stop() его сбрасывает).
     * \else
     * \brief The "server is running" flag (atomic; stop() resets it).
     * \endif
     */
    std::atomic<bool> running_{ false };
};

} // namespace p33r0x::net

#endif // P33R0X_CORE_NET_DHT_TRANSPORT_H