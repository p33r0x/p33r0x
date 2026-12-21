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
 * \brief Надёжный канал сообщений поверх onion-цепочки (ONION.md §13, шаг 8d).
 *
 * Onion-транспорт не гарантирует доставку (каждый hop — best-effort UDP:
 * потери/порядок/дубли). Надёжность здесь — переиспользованная ARQ-машина
 * net::ReliableArq (seq/ack/selective-repeat/дедуп/переупорядочивание):
 * OnionConnection гонит её из onion-транспорта.
 *
 * Слои: сообщение вызывающего стороны = payload ARQ-пакета
 * `[ver][type][seq][ack][payload]`; ARQ-пакет = payload onion-пакета
 * (build_onion_packet). Отправка: ARQ-пакет заворачивается в onion-слои
 * (цепочка `hops_`) и уходит первому hop'у; последний hop пересылает inner
 * (сырой ARQ-пакет) в `peer_intro_`. Приём: фоновый поток получает сырые
 * ARQ-пакеты на своём сокете (через reply relay peer'а), кормит ARQ,
 * отвечает ack'ами (тоже через onion) и ретранслирует потерянное по RTO.
 *
 * Одна машина ARQ на соединение (независимые последовательности в каждую
 * сторону); `arq_` и очередь доставки под мьютексом, `send_to` — вне (ядро
 * сериализует его атомарно), `recv_from` — только в фоновом потоке. Модель
 * как у net::ReliableUdpConnection, минус hole punching.
 * \else
 * \file
 * \brief A reliable message channel over an onion chain (ONION.md sec. 13,
 *        step 8d).
 *
 * The onion transport does not guarantee delivery (every hop is best-effort
 * UDP: loss/reordering/duplicates). The reliability here is the reused
 * net::ReliableArq machine (seq/ack/selective-repeat/dedup/reordering):
 * OnionConnection drives it from the onion transport.
 *
 * Layers: the caller's message is the ARQ-packet payload
 * `[ver][type][seq][ack][payload]`; the ARQ packet is the onion-packet payload
 * (build_onion_packet). Sending: the ARQ packet is wrapped in onion layers
 * (the `hops_` chain) and sent to the first hop; the last hop forwards the
 * inner (the raw ARQ packet) to `peer_intro_`. Receiving: the background
 * thread gets the raw ARQ packets on its socket (via the peer's reply relay),
 * feeds the ARQ, answers with acks (also through onion) and retransmits what
 * was lost after the RTO.
 *
 * One ARQ machine per connection (independent sequences in each direction);
 * `arq_` and the delivery queue are under the mutex, `send_to` is outside (the
 * kernel serialises it atomically), `recv_from` is only in the background
 * thread. The model follows net::ReliableUdpConnection, minus hole punching.
 * \endif
 */
#ifndef P33R0X_CORE_ONION_ONION_CONNECTION_H
#define P33R0X_CORE_ONION_ONION_CONNECTION_H

#include "dht/endpoint.h"
#include "net/udp.h"
#include "net/udp_reliable.h"
#include "onion/onion_chain.h"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace p33r0x::onion
{

/**
 * \if RUSSIAN
 * \brief Настройки OnionConnection.
 * \else
 * \brief OnionConnection settings.
 * \endif
 */
struct OnionConnectionOptions
{
    /**
     * \if RUSSIAN
     * \brief Таймаут ретрансмиссии ARQ, мс (DATA без ack ретранслируется
     *        через это время после отправки).
     * \else
     * \brief The ARQ retransmission timeout, ms (DATA sent without an ack is
     *        retransmitted this long after sending).
     * \endif
     */
    std::uint64_t rto_ms = 500;
    /**
     * \if RUSSIAN
     * \brief Таймаут опроса приёма фонового потока, мс (короткий — чтобы
     *        поток видел stop_).
     * \else
     * \brief The background thread's receive poll timeout, ms (short — so the
     *        thread notices stop_).
     * \endif
     */
    int poll_ms = 100;
    /**
     * \if RUSSIAN
     * \brief Интервал keepalive, мс: простаивающее соединение (нет трафика
     *        ни туда, ни обратно) отправляет ARQ-keepalive через цепочку —
     *        держит NAT-mapping и живость пира (ONION.md §15). 0 —
     *        keepalive выключен.
     * \else
     * \brief The keepalive interval, ms: an idle connection (no traffic in
     *        either direction) sends an ARQ keepalive through the chain —
     *        it holds the NAT mapping and the peer's liveness (ONION.md
     *        sec. 15). 0 disables the keepalive.
     * \endif
     */
    std::uint64_t keepalive_interval_ms = 25000;
    /**
     * \if RUSSIAN
     * \brief Джиттер интервала keepalive, мс: к базовому интервалу
     *        добавляется равномерная случайная величина [0, jitter] —
     *        пакет с фикс-периодом был бы узнаваемым TA-паттерном
     *        (TA v1, ONION.md §15).
     * \else
     * \brief The keepalive interval jitter, ms: a uniform random value in
     *        [0, jitter] is added to the base interval — a fixed-period
     *        packet would be a recognisable TA pattern (TA v1, ONION.md
     *        sec. 15).
     * \endif
     */
    std::uint64_t keepalive_jitter_ms = 15000;
};

/**
 * \if RUSSIAN
 * \brief Маршрут к peer'у: его intro-точка (final_dest) + цепочка hop'ов.
 * \else
 * \brief The route to a peer: its intro point (final_dest) + the chain of
 *        hops.
 * \endif
 */
struct OnionPeerRoute
{
    /** \if RUSSIAN \brief Intro-точка peer'а (куда последний hop пересылает inner). \else \brief The peer's intro point (where the last hop forwards the inner). \endif */
    dht::Endpoint onion_addr;
    /** \if RUSSIAN \brief Цепочка hop'ов к peer'у (первый — адрес отправки). \else \brief The chain of hops to the peer (the first — the send address). \endif */
    std::vector<OnionHop> hops;
};

/**
 * \if RUSSIAN
 * \brief Резолвер маршрута peer'а из первой принятой датаграммы (пассивная
 *        сторона, динамический поиск: ONION.md §11, шаг 8e-2a).
 *
 * Пир B не знает заранее, кто A (A начинает чат); B определяет маршрут к A из
 * первой датаграммы A (handshake-init): `first_payload` — payload ARQ-пакета
 * (байты init). Резолвер разбирает init (ikpub -> node_id -> onion-дескриптор
 * A -> intro-точка) и строит цепочку к ней. std::nullopt — не удалось
 * определить (датаграмма не init / дескриптор не найден).
 * \else
 * \brief Resolves a peer's route from the first received datagram (the passive
 *        side, dynamic discovery: ONION.md sec. 11, step 8e-2a).
 *
 * Peer B does not know A in advance (A starts the chat); B determines the route
 * to A from A's first datagram (the handshake init): `first_payload` is the
 * ARQ packet's payload (the init bytes). The resolver parses the init (ikpub ->
 * node_id -> A's onion descriptor -> intro point) and builds the chain to it.
 * std::nullopt — could not resolve (the datagram is not an init / no descriptor).
 * \endif
 */
using PeerRouteResolver =
        std::function<std::optional<OnionPeerRoute>(std::span<const uint8_t> first_payload)>;

/**
 * \if RUSSIAN
 * \brief Надёжный канал сообщений поверх onion-цепочки (ONION.md §13).
 *
 * TCP-модель: конструктор привязывает локальный сокет (адрес, за которым
 * peer получает ответы — его нужно зарегистрировать в своём reply relay) и
 * запускает фоновый поток (приём + ack + переупорядочивание + ретрансмиссии);
 * `send()`/`recv()` — надёжные сообщения (recv сдаёт строго по порядку).
 * Не копируется и не перемещается (владеет сокетом и потоком); деструктор
 * останавливает поток.
 * \else
 * \brief A reliable message channel over an onion chain (ONION.md sec. 13).
 *
 * TCP-like model: the constructor binds the local socket (the address the peer
 * reaches for replies — it must be registered with the local reply relay) and
 * starts the background thread (receive + acks + reordering + retransmissions);
 * `send()`/`recv()` are reliable messages (recv delivers strictly in order).
 * Non-copyable and non-movable (owns the socket and thread); the destructor
 * stops the thread.
 * \endif
 */
class OnionConnection
{
public:
    /**
     * \if RUSSIAN
     * \brief Построить и запустить: bind локального сокета, цепочка `hops` к
     *        peer'у, `peer_intro` — его intro-точка (final_dest). Бросает
     *        NetError, если сокет не привязать; std::invalid_argument, если
     *        hop'ов нет.
     * \else
     * \brief Build and start: bind the local socket, the `hops` chain to the
     *        peer, `peer_intro` — its intro point (final_dest). Throws
     *        NetError if the socket cannot be bound; std::invalid_argument if
     *        there are no hops.
     * \endif
     */
    OnionConnection(const std::string&           bind_host,
                    std::uint16_t                bind_port,
                    const std::vector<OnionHop>& hops,
                    const dht::Endpoint&         peer_intro,
                    OnionConnectionOptions       options = {});

    /**
     * \if RUSSIAN
     * \brief Пассивная сторона (динамический поиск, ONION.md §11): bind
     *        локального intro-сокета; маршрут к peer'у определяется `resolver`
     *        из первой принятой датаграммы (см. PeerRouteResolver). До поиска
     *        send() бросает std::logic_error. Бросает NetError, если сокет не
     *        привязать.
     * \else
     * \brief The passive side (dynamic discovery, ONION.md sec. 11): binds the
     *        local intro socket; the route to the peer is determined by
     *        `resolver` from the first received datagram (see
     *        PeerRouteResolver). Before discovery, send() throws
     *        std::logic_error. Throws NetError if the socket cannot be bound.
     * \endif
     */
    OnionConnection(const std::string&     bind_host,
                    std::uint16_t          bind_port,
                    PeerRouteResolver      resolver,
                    OnionConnectionOptions options = {});

    /** \if RUSSIAN \brief Останавливает поток (stop + join + close). \else \brief Stops the thread (stop + join + close). \endif */
    ~OnionConnection();

    /** \if RUSSIAN \brief Копирование запрещено (поток ссылается на *this). \else \brief Copying is disabled (the thread refers to *this). \endif */
    OnionConnection(const OnionConnection&) = delete;
    /** \if RUSSIAN \brief Копирование запрещено. \else \brief Copying is disabled. \endif */
    OnionConnection& operator=(const OnionConnection&) = delete;
    /** \if RUSSIAN \brief Перемещение запрещено. \else \brief Moving is disabled. \endif */
    OnionConnection(OnionConnection&&) = delete;
    /** \if RUSSIAN \brief Перемещение запрещено. \else \brief Moving is disabled. \endif */
    OnionConnection& operator=(OnionConnection&&) = delete;

    /**
     * \if RUSSIAN
     * \brief Надёжно отправить сообщение (ARQ + onion-завёртка). Бросает
     *        std::invalid_argument, если сообщение слишком велико (не влезает
     *        в ARQ-пакет / onion-пакет при этом числе hop'ов).
     * \else
     * \brief Reliably send a message (ARQ + onion wrap). Throws
     *        std::invalid_argument if the message is too large (does not fit
     *        the ARQ / onion packet at this hop count).
     * \endif
     */
    void send(std::span<const uint8_t> message);

    /**
     * \if RUSSIAN
     * \brief Надёжно принять сообщение (строго по порядку); timeout_ms > 0 —
     *        ждать до до срока, 0 — ждатьечно. true — сообщение принято.
     * \else
     * \brief Reliably receive a message (strictly in order); timeout_ms > 0 —
     *        wait up to it, 0 — wait forever. True — a message was received.
     * \endif
     */
    bool recv(std::vector<uint8_t>& message, int timeout_ms);

    /** \if RUSSIAN \brief Фактический локальный порт (bind_port=0 -> эфемерный). \else \brief The actual local port (bind_port=0 -> ephemeral). \endif */
    std::uint16_t local_port() const { return socket_.local_port(); }

    /**
     * \if RUSSIAN
     * \brief Число отправленных, но не подтверждённых сообщений (тесты/
     *        диагностика).
     * \else
     * \brief The number of sent but unacknowledged messages (tests /
     *        diagnostics).
     * \endif
     */
    std::size_t unacked_count();

    /** \if RUSSIAN \brief Сколько keepalive отправлено этим соединением (тесты / диагностика). \else \brief How many keepalives this connection sent (tests / diagnostics). \endif */
    std::uint64_t keepalives_sent() const { return keepalives_sent_.load(); }
    /** \if RUSSIAN \brief Сколько keepalive принято этим соединением (тесты / диагностика). \else \brief How many keepalives this connection received (tests / diagnostics). \endif */
    std::uint64_t keepalives_received() const { return keepalives_received_.load(); }

private:
    /**
     * \if RUSSIAN
     * \brief Цикл фонового потока: приём сырого ARQ-пакета -> ARQ -> ack +
     *        ретрансмиссии (onion-завёрнутые) -> доставка через cv_.
     * \else
     * \brief The background thread loop: receive a raw ARQ packet -> ARQ ->
     *        acks + retransmissions (onion-wrapped) -> delivery via cv_.
     * \endif
     */
    void run();

    /**
     * \if RUSSIAN
     * \brief Завернуть ARQ-пакет в onion-слои (цепочка hops_ -> peer_intro_).
     *        Onion передаёт фикс-пакет с padding, а форматы onion/ARQ не несут
     *        длину payload, поэтому ARQ-пакет предваряется 2-байтовым
     *        length-prefix (u16 LE) — приёмник по нему выделяет границу.
     *        Бросает std::invalid_argument, если не влезает.
     * \else
     * \brief Wrap an ARQ packet in onion layers (the hops_ chain ->
     *        peer_intro_). Onion delivers a fixed-size padded packet and the
     *        onion/ARQ formats carry no payload length, so the ARQ packet is
     *        prefixed with a 2-byte length-prefix (u16 LE) — the receiver uses
     *        it to recover the boundary. Throws std::invalid_argument if it
     *        does not fit.
     * \endif
     */
    std::vector<uint8_t> onion_wrap(std::span<const uint8_t> arq_packet);

    /**
     * \if RUSSIAN
     * \brief Отправить keepalive, если пришёл срок и соединение простаивало
     *        (idle-based: любой трафик отодвигает срок). Вызывается из
     *        фонового потока на poll-таймауте; отправка вне мьютекса
     *        (best-effort).
     * \else
     * \brief Send a keepalive when its time came and the connection has been
     *        idle (idle-based: any traffic pushes the time back). Called from
     *        the background thread on a poll timeout; the send is outside the
     *        mutex (best-effort).
     * \endif
     */
    void maybe_keepalive();
    /**
     * \if RUSSIAN
     * \brief Следующий интервал keepalive, мс: базовый + равномерный джиттер
     *        [0, keepalive_jitter_ms] (crypto::random_bytes).
     * \else
     * \brief The next keepalive interval, ms: the base + a uniform jitter in
     *        [0, keepalive_jitter_ms] (crypto::random_bytes).
     * \endif
     */
    std::uint64_t keepalive_delay() const;

    /**
     * \if RUSSIAN
     * \brief Обработать принятый ARQ-пакет под одной удержкой мьютекса:
     *        применить найденный маршрут (если есть), покормить ARQ, собрать
     *        ack/ретрансмиссии (onion-завёрнутые) и признак доставки. Возвращает
     *        пакеты для отправки; `delivered` — было ли что-то доставлено.
     *        Вызывается из фонового потока вне мьютекса.
     * \else
     * \brief Process a received ARQ packet under one mutex hold: apply the
     *        discovered route (if any), feed the ARQ, collect the
     *        ack/retransmit packets (onion-wrapped) and the delivery flag.
     *        Returns the packets to send; `delivered` — whether anything was
     *        delivered. Called from the background thread outside the mutex.
     * \endif
     */
    std::vector<std::vector<uint8_t>> process_datagram(const net::ReliablePacket& pkt,
                                                       const std::optional<OnionPeerRoute>& discovered,
                                                       bool& delivered);

    /** \if RUSSIAN \brief Локальный UDP-сокет: отправка onion-пакетов, приём сырых ARQ-пакетов. \else \brief The local UDP socket: sends onion packets, receives raw ARQ packets. \endif */
    net::UdpSocket socket_;
    /** \if RUSSIAN \brief Цепочка hop'ов к peer'у (первый — адрес отправки). \else \brief The chain of hops to the peer (the first — the send address). \endif */
    std::vector<OnionHop> hops_;
    /** \if RUSSIAN \brief Intro-точка peer'а (final_dest последнего hop'а). \else \brief The peer's intro point (the last hop's final_dest). \endif */
    dht::Endpoint peer_intro_;
    /**
     * \if RUSSIAN
     * \brief Резолвер маршрута (пассивная сторона); пуст у активной.
     * \else
     * \brief The route resolver (passive side); empty for the active side.
     * \endif
     */
    PeerRouteResolver resolver_;
    /**
     * \if RUSSIAN
     * \brief Маршрут к peer'а уже известен (активная — сразу; пассивная —
     *        после поиска из первой датаграммы). Под мьютексом (наряду с
     *        hops_/peer_intro_).
     * \else
     * \brief The route to the peer is known (active — immediately; passive —
     *        after discovery from the first datagram). Under the mutex (along
     *        with hops_/peer_intro_).
     * \endif
     */
    bool peer_known_ = true;
    /** \if RUSSIAN \brief Настройки (RTO, poll). \else \brief The settings (RTO, poll). \endif */
    OnionConnectionOptions options_;
    /** \if RUSSIAN \brief ARQ-машина соединения (под мьютексом). \else \brief The connection's ARQ machine (under the mutex). \endif */
    net::ReliableArq arq_;
    /** \if RUSSIAN \brief Фоновый поток приёма/ack/ретрансмиссий. \else \brief The background receive/ack/retransmit thread. \endif */
    std::thread thread_;
    /** \if RUSSIAN \brief Флаг остановки. \else \brief The stop flag. \endif */
    std::atomic<bool> stop_{ false };
    /** \if RUSSIAN \brief Мьютекс: arq_ + очередь доставки. \else \brief The mutex: arq_ + the delivery queue. \endif */
    mutable std::mutex mutex_;
    /** \if RUSSIAN \brief Уведомляет recv() о новом сообщении или остановке. \else \brief Wakes recv() on a new message or a stop. \endif */
    std::condition_variable cv_;
    /** \if RUSSIAN \brief Раннее время следующего keepalive, мс (system_clock); любой трафик отодвигает его. \else \brief The earliest time of the next keepalive, ms (system_clock); any traffic pushes it back. \endif */
    std::uint64_t next_keepalive_ms_ = 0;
    /** \if RUSSIAN \brief Счётчик отправленных keepalive. \else \brief The sent-keepalive counter. \endif */
    std::atomic<std::uint64_t> keepalives_sent_{ 0 };
    /** \if RUSSIAN \brief Счётчик принятых keepalive. \else \brief The received-keepalive counter. \endif */
    std::atomic<std::uint64_t> keepalives_received_{ 0 };
};

} // namespace p33r0x::onion

#endif // P33R0X_CORE_ONION_ONION_CONNECTION_H