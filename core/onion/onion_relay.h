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
 * \brief Onion-hop реле: приём onion-датаграммы, снятие слоя и пересылка
 *        inner next-hop'у (stateless, ONION.md §9). Роль relayd.
 *
 * Один поток: приём (короткий таймаут, чтобы видеть stop_) -> peel
 * (onion_packet) -> при успехе send_to(next_hop, inner); при провале
 * (чужой ключ / подмена / не тот размер) — тихий дроп (не отвечаем на мусор).
 * Policy: rate limit (окно 1 с) + однопоточность (конкурентность inherently
 * <= 1, строже любого капа). Telemetry: счётчики приём/пересылка/дроп.
 * \else
 * \file
 * \brief The onion-hop relay: receive an onion datagram, peel a layer and
 *        forward the inner to the next hop (stateless, ONION.md §9). A relayd
 *        role.
 *
 * One thread: receive (a short timeout, to notice stop_) -> peel
 * (onion_packet) -> on success send_to(next_hop, inner); on failure (a wrong
 * key / tampering / a wrong size) a silent drop (never answer garbage).
 * Policy: a rate limit (a 1 s window) + single-threadedness (concurrency is
 * inherently <= 1, stricter than any cap). Telemetry: received / forwarded /
 * dropped counters.
 * \endif
 */
#ifndef P33R0X_CORE_ONION_ONION_RELAY_H
#define P33R0X_CORE_ONION_ONION_RELAY_H

#include "crypto/gost.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "net/udp.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <thread>

namespace p33r0x::onion
{

/**
 * \if RUSSIAN
 * \brief Настройки onion-hop'а.
 * \else
 * \brief Onion-hop settings.
 * \endif
 */
struct OnionHopOptions
{
    /**
     * \if RUSSIAN
     * \brief Лимит пакетов в секунду (0 — без лимита). Окно 1 с; сверх —
     *        тихий дроп (защита от флуда).
     * \else
     * \brief The packet rate limit per second (0 — no limit). A 1 s window;
     *        over it — a silent drop (flood protection).
     * \endif
     */
    std::uint16_t rate_limit_per_sec = 1000;
    /**
     * \if RUSSIAN
     * \brief Таймаут опроса приёма, мс (короткий — чтобы поток видел stop_).
     * \else
     * \brief The receive poll timeout, ms (short — so the thread notices
     *        stop_).
     * \endif
     */
    int poll_ms = 100;
};

/**
 * \if RUSSIAN
 * \brief Onion-hop сервер relayd: onion-порт (UDP), снимает свой слой и
 *        пересылает inner next-hop'у (ONION.md §9).
 *
 * Запускается в собственном потоке (конструктор), останавливается stop() /
 * деструктором (флаг + join + close сокета, идемпотентно). Идентичность
 * (закрытый ключ + node_id реле) — для peel; заимствуется (указатель), вызыва
 * обязан держать её живой всё время работы сервера (паттерн DhtMaintParams).
 * Потокобезопасных счётчиков (приём/пересылка/дроп) — для тестов/статистики.
 * \else
 * \brief The relayd onion-hop server: an onion port (UDP) that peels its own
 *        layer and forwards the inner to the next hop (ONION.md §9).
 *
 * Runs in its own thread (the constructor), stopped by stop() / the destructor
 * (a flag + join + socket close, idempotent). The identity (the relay's private
 * key + node_id) is for peeling; it is borrowed (a pointer) — the caller must
 * keep it alive for the whole server lifetime (the DhtMaintParams pattern).
 * Thread-safe counters (received / forwarded / dropped) for tests / stats.
 * \endif
 */
class OnionHopServer
{
public:
    /**
     * \if RUSSIAN
     * \brief Построить и запустить: bind onion-порта, поток приёма/пересылки.
     *        `identity` — закрытый ключ реле (заимствуется; должен переживать
     *        сервер). Бросает NetError, если сокет не привязать.
     * \else
     * \brief Build and start: bind the onion port, the receive/forward thread.
     *        `identity` — the relay's private key (borrowed; it must outlive
     *        the server). Throws NetError if the socket cannot be bound.
     * \endif
     */
    OnionHopServer(const std::string&     host,
                   std::uint16_t          port,
                   const crypto::KeyPair& identity,
                   dht::NodeId            node_id,
                   OnionHopOptions        options = {});
    /** \if RUSSIAN \brief Останавливает (stop()). \else \brief Stops (stop()). \endif */
    ~OnionHopServer();

    /** \if RUSSIAN \brief Копирование запрещено (поток ссылается на *this). \else \brief Copying is disabled (the thread refers to *this). \endif */
    OnionHopServer(const OnionHopServer&) = delete;
    /** \if RUSSIAN \brief Копирование запрещено. \else \brief Copying is disabled. \endif */
    OnionHopServer& operator=(const OnionHopServer&) = delete;
    /** \if RUSSIAN \brief Перемещение запрещено. \else \brief Moving is disabled. \endif */
    OnionHopServer(OnionHopServer&&) = delete;
    /** \if RUSSIAN \brief Перемещение запрещено. \else \brief Moving is disabled. \endif */
    OnionHopServer& operator=(OnionHopServer&&) = delete;

    /** \if RUSSIAN \brief Фактический порт onion-порта (port=0 -> эфемерный). \else \brief The actual onion port (port=0 -> ephemeral). \endif */
    std::uint16_t port() const { return socket_.local_port(); }
    /** \if RUSSIAN \brief Принято датаграмм. \else \brief Datagramas received. \endif */
    std::uint64_t received() const { return received_.load(); }
    /** \if RUSSIAN \brief Успешно переслано next-hop. \else \brief Successfully forwarded to the next hop. \endif */
    std::uint64_t forwarded() const { return forwarded_.load(); }
    /** \if RUSSIAN \brief Дропнуто (rate limit / не тот размер / peel не открылся). \else \brief Dropped (rate limit / wrong size / peel did not open). \endif */
    std::uint64_t dropped() const { return dropped_.load(); }

    /**
     * \if RUSSIAN
     * \brief Остановить: флаг + join потока + close сокета. Идемпотентно.
     * \else
     * \brief Stop: a flag + join the thread + close the socket. Idempotent.
     * \endif
     */
    void stop();

private:
    /**
     * \if RUSSIAN
     * \brief Цикл потока: приём -> rate limit -> peel -> пересылка inner.
     * \else
     * \brief The thread loop: receive -> rate limit -> peel -> forward the inner.
     * \endif
     */
    void run();

    /** \if RUSSIAN \brief onion-порт (UDP): приём и пересылка датаграмм. \else \brief The onion port (UDP): receives and forwards datagrams. \endif */
    net::UdpSocket socket_;
    /** \if RUSSIAN \brief Закрытый ключ реле для peel (заимствован; должен переживать сервер). \else \brief The relay's private key for peeling (borrowed; must outlive the server). \endif */
    const crypto::KeyPair* identity_;
    /** \if RUSSIAN \brief node_id реле (для вывода ключей слоя при peel). \else \brief The relay's node_id (for deriving the layer keys at peel). \endif */
    dht::NodeId node_id_;
    /** \if RUSSIAN \brief Настройки (rate limit, poll). \else \brief The settings (rate limit, poll). \endif */
    OnionHopOptions options_;
    /** \if RUSSIAN \brief Фоновый поток приёма/пересылки. \else \brief The background receive/forward thread. \endif */
    std::thread thread_;
    /** \if RUSSIAN \brief Флаг остановки. \else \brief The stop flag. \endif */
    std::atomic<bool> stop_{ false };
    /** \if RUSSIAN \brief Принято датаграмм. \else \brief Datagramas received. \endif */
    std::atomic<std::uint64_t> received_{ 0 };
    /** \if RUSSIAN \brief Успешно переслано next-hop. \else \brief Successfully forwarded to the next hop. \endif */
    std::atomic<std::uint64_t> forwarded_{ 0 };
    /** \if RUSSIAN \brief Дропнуто (rate limit / размер / peel). \else \brief Dropped (rate limit / size / peel). \endif */
    std::atomic<std::uint64_t> dropped_{ 0 };
};

} // namespace p33r0x::onion

#endif // P33R0X_CORE_ONION_ONION_RELAY_H