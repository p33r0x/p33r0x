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
 * \brief Datagram-слой UDP (фундамент надёжного UDP, PLAN §5.1).
 *
 * Тонкая обёртка над UDP-сокетом: bind / send_to / recv_from с таймаутами.
 * Адрес разрешается через getaddrinfo (имена, IPv4 и IPv6) — как в TCP-слое.
 * Это «сырые» датаграммы без надёжности: потери/порядок/дубли — на приложении.
 * Надёжный слой (нумерация, ack, ретрансмиссия) строится поверх этого.
 * \else
 * \file
 * \brief The UDP datagram layer (foundation of reliable UDP, PLAN §5.1).
 *
 * A thin wrapper over a UDP socket: bind / send_to / recv_from with timeouts.
 * Addresses are resolved via getaddrinfo (names, IPv4 and IPv6) — as in the TCP
 * layer. These are raw datagrams without reliability: loss/order/duplicates are
 * the application's concern. The reliable layer (numbering, acks,
 * retransmission) is built on top of this.
 * \endif
 */
#ifndef P33R0X_CORE_NET_UDP_H
#define P33R0X_CORE_NET_UDP_H

#include "net/tcp.h"

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace p33r0x::net
{

/**
 * \if RUSSIAN
 * \brief UDP-сокет (датаграммы): bind + send_to/recv_from.
 *
 * Move-only; владеет дескриптором сокета. Не соединённый: send_to/recv_from
 * работают с явными адресами. Адрес — имя хоста или IPv4/IPv6-литерал
 * (getaddrinfo). recv_from отличает таймаут (false) от настоящей ошибки
 * (NetError).
 * \else
 * \brief A UDP socket (datagrams): bind + send_to/recv_from.
 *
 * Move-only; owns the socket descriptor. Unconnected: send_to/recv_from work
 * with explicit addresses. The address is a hostname or an IPv4/IPv6 literal
 * (getaddrinfo). recv_from tells a timeout (false) apart from a real error
 * (NetError).
 * \endif
 */
class UdpSocket
{
public:
    /**
     * \if RUSSIAN
     * \brief Привязать сокет к host:port (host — имя/IPv4/IPv6 или пусто —
     *        все интерфейсы). Биндится первый подошедший адрес; port=0 —
     *        эфемерный (фактический порт — local_port()). Бросает NetError
     *        при неудаче.
     * \else
     * \brief Bind the socket to host:port (host — a name/IPv4/IPv6 or empty —
     *        all interfaces). Binds the first suitable address; port=0 is
     *        ephemeral (the actual port via local_port()). Throws NetError on
     *        failure.
     * \endif
     */
    static UdpSocket bind(const std::string& host, uint16_t port);

    /**
     * \if RUSSIAN
     * \brief Закрывает сокет.
     * \else
     * \brief Closes the socket.
     * \endif
     */
    ~UdpSocket();

    /**
     * \if RUSSIAN
     * \brief Перемещение.
     * \else
     * \brief Move.
     * \endif
     */
    UdpSocket(UdpSocket&& other) noexcept;

    /**
     * \if RUSSIAN
     * \brief Перемещающее присваивание.
     * \else
     * \brief Move assignment.
     * \endif
     */
    UdpSocket& operator=(UdpSocket&& other) noexcept;

    /**
     * \if RUSSIAN
     * \brief Копирование запрещено (владеет сокетом).
     * \else
     * \brief Copying is disabled (owns the socket).
     * \endif
     */
    UdpSocket(const UdpSocket&) = delete;
    /**
     * \if RUSSIAN
     * \brief Копирование запрещено.
     * \else
     * \brief Copying is disabled.
     * \endif
     */
    UdpSocket& operator=(const UdpSocket&) = delete;

    /**
     * \if RUSSIAN
     * \brief Отправить одну датаграмму на host:port (полностью, с учётом
     *        частичных записей). Бросает NetError при ошибке.
     * \else
     * \brief Send one datagram to host:port (fully, handling partial writes).
     *        Throws NetError on error.
     * \endif
     */
    void send_to(const std::string& host, uint16_t port, std::span<const uint8_t> data) const;

    /**
     * \if RUSSIAN
     * \brief Принять одну датаграмму в `data` с адресом отправителя `host`:`port`.
     *
     * Возвращает true, если датаграмма принята (данные записаны). Возвращает
     * false при таймауте приёма (SO_RCVTIMEO истёк; можно повторить). Бросает
     * NetError при настоящей ошибке сокета.
     * \else
     * \brief Receive one datagram into `data` with the sender address
     *        `host`:`port`.
     *
     * Returns true when a datagram is received (data written). Returns false on
     * a receive timeout (SO_RCVTIMEO expired; the caller may retry). Throws
     * NetError on a real socket error.
     * \endif
     */
    bool recv_from(std::vector<uint8_t>& data, std::string& host, uint16_t& port) const;

    /**
     * \if RUSSIAN
     * \brief Таймауты отправки/приёма в мс (0 — без таймаута).
     * \else
     * \brief Send/receive timeouts in ms (0 = no timeout).
     * \endif
     */
    void set_timeouts(int send_ms, int recv_ms) const;

    /**
     * \if RUSSIAN
     * \brief Дескриптор сокета (-1 если закрыто).
     * \else
     * \brief The socket descriptor (-1 if closed).
     * \endif
     */
    int fd() const { return fd_; }

    /**
     * \if RUSSIAN
     * \brief Закрыть сокет (идемпотентно).
     * \else
     * \brief Close the socket (idempotent).
     * \endif
     */
    void close();

    /**
     * \if RUSSIAN
     * \brief Фактический локальный порт (port=0 при bind -> эфемерный).
     * \else
     * \brief The actual local port (port=0 at bind -> ephemeral).
     * \endif
     */
    uint16_t local_port() const { return port_; }

private:
    /**
     * \if RUSSIAN
     * \brief Обёртка вокруг готового fd и его порта (использует bind()).
     * \else
     * \brief Wraps an existing fd and its port (used by bind()).
     * \endif
     */
    UdpSocket(int fd, uint16_t port);

    /**
     * \if RUSSIAN
     * \brief Дескриптор сокета (-1 если закрыто).
     * \else
     * \brief The socket descriptor (-1 if closed).
     * \endif
     */
    int fd_ = -1;
    /**
     * \if RUSSIAN
     * \brief Фактический локальный порт.
     * \else
     * \brief The actual local port.
     * \endif
     */
    uint16_t port_ = 0;
};

} // namespace p33r0x::net

#endif // P33R0X_CORE_NET_UDP_H