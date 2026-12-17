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
 * \brief TCP-транспорт.
 *
 * Фрейминг длины [u32 LE][payload], TcpConnection/TcpListener. Адрес
 * разрешается через getaddrinfo: имена хостов, IPv4 и IPv6.
 * \else
 * \file
 * \brief The TCP transport.
 *
 * Length framing [u32 LE][payload], TcpConnection/TcpListener. Addresses are
 * resolved via getaddrinfo: hostnames, IPv4 and IPv6.
 * \endif
 */
#ifndef P33R0X_CORE_NET_TCP_H
#define P33R0X_CORE_NET_TCP_H

#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace p33r0x::net
{

/**
 * \if RUSSIAN
 * \brief Ошибка сетевого слоя (соединение, приём/передача, таймаут).
 * \else
 * \brief A network-layer error (connection, send/receive, timeout).
 * \endif
 */
class NetError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

/**
 * \if RUSSIAN
 * \brief Максимальный размер фрейма (защита от перерасхода памяти на вражеский len).
 *
 * 4 МиБ: легитимные кадры сейчас не превышают ~10 КиБ (handshake, текстовые
 * сообщения, DHT RPC); запас покрывает будущие чанки передачи файлов
 * (ожидаемо <= 1 МиБ). Кадр больше капа отклоняется до чтения payload, а
 * сам payload читается частями, поэтому молчащий пир удерживает не более
 * капа памяти на соединение.
 * \else
 * \brief Maximum frame size (protects against memory blow-up on a hostile length field).
 *
 * 4 MiB: legitimate frames do not exceed ~10 KiB today (handshake, text
 * messages, DHT RPC); the headroom covers future file-transfer chunks
 * (expected <= 1 MiB). An oversized frame is rejected before the payload is
 * read, and the payload itself is read in chunks, so a stalling peer holds at
 * most the cap of memory per connection.
 * \endif
 */
inline constexpr size_t kMaxFrameSize = size_t{ 4 } * 1024 * 1024;

/**
 * \if RUSSIAN
 * \brief TCP-соединение с фреймингом длины: [u32 LE length][payload].
 *
 * Адрес — имя хоста или IPv4/IPv6-литерал (разрешается через getaddrinfo;
 * перебираются все адреса, подключение к первому доступному).
 * Move-only; владеет дескриптором сокета.
 * \else
 * \brief TCP connection with length framing: [u32 LE length][payload].
 *
 * The address is a hostname or an IPv4/IPv6 literal (resolved via
 * getaddrinfo; all addresses are tried, connecting to the first reachable
 * one). Move-only; owns the socket descriptor.
 * \endif
 */
class TcpConnection
{
public:
    /**
     * \if RUSSIAN
     * \brief Подключиться к host:port. Бросает NetError при неудаче.
     * \else
     * \brief Connect to host:port. Throws NetError on failure.
     * \endif
     */
    static TcpConnection connect_to(const std::string& host, uint16_t port);

    /** \if RUSSIAN \brief Обёртка вокруг готового fd (принимает владение). \else \brief Wrap an existing fd (takes ownership). \endif */
    explicit TcpConnection(int fd);

    /** \if RUSSIAN \brief Закрывает сокет. \else \brief Closes the socket. \endif */
    ~TcpConnection();

    /** \if RUSSIAN \brief Перемещение. \else \brief Move. \endif */
    TcpConnection(TcpConnection&& other) noexcept;

    /** \if RUSSIAN \brief Перемещающее присваивание. \else \brief Move assignment. \endif */
    TcpConnection& operator=(TcpConnection&& other) noexcept;

    /** \if RUSSIAN \brief Копирование запрещено (владеет сокетом). \else \brief Copying is disabled (owns the socket). \endif */
    TcpConnection(const TcpConnection&) = delete;
    /** \if RUSSIAN \brief Копирование запрещено (владеет сокетом). \else \brief Copying is disabled (owns the socket). \endif */
    TcpConnection& operator=(const TcpConnection&) = delete;

    /**
     * \if RUSSIAN
     * \brief Отправить один фрейм (полностью, с учётом частичных записей).
     * \else
     * \brief Send one frame (fully, handling partial writes).
     * \endif
     */
    void send_frame(std::span<const uint8_t> data) const;

    /**
     * \if RUSSIAN
     * \brief Принять один фрейм. Бросает NetError на EOF/ошибке/таймауте.
     * \else
     * \brief Receive one frame. Throws NetError on EOF/error/timeout.
     * \endif
     */
    std::vector<uint8_t> recv_frame() const;

    /**
     * \if RUSSIAN
     * \brief Таймауты отправки/приёма в мс (0 — без таймаута).
     * \else
     * \brief Send/receive timeouts in ms (0 = no timeout).
     * \endif
     */
    void set_timeouts(int send_ms, int recv_ms) const;

    /** \if RUSSIAN \brief Дескриптор сокета (-1 если закрыто). \else \brief Socket descriptor (-1 if closed). \endif */
    int fd() const { return fd_; }

    /** \if RUSSIAN \brief Закрыть соединение (идемпотентно). \else \brief Close the connection (idempotent). \endif */
    void close();

    /**
     * \if RUSSIAN
     * \brief Наблюдаемый адрес удалённой стороны соединения (getpeername):
     *        текстовый хост + порт. Ложь, если сокет закрыт или адрес не
     *        разбирается. Нужно серверам, чтобы узнавать пира, подключившегося
     *        к ним (адрес такой, его видит сервер — для пиров за NAT это
     *        публичный адрес, а не локальный).
     * \else
     * \brief The observed address of the connection's remote side (getpeername):
     *        a textual host + port. False if the socket is closed or the address
     *        does not parse. Needed by servers to learn a peer that connected to
     *        them (the address as the server sees it — for a peer behind NAT this
     *        is the public address, not the local one).
     * \endif
     */
    bool peer_address(std::string& host, uint16_t& port) const;

private:
    /**
     * \if RUSSIAN
     * \brief Дескриптор сокета (-1 если закрыто).
     * \else
     * \brief Socket descriptor (-1 if closed).
     * \endif
     */
    int fd_ = -1;
};

/**
 * \if RUSSIAN
 * \brief TCP-слушатель: принимает соединения и отдаёт их как TcpConnection.
 *
 * Move-only; владеет слушающим дескриптором.
 * \else
 * \brief TCP listener: accepts connections and hands them out as TcpConnection.
 *
 * Move-only; owns the listening descriptor.
 * \endif
 */
class TcpListener
{
public:
    /**
     * \if RUSSIAN
     * \brief Слушать host:port (bind + listen). port=0 — эфемерный.
     * Бросает NetError при неудаче.
     * \else
     * \brief Listen on host:port (bind + listen). port=0 — ephemeral.
     * Throws NetError on failure.
     * \endif
     */
    static TcpListener listen_on(const std::string& host, uint16_t port);

    /** \if RUSSIAN \brief Закрывает слушающий сокет. \else \brief Closes the listening socket. \endif */
    ~TcpListener();

    /** \if RUSSIAN \brief Перемещение. \else \brief Move. \endif */
    TcpListener(TcpListener&& other) noexcept;

    /** \if RUSSIAN \brief Перемещающее присваивание. \else \brief Move assignment. \endif */
    TcpListener& operator=(TcpListener&& other) noexcept;

    /** \if RUSSIAN \brief Копирование запрещено (владеет сокетом). \else \brief Copying is disabled (owns the socket). \endif */
    TcpListener(const TcpListener&) = delete;
    /** \if RUSSIAN \brief Копирование запрещено (владеет сокетом). \else \brief Copying is disabled (owns the socket). \endif */
    TcpListener& operator=(const TcpListener&) = delete;

    /**
     * \if RUSSIAN
     * \brief Блокирующий accept_one: ждёт соединение. Бросает NetError на ошибке.
     * \else
     * \brief Blocking accept: waits for a connection. Throws NetError on error.
     * \endif
     */
    TcpConnection accept_one() const;

    /** \if RUSSIAN \brief Фактический порт (port=0 -> эфемерный). \else \brief The actual port (port=0 -> ephemeral). \endif */
    int port() const { return port_; }

    /**
     * \if RUSSIAN
     * \brief Дескриптор слушающего сокета (-1 если закрыт): для setsockopt
     *        до accept (например, размер окна приёма).
     * \else
     * \brief The listening socket descriptor (-1 if closed): for setsockopt
     *        before accept (e.g. the receive window size).
     * \endif
     */
    int fd() const { return fd_; }

    /** \if RUSSIAN \brief Закрыть слушатель (идемпотентно). \else \brief Close the listener (idempotent). \endif */
    void close();

private:
    /**
     * \if RUSSIAN
     * \brief Обёртка вокруг готового слушающего fd (принимает владение).
     * \else
     * \brief Wraps an existing listening fd (takes ownership).
     * \endif
     */
    TcpListener(int fd, uint16_t port);
    /**
     * \if RUSSIAN
     * \brief Слушающий дескриптор (-1 если закрыто).
     * \else
     * \brief Listening descriptor (-1 if closed).
     * \endif
     */
    int fd_ = -1;
    /**
     * \if RUSSIAN
     * \brief Фактический порт (port=0 -> эфемерный).
     * \else
     * \brief The actual port (port=0 -> ephemeral).
     * \endif
     */
    uint16_t port_ = 0;
};

} // namespace p33r0x::net

#endif // P33R0X_CORE_NET_TCP_H