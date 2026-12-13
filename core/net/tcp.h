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
 * \brief TCP-транспорт v1.
 *
 * Фрейминг длины [u32 LE][payload], TcpConnection/TcpListener. Пока только
 * IPv4-литералы и loopback; IPv6/DNS — позже.
 * \else
 * \file
 * \brief The v1 TCP transport.
 *
 * Length framing [u32 LE][payload], TcpConnection/TcpListener. IPv4
 * literals and loopback only for now; IPv6/DNS later.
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
 * \else
 * \brief Maximum frame size (protects against memory blow-up on a hostile length field).
 * \endif
 */
inline constexpr size_t kMaxFrameSize = size_t{ 64 } * 1024 * 1024;

/**
 * \if RUSSIAN
 * \brief TCP-соединение с фреймингом длины: [u32 LE length][payload].
 *
 * v1: только IPv4-литералы и "localhost"/"" (loopback); IPv6/DNS — позже.
 * Move-only; владеет дескриптором сокета.
 * \else
 * \brief TCP connection with length framing: [u32 LE length][payload].
 *
 * v1: IPv4 literals and "localhost"/"" (loopback) only; IPv6/DNS later.
 * Move-only; owns the socket descriptor.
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
    uint16_t port() const { return port_; }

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