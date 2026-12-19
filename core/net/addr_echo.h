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
 * \brief STUN-подобный сервис наблюдения адреса (PLAN §5.2, шаг A).
 *
 * Клиент отправляет на сервер короткий запрос (магия + версия + txid);
 * сервер отвечает наблюдаемым адресом отправителя (family + байты адреса +
 * порт) — ровно то,
 * что видит его NAT. Это «mapped address» из STUN (RFC 5389), но без его
 * атрибутов: сеть закрытая, интероп не нужен. Два порта одного сервера
 * позволяют зондировать тип NAT (nat_probe.h). Сервер (AddrEchoServer)
 * крутится на seed-узле и в тестах.
 * \else
 * \file
 * \brief A STUN-like observed-address service (PLAN §5.2, step A).
 *
 * The client sends a short request (magic + version + txid); the server
 * answers with the sender's observed address (family + address bytes + port)
 * — exactly what
 * its NAT sees. This is the STUN "mapped address" (RFC 5389) without its
 * attributes: the network is closed, no interop is needed. Two ports of one
 * server allow probing the NAT type (nat_probe.h). The server
 * (AddrEchoServer) runs on the seed node and in tests.
 * \endif
 */
#ifndef P33R0X_CORE_NET_ADDR_ECHO_H
#define P33R0X_CORE_NET_ADDR_ECHO_H

#include "net/tcp.h" // NetError
#include "net/udp.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace p33r0x::net
{

/**
 * \if RUSSIAN
 * \brief Магия запроса addr-echo (u32 LE на wire): ASCII "P3RE".
 * \else
 * \brief The addr-echo request magic (u32 LE on the wire): ASCII "P3RE".
 * \endif
 */
inline constexpr uint32_t kAddrEchoMagic = 0x50335245;

/**
 * \if RUSSIAN
 * \brief Размер transaction id: 8 случайных байт в запросе, эхо в ответе.
 *        Защита от подделки ответа off-path атакующим (как transaction id
 *        в STUN): не зная эхо, чужой датаграмм не принимается.
 * \else
 * \brief The transaction id size: 8 random bytes in the request, echoed in
 *        the answer. Response-forgery protection against an off-path
 *        attacker (like the STUN transaction id): without knowing the echo,
 *        a foreign datagram is not accepted.
 * \endif
 */
inline constexpr std::size_t kAddrEchoTxIdSize = 8;

/**
 * \if RUSSIAN
 * \brief Размер запроса: magic(4) + version(1) + txid(8) = 13 байт.
 * \else
 * \brief The request size: magic(4) + version(1) + txid(8) = 13 bytes.
 * \endif
 */
inline constexpr std::size_t kAddrEchoRequestSize = 4 + 1 + kAddrEchoTxIdSize;

/**
 * \if RUSSIAN
 * \brief Размер адресной части ответа (кодек encode/decode_observed_addr):
 *        family(1) + addr(16) + port(2 LE) = 19 байт.
 * \else
 * \brief The address part size of the answer (the encode/decode_observed_addr
 *        codec): family(1) + addr(16) + port(2 LE) = 19 bytes.
 * \endif
 */
inline constexpr std::size_t kAddrEchoAddressSize = 19;

/**
 * \if RUSSIAN
 * \brief Полный размер ответа: txid(8) + address(19) = 27 байт. Версия в
 *        ответе не дублируется: формат ответа следует версии запроса
 *        (VERSIONING §2.1).
 * \else
 * \brief The full answer size: txid(8) + address(19) = 27 bytes. The answer
 *        carries no version of its own: its format follows the request's
 *        version (VERSIONING §2.1).
 * \endif
 */
inline constexpr std::size_t kAddrEchoResponseSize = kAddrEchoTxIdSize + kAddrEchoAddressSize;

/**
 * \if RUSSIAN
 * \brief Наблюдаемый адрес: текстовая форма + семейство + байты + порт.
 *
 * `host` — текстовая форма, как её даёт recv_from() (пригодна для send_to);
 * `addr` — байты адреса (IPv4 в первых 4 байтах, IPv6 — все 16).
 * \else
 * \brief An observed address: textual form + family + bytes + port.
 *
 * `host` is the textual form as reported by recv_from() (usable with
 * send_to); `addr` is the address bytes (IPv4 in the first 4 bytes, IPv6 in
 * all 16).
 * \endif
 */
struct ObservedAddr
{
    /**
     * \if RUSSIAN
     * \brief Текстовая форма хоста (для send_to); пуста в decoded-экземлярах.
     * \else
     * \brief The textual host form (for send_to); empty in decoded instances.
     * \endif
     */
    std::string host;
    /**
     * \if RUSSIAN
     * \brief Семейство: 4 (IPv4) или 6 (IPv6).
     * \else
     * \brief The family: 4 (IPv4) or 6 (IPv6).
     * \endif
     */
    uint8_t family = 0;
    /**
     * \if RUSSIAN
     * \brief Байты адреса (IPv4 — первые 4; IPv6 — все 16).
     * \else
     * \brief The address bytes (IPv4 — the first 4; IPv6 — all 16).
     * \endif
     */
    std::array<uint8_t, 16> addr{};
    /**
     * \if RUSSIAN
     * \brief Порт.
     * \else
     * \brief The port.
     * \endif
     */
    uint16_t port = 0;
};

/**
 * \if RUSSIAN
 * \brief Разобрать текстовый хост в семейство + байты адреса (inet_pton:
 *        сначала IPv4, потом IPv6). Ложь при разборе.
 * \else
 * \brief Parse a textual host into a family + address bytes (inet_pton:
 *        IPv4 first, then IPv6). False on a parse failure.
 * \endif
 */
bool parse_host_to_bytes(const std::string& host, uint8_t& family, std::array<uint8_t, 16>& addr);

/**
 * \if RUSSIAN
 * \brief Собрать wire-формат ответа: family(1) || addr(16) || port(u16 LE).
 *        Ложь при семействе вне {4, 6} (out не меняется).
 * \else
 * \brief Build the wire response format: family(1) || addr(16) ||
 *        port(u16 LE). False for a family outside {4, 6} (out unchanged).
 * \endif
 */
bool encode_observed_addr(const ObservedAddr& observed, std::vector<uint8_t>& out);

/**
 * \if RUSSIAN
 * \brief Разобрать wire-формат ответа в ObservedAddr (host остаётся пустым).
 *        Ложь на повреждённых данных или семействе вне {4, 6}.
 * \else
 * \brief Parse the wire response format into an ObservedAddr (host stays
 *        empty). False on malformed data or a family outside {4, 6}.
 * \endif
 */
bool decode_observed_addr(std::span<const uint8_t> data, ObservedAddr& out);

/**
 * \if RUSSIAN
 * \brief Запросить наблюдаемый адрес у host:port через готовый сокет.
 *
 * Сокет должен быть привязан (один и тот же сокет для нескольких запросов —
 * так зондируется тип NAT). Отправляет запрос (магия + версия + txid), ждёт
 * ответ до timeout_ms. Возвращает true и заполняет out при успешном ответе; false при
 * таймауте или повреждённом ответе. Бросает NetError при ошибке сокета.
 * \else
 * \brief Query the observed address at host:port through an existing socket.
 *
 * The socket must be bound (the same socket for several queries — that is
 * how the NAT type is probed). Sends the request (magic + version + txid),
 * waits for the answer up to timeout_ms. Returns true and fills out on a good answer; false on a
 * timeout or a malformed answer. Throws NetError on a socket error.
 * \endif
 */
bool query_observed_addr_on(const UdpSocket&   sock,
                            const std::string& host,
                            uint16_t           port,
                            uint32_t           timeout_ms,
                            ObservedAddr&      out);

/**
 * \if RUSSIAN
 * \brief То же, что query_observed_addr_on, но с собственным сокетом
 *        (привязка local_host:local_port; пусто/0 — эфемерный).
 * \else
 * \brief Same as query_observed_addr_on, but with its own socket (bound to
 *        local_host:local_port; empty/0 — ephemeral).
 * \endif
 */
bool query_observed_addr(const std::string& local_host,
                         uint16_t           local_port,
                         const std::string& host,
                         uint16_t           port,
                         uint32_t           timeout_ms,
                         ObservedAddr&      out);

/**
 * \if RUSSIAN
 * \brief UDP-сервис, отвечающий наблюдаемым адресом отправителя (PLAN §5.2).
 *
 * Конструктор привязывает сокет и запускает фоновый поток: валидный
 * запрос (магия + поддерживаемая версия) -> ответ с адресом отправителя;
 * прочее игнорируется.
 * Не копируется и не перемещается (поток ссылается на *this); деструктор
 * останавливает поток.
 * \else
 * \brief A UDP service answering with the sender's observed address
 *        (PLAN §5.2).
 *
 * The constructor binds the socket and starts the background thread: a
 * valid request (magic + a supported version) -> an answer with the sender's
 * address; anything else is ignored. Non-copyable and non-movable (the thread refers to *this); the
 * destructor stops the thread.
 * \endif
 */
class AddrEchoServer
{
public:
    /**
     * \if RUSSIAN
     * \brief Привязать сокет и запустить фоновый поток (host — имя/IPv4/IPv6
     *        или пусто — все интерфейсы; port=0 — эфемерный, см. port()).
     *        Бросает NetError, если сокет не привязывается.
     * \else
     * \brief Bind the socket and start the background thread (host — a
     *        name/IPv4/IPv6 or empty — all interfaces; port=0 — ephemeral,
     *        see port()). Throws NetError if the socket cannot be bound.
     * \endif
     */
    explicit AddrEchoServer(const std::string& host, uint16_t port);

    /**
     * \if RUSSIAN
     * \brief Останавливает фоновый поток и закрывает сокет (идемпотентно).
     * \else
     * \brief Stops the background thread and closes the socket (idempotent).
     * \endif
     */
    ~AddrEchoServer();

    /**
     * \if RUSSIAN
     * \brief Копирование запрещено.
     * \else
     * \brief Copying is disabled.
     * \endif
     */
    AddrEchoServer(const AddrEchoServer&) = delete;
    /**
     * \if RUSSIAN
     * \brief Копирование запрещено.
     * \else
     * \brief Copying is disabled.
     * \endif
     */
    AddrEchoServer& operator=(const AddrEchoServer&) = delete;
    /**
     * \if RUSSIAN
     * \brief Перемещение запрещено (поток ссылается на *this).
     * \else
     * \brief Moving is disabled (the thread refers to *this).
     * \endif
     */
    AddrEchoServer(AddrEchoServer&&) = delete;
    /**
     * \if RUSSIAN
     * \brief Перемещение запрещено.
     * \else
     * \brief Moving is disabled.
     * \endif
     */
    AddrEchoServer& operator=(AddrEchoServer&&) = delete;

    /**
     * \if RUSSIAN
     * \brief Фактический порт сервера (port=0 при привязке -> эфемерный).
     * \else
     * \brief The actual server port (port=0 at bind -> ephemeral).
     * \endif
     */
    uint16_t port() const { return socket_.local_port(); }

    /**
     * \if RUSSIAN
     * \brief Число обработанных запросов (для тестов/статистики).
     * \else
     * \brief The number of handled requests (for tests/statistics).
     * \endif
     */
    uint64_t echo_count() const { return echoes_.load(); }

    /**
     * \if RUSSIAN
     * \brief Остановить: флаг + ожидание потока + закрытие сокета.
     *        Идемпотентно.
     * \else
     * \brief Stop: a flag + join the thread + close the socket. Idempotent.
     * \endif
     */
    void stop();

private:
    /**
     * \if RUSSIAN
     * \brief Цикл фонового потока: приём (короткий таймаут, чтобы видеть
     *        stop_), валидный запрос -> ответ с адресом отправителя.
     * \else
     * \brief The background thread loop: receive (a short timeout, to notice
     *        stop_), a valid request -> an answer with the sender's address.
     * \endif
     */
    void run();

    /**
     * \if RUSSIAN
     * \brief Локальный UDP-сокет.
     * \else
     * \brief The local UDP socket.
     * \endif
     */
    UdpSocket socket_;
    /**
     * \if RUSSIAN
     * \brief Фоновый поток.
     * \else
     * \brief The background thread.
     * \endif
     */
    std::thread thread_;
    /**
     * \if RUSSIAN
     * \brief Флаг остановки (атомарный).
     * \else
     * \brief The stop flag (atomic).
     * \endif
     */
    std::atomic<bool> stop_{ false };
    /**
     * \if RUSSIAN
     * \brief Счётчик обработанных запросов (атомарный).
     * \else
     * \brief The handled-request counter (atomic).
     * \endif
     */
    std::atomic<uint64_t> echoes_{ 0 };
};

} // namespace p33r0x::net

#endif // P33R0X_CORE_NET_ADDR_ECHO_H