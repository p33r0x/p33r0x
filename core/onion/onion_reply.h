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
 * \brief Reply relay: ответный путь onion-цепочки (ONION.md §11, вариант A).
 *
 * A сидит за NAT и своего onion-адреса не имеет, а получатель видит только IP
 * последнего реле (не IP A) — прямой ответ невозможен без раскрытия IP A.
 * Поэтому A выбирает **reply relay** и регистрируется на нём (подписанная
 * регистрация: отпечаток + текущий адрес + подпись ключом идентичности), а в
 * своём onion-дескрипторе указывает адрес reply relay. Получатель разрешает
 * дескриптор A, строит цепочку до reply relay (как final_dest) и шлёт ответный
 * сессионный конверт; последний hop передаёт конверт reply relay, тот читает
 * recipient_fp из открытой AAD-части конверта, находит адрес A по регистрации и
 * пересылает конверт на него. IP A скрыт от получателя (виден только reply
 * relay); session-ключи end-to-end (reply relay их не видит).
 *
 * ReplyRelayServer — stateful UDP-сервер (в отличие от stateless onion-hop):
 * держит в памяти {отпечаток -> адрес} с TTL. Один поток: приём ->
 * регистрация (маркер 0xFE) или конверт (иначе) -> форвард/дроп. Тихие дропы
 * (не отвечаем на мусор). Счётчики приём/регистрация/форвард/дроп.
 * \else
 * \file
 * \brief The reply relay: the onion chain's return path (ONION.md sec. 11,
 *        option A).
 *
 * A sits behind NAT and has no onion address of its own, and the recipient sees
 * only the last relay's IP (not A's) — a direct reply is impossible without
 * revealing A's IP. So A picks a **reply relay** and registers on it (a signed
 * registration: fingerprint + current address + a signature by the identity
 * key), and points its onion descriptor at the reply relay's address. The
 * recipient resolves A's descriptor, builds a chain to the reply relay (as
 * final_dest) and sends the reply session envelope; the last hop hands the
 * envelope to the reply relay, which reads recipient_fp from the envelope's
 * plaintext AAD, finds A's address by the registration and forwards the
 * envelope there. A's IP is hidden from the recipient (only the reply relay
 * sees it); the session keys are end-to-end (the reply relay never sees them).
 *
 * ReplyRelayServer is a stateful UDP server (unlike the stateless onion-hop):
 * it keeps {fingerprint -> address} in memory with a TTL. One thread: receive
 * -> registration (marker 0xFE) or envelope (otherwise) -> forward/drop.
 * Silent drops (never answer garbage). Counters received/registered/forwarded/
 * dropped.
 * \endif
 */
#ifndef P33R0X_CORE_ONION_ONION_REPLY_H
#define P33R0X_CORE_ONION_ONION_REPLY_H

#include "crypto/gost.h"
#include "net/udp.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace p33r0x::onion
{

/**
 * \if RUSSIAN
 * \brief Маркер-байт (offset 0) кадра регистрации reply relay. Кадр сессии
 *        начинается с kProtocolVersion (3), поэтому 0xFE не коллидирует.
 * \else
 * \brief The marker byte (offset 0) of a reply-relay registration frame. A
 *        session envelope starts with kProtocolVersion (3), so 0xFE never
 *        collides.
 * \endif
 */
inline constexpr uint8_t kReplyRegisterMarker = 0xfe;

/**
 * \if RUSSIAN
 * \brief Собрать и подписать регистрацию на reply relay: A регистрирует свой
 *        текущий адрес (host:port), чтобы реле пересылало на него ответы.
 *
 * Кадр: marker(1) || fingerprint(32) || pub(128) || host_len(1) || host ||
 * port(2 LE) || sig(128); sig подписывает fingerprint||pub||host_len||host||port
 * ключом идентичности A. Бросает CryptoError, если identity без закрытого ключа;
 * std::invalid_argument, если host длиннее 255 байт.
 * \else
 * \brief Build and sign a reply-relay registration: A registers its current
 *        address (host:port) so the relay forwards replies to it.
 *
 * Frame: marker(1) || fingerprint(32) || pub(128) || host_len(1) || host ||
 * port(2 LE) || sig(128); sig signs fingerprint||pub||host_len||host||port with
 * A's identity key. Throws CryptoError if identity has no private key;
 * std::invalid_argument if the host is longer than 255 bytes.
 * \endif
 */
std::vector<uint8_t> make_reply_registration(const crypto::KeyPair& identity,
                                             std::string_view       host,
                                             uint16_t               port);

/**
 * \if RUSSIAN
 * \brief Разобранный кадр регистрации (без проверки подписи).
 * \else
 * \brief A parsed registration frame (before the signature check).
 * \endif
 */
struct ReplyRegistration
{
    /** \if RUSSIAN \brief Отпечаток идентичности A (32 байта) — ключ поиска в реле. \else \brief A's identity fingerprint (32 bytes) — the relay's lookup key. \endif */
    std::array<uint8_t, 32> fp{};
    /** \if RUSSIAN \brief Публичный ключ A: raw x||y, 128 байт (для проверки подписи). \else \brief A's public key: raw x||y, 128 bytes (for the signature check). \endif */
    std::vector<uint8_t> pub;
    /** \if RUSSIAN \brief Текущий адрес A (host), куда реле пересылает ответы. \else \brief A's current address (host) the relay forwards replies to. \endif */
    std::string host;
    /** \if RUSSIAN \brief Порт A. \else \brief A's port. \endif */
    uint16_t port = 0;
    /** \if RUSSIAN \brief Подпись A: 128 байт. \else \brief A's signature: 128 bytes. \endif */
    std::vector<uint8_t> sig;
};

/**
 * \if RUSSIAN
 * \brief Разобрать кадр регистрации (marker || fp || pub || host || port ||
 *        sig). Ложь на повреждённых данных (out не меняется); подпись не
 *        проверяет (см. verify_reply_registration).
 * \else
 * \brief Parse a registration frame (marker || fp || pub || host || port ||
 *        sig). False on malformed data (out unchanged); does not check the
 *        signature (see verify_reply_registration).
 * \endif
 */
bool parse_reply_registration(std::span<const uint8_t> data, ReplyRegistration& out);

/**
 * \if RUSSIAN
 * \brief Проверить регистрацию: подпись валидна под pub из кадра, и pub даёт
 *        отпечаток из кадра. Ложь при любом расхождении (не бросает).
 * \else
 * \brief Verify a registration: the signature is valid under the frame's pub,
 *        and the pub yields the frame's fingerprint. False on any mismatch (does
 *        not throw).
 * \endif
 */
bool verify_reply_registration(const ReplyRegistration& reg);

/**
 * \if RUSSIAN
 * \brief Прочитать recipient_fp (32 байта) из открытой AAD-части сессионного
 *        конверта (ver(1) type(1) ttl(8) sender_fp(32) -> recipient_fp со
 *        смещения 42; wire-раскладка protocol/session). Ложь, если данных
 *        слишком мало.
 * \else
 * \brief Read recipient_fp (32 bytes) from a session envelope's plaintext AAD
 *        (ver(1) type(1) ttl(8) sender_fp(32) -> recipient_fp at offset 42; the
 *        protocol/session wire layout). False if there is too little data.
 * \endif
 */
bool envelope_recipient_fp(std::span<const uint8_t> wire, std::array<uint8_t, 32>& fp_out);

/**
 * \if RUSSIAN
 * \brief Настройки reply relay.
 * \else
 * \brief Reply-relay settings.
 * \endif
 */
struct ReplyRelayOptions
{
    /**
     * \if RUSSIAN
     * \brief TTL регистрации, мс (по умолчанию 5 минут): A обновляет её
     *        периодически; просроченные регистрации выбрасываются.
     * \else
     * \brief The registration TTL, ms (5 minutes by default): A refreshes it
     *        periodically; expired registrations are dropped.
     * \endif
     */
    uint64_t registration_ttl_ms = 300'000;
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
 * \brief Reply relay: stateful UDP-сервер ответного пути (ONION.md §11).
 *
 * Запускается в собственном потоке (конструктор), останавливается stop() /
 * деструктором (флаг + join + close сокета, идемпотентно). Держит
 * {отпечаток -> адрес} с TTL (только в потоке run(), без мьютекса). Потокобезопасные
 * счётчики — для тестов/статистики.
 * \else
 * \brief The reply relay: a stateful UDP server for the return path (ONION.md
 *        sec. 11).
 *
 * Runs in its own thread (the constructor), stopped by stop() / the destructor
 * (a flag + join + socket close, idempotent). Keeps {fingerprint -> address}
 * with a TTL (run-thread only, no mutex). Thread-safe counters for tests /
 * stats.
 * \endif
 */
class ReplyRelayServer
{
public:
    /**
     * \if RUSSIAN
     * \brief Построить и запустить: bind порта, поток приёма/форварда.
     *        Бросает NetError, если сокет не привязать.
     * \else
     * \brief Build and start: bind the port, the receive/forward thread.
     *        Throws NetError if the socket cannot be bound.
     * \endif
     */
    ReplyRelayServer(const std::string& host, std::uint16_t port, ReplyRelayOptions options = {});
    /** \if RUSSIAN \brief Останавливает (stop()). \else \brief Stops (stop()). \endif */
    ~ReplyRelayServer();

    /** \if RUSSIAN \brief Копирование запрещено (поток ссылается на *this). \else \brief Copying is disabled (the thread refers to *this). \endif */
    ReplyRelayServer(const ReplyRelayServer&) = delete;
    /** \if RUSSIAN \brief Копирование запрещено. \else \brief Copying is disabled. \endif */
    ReplyRelayServer& operator=(const ReplyRelayServer&) = delete;
    /** \if RUSSIAN \brief Перемещение запрещено. \else \brief Moving is disabled. \endif */
    ReplyRelayServer(ReplyRelayServer&&) = delete;
    /** \if RUSSIAN \brief Перемещение запрещено. \else \brief Moving is disabled. \endif */
    ReplyRelayServer& operator=(ReplyRelayServer&&) = delete;

    /** \if RUSSIAN \brief Фактический порт (port=0 -> эфемерный). \else \brief The actual port (port=0 -> ephemeral). \endif */
    std::uint16_t port() const { return socket_.local_port(); }
    /** \if RUSSIAN \brief Принято датаграмм. \else \brief Datagramas received. \endif */
    std::uint64_t received() const { return received_.load(); }
    /** \if RUSSIAN \brief Успешных регистраций. \else \brief Successful registrations. \endif */
    std::uint64_t registered() const { return registered_.load(); }
    /** \if RUSSIAN \brief Успешно переслано конвертов зарегистрированным адресам. \else \brief Successfully forwarded envelopes to registered addresses. \endif */
    std::uint64_t forwarded() const { return forwarded_.load(); }
    /** \if RUSSIAN \brief Дропнуто (битая регистрация / неизвестный fp / отправка). \else \brief Dropped (broken registration / unknown fp / send failure). \endif */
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
     * \brief Запись регистрации: адрес + срок жизни (unix-мс).
     * \else
     * \brief A registration entry: the address + the expiry (unix-ms).
     * \endif
     */
    struct Entry
    {
        /** \if RUSSIAN \brief Host для send_to. \else \brief The host for send_to. \endif */
        std::string host;
        /** \if RUSSIAN \brief Порт. \else \brief The port. \endif */
        std::uint16_t port = 0;
        /** \if RUSSIAN \brief Дедлайн жизни (unix-мс). \else \brief The expiry deadline (unix-ms). \endif */
        std::uint64_t expires_at = 0;
    };

    /**
     * \if RUSSIAN
     * \brief Цикл потока: приём -> регистрация (маркер) или конверт ->
     *        обработка; чистка просроченных регистраций.
     * \else
     * \brief The thread loop: receive -> registration (marker) or envelope ->
     *        handle; purge expired registrations.
     * \endif
     */
    void run();

    /**
     * \if RUSSIAN
     * \brief Обработать кадр регистрации: разобрать + проверить подпись,
     *        иначе сохранить {fp -> адрес} с TTL. Провал — тихий дроп.
     * \else
     * \brief Handle a registration frame: parse + verify the signature, else
     *        store {fp -> address} with a TTL. Failure — a silent drop.
     * \endif
     */
    void handle_registration(std::span<const uint8_t> data, std::uint64_t now_ms);

    /**
     * \if RUSSIAN
     * \brief Обработать конверт: прочитать recipient_fp, найти регистрацию и
     *        переслать конверт на адрес. Нет регистрации / истекла / ошибка
     *        отправки — тихий дроп.
     * \else
     * \brief Handle an envelope: read recipient_fp, find the registration and
     *        forward the envelope to the address. No registration / expired /
     *        send error — a silent drop.
     * \endif
     */
    void handle_envelope(std::span<const uint8_t> data, std::uint64_t now_ms);

    /**
     * \if RUSSIAN
     * \brief Удалить регистрации с истёкшим сроком (now_ms >= expires_at).
     * \else
     * \brief Remove registrations past their expiry (now_ms >= expires_at).
     * \endif
     */
    void purge_expired(std::uint64_t now_ms);

    /** \if RUSSIAN \brief UDP-порт: приём регистраций и конвертов, форвард ответов. \else \brief The UDP port: receives registrations and envelopes, forwards replies. \endif */
    net::UdpSocket socket_;
    /** \if RUSSIAN \brief Настройки (TTL, poll). \else \brief The settings (TTL, poll). \endif */
    ReplyRelayOptions options_;
    /** \if RUSSIAN \brief Фоновый поток приёма/форварда. \else \brief The background receive/forward thread. \endif */
    std::thread thread_;
    /** \if RUSSIAN \brief Флаг остановки. \else \brief The stop flag. \endif */
    std::atomic<bool> stop_{ false };
    /** \if RUSSIAN \brief {отпечаток -> регистрация}; только в потоке run(). \else \brief {fingerprint -> registration}; run-thread only. \endif */
    std::map<std::array<uint8_t, 32>, Entry> registrations_;
    /** \if RUSSIAN \brief Принято датаграмм. \else \brief Datagramas received. \endif */
    std::atomic<std::uint64_t> received_{ 0 };
    /** \if RUSSIAN \brief Успешных регистраций. \else \brief Successful registrations. \endif */
    std::atomic<std::uint64_t> registered_{ 0 };
    /** \if RUSSIAN \brief Успешно переслано конвертов. \else \brief Successfully forwarded envelopes. \endif */
    std::atomic<std::uint64_t> forwarded_{ 0 };
    /** \if RUSSIAN \brief Дропнуто. \else \brief Dropped. \endif */
    std::atomic<std::uint64_t> dropped_{ 0 };
};

} // namespace p33r0x::onion

#endif // P33R0X_CORE_ONION_ONION_REPLY_H