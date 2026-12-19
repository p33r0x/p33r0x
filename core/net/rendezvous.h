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
 * \brief Rendezvous-релей: обмен наблюдаемыми адресами (PLAN §5.2, шаг B).
 *
 * Пир держит постоянное TCP-соединение с ретранслятором (intro point):
 * регистрируется отпечатком идентичности (+ необязательным наблюдаемым UDP
 * адресом из addr-echo), держит соединение heartbeat'ами и по запросу
 * получает наблюдаемый адрес другого зарегистрированного пира. Это второй
 * канал обмена адресами после DHT (шаг A); пересылка пакетов через релей —
 * не v1 (фаза 3, onion §5.4).
 *
 * Протокол (фреймы [u32 LE len][payload], payload = [ver u8][type u8][body]):
 * - пир -> релей: REGISTER {fp[32], has_udp, family, addr[16], port};
 *   RENDEZVOUS_REQ {target_fp[32]}; PING {}
 * - релей -> пир: REGISTER_OK {host_len, host, port} (наблюдаемый TCP-
 *   адрес пирa); RENDEZVOUS_RSP {found, target_fp, has_udp, family,
 *   addr[16], port, host_len, host, port}; PONG {}
 *
 * Ретранслятор НЕ аутентифицирует пиров (любой может зарегистрировать
 * любой отпечаток) — адрес из ответа используется только как подсказка для
 * hole punching; подлинность обеспечивает handshake (§3).
 * \else
 * \file
 * \brief The rendezvous relay: exchanging observed addresses (PLAN §5.2,
 *        step B).
 *
 * A peer keeps a persistent TCP connection to the relay (intro point): it
 * registers with its identity fingerprint (+ an optional observed UDP
 * address from addr-echo), holds the connection with heartbeats, and on
 * request receives the observed address of another registered peer. This is
 * the second address-exchange channel after the DHT (step A); packet
 * forwarding through the relay is not in v1 (phase 3, onion §5.4).
 *
 * Protocol (frames [u32 LE len][payload], payload = [ver u8][type u8][body]):
 * - peer -> relay: REGISTER {fp[32], has_udp, family, addr[16], port};
 *   RENDEZVOUS_REQ {target_fp[32]}; PING {}
 * - relay -> peer: REGISTER_OK {host_len, host, port} (the peer's observed
 *   TCP address); RENDEZVOUS_RSP {found, target_fp, has_udp, family,
 *   addr[16], port, host_len, host, port}; PONG {}
 *
 * The relay does NOT authenticate peers (anyone may register any
 * fingerprint) — the answer's address is only a hint for hole punching;
 * authenticity is provided by the handshake (§3).
 * \endif
 */
#ifndef P33R0X_CORE_NET_RENDEZVOUS_H
#define P33R0X_CORE_NET_RENDEZVOUS_H

#include "net/addr_echo.h" // ObservedAddr
#include "net/tcp.h"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace p33r0x::net
{

/**
 * \if RUSSIAN
 * \brief Типы сообщений rendezvous-протокола (пир -> релей: 1..3, релей ->
 *        пир: 128+).
 * \else
 * \brief The message types of the rendezvous protocol (peer -> relay:
 *        1..3, relay -> peer: 128+).
 * \endif
 */
inline constexpr uint8_t kRvRegister = 1;
/** \if RUSSIAN \brief Запрос адреса пира. \else \brief A peer address request. \endif */
inline constexpr uint8_t kRvRendezvousReq = 2;
/** \if RUSSIAN \brief Heartbeat пира. \else \brief The peer heartbeat. \endif */
inline constexpr uint8_t kRvPing = 3;
/** \if RUSSIAN \brief Подтверждение регистрации (наблюдаемый TCP-адрес). \else \brief Registration acknowledgement (the observed TCP address). \endif */
inline constexpr uint8_t kRvRegisterOk = 128;
/** \if RUSSIAN \brief Ответ на запрос адреса. \else \brief The address request answer. \endif */
inline constexpr uint8_t kRvRendezvousRsp = 129;
/** \if RUSSIAN \brief Ответ на heartbeat. \else \brief The heartbeat answer. \endif */
inline constexpr uint8_t kRvPong = 130;
/**
 * \if RUSSIAN
 * \brief Явный отказ: версия кадра вне окна приёмки.
 *        Payload: `[min u8][max u8]` — окно поддерживаемых версий
 *        отправителя. Отправляется только для структурно корректного
 *        кадра; битым кадрам ответа нет (VERSIONING §2.1).
 * \else
 * \brief Explicit rejection: the frame version is outside the acceptance
 *        window. Payload: `[min u8][max u8]` — the sender's supported-version
 *        window. Sent only for a structurally correct frame; malformed frames
 *        get no answer (VERSIONING §2.1).
 * \endif
 */
inline constexpr uint8_t kRvErrorUnsupportedVersion = 131;

/**
 * \if RUSSIAN
 * \brief Heartbeat по умолчанию: 30 с (держит NAT-mapping до соединения).
 * \else
 * \brief The default heartbeat: 30 s (holds the NAT mapping of the
 *        connection).
 * \endif
 */
inline constexpr uint32_t kDefaultHeartbeatMs = 30'000;

/**
 * \if RUSSIAN
 * \brief Сообщение REGISTER (пир -> релей): отпечаток + необязательный
 *        наблюдаемый UDP-адрес.
 * \else
 * \brief The REGISTER message (peer -> relay): the fingerprint + an
 *        optional observed UDP address.
 * \endif
 */
struct RegisterMsg
{
    /**
     * \if RUSSIAN
     * \brief Отпечаток идентичности пира (32 байта).
     * \else
     * \brief The peer's identity fingerprint (32 bytes).
     * \endif
     */
    std::array<uint8_t, 32> fp{};
    /**
     * \if RUSSIAN
     * \brief Есть ли наблюдаемый UDP-адрес в сообщении.
     * \else
     * \brief Whether the message carries an observed UDP address.
     * \endif
     */
    bool has_udp = false;
    /**
     * \if RUSSIAN
     * \brief Семейство UDP-адреса: 4 или 6.
     * \else
     * \brief The UDP address family: 4 or 6.
     * \endif
     */
    uint8_t family = 0;
    /**
     * \if RUSSIAN
     * \brief Байты UDP-адреса.
     * \else
     * \brief The UDP address bytes.
     * \endif
     */
    std::array<uint8_t, 16> addr{};
    /**
     * \if RUSSIAN
     * \brief Порт UDP-адреса.
     * \else
     * \brief The UDP address port.
     * \endif
     */
    uint16_t port = 0;
};

/**
 * \if RUSSIAN
 * \brief Информация о пире из ответа RENDEZVOUS_RSP (и для сервера при
 *        сборке ответа).
 * \else
 * \brief Peer information from a RENDEZVOUS_RSP answer (and for the server
 *        when building the answer).
 * \endif
 */
struct RendezvousInfo
{
    /**
     * \if RUSSIAN
     * \brief Найден ли таргет (подключён ли к ретранслятору).
     * \else
     * \brief Whether the target was found (connected to the relay).
     * \endif
     */
    bool found = false;
    /**
     * \if RUSSIAN
     * \brief Отпечаток запрошенного пира.
     * \else
     * \brief The requested peer's fingerprint.
     * \endif
     */
    std::array<uint8_t, 32> target_fp{};
    /**
     * \if RUSSIAN
     * \brief Есть ли в записи наблюдаемый UDP-адрес.
     * \else
     * \brief Whether the registration carries an observed UDP address.
     * \endif
     */
    bool has_udp = false;
    /**
     * \if RUSSIAN
     * \brief Семейство UDP-адреса: 4 или 6.
     * \else
     * \brief The UDP address family: 4 or 6.
     * \endif
     */
    uint8_t udp_family = 0;
    /**
     * \if RUSSIAN
     * \brief Байты UDP-адреса (подсказка для hole punching).
     * \else
     * \brief The UDP address bytes (the hole-punching hint).
     * \endif
     */
    std::array<uint8_t, 16> udp_addr{};
    /**
     * \if RUSSIAN
     * \brief Порт UDP-адреса.
     * \else
     * \brief The UDP address port.
     * \endif
     */
    uint16_t udp_port = 0;
    /**
     * \if RUSSIAN
     * \brief Наблюдаемый ретранслятором TCP-хост пира (диагностика /
     *        прямой TCP).
     * \else
     * \brief The peer's TCP host as observed by the relay (diagnostics /
     *        direct TCP).
     * \endif
     */
    std::string tcp_host;
    /**
     * \if RUSSIAN
     * \brief Наблюдаемый ретранслятором TCP-порт пира.
     * \else
     * \brief The peer's TCP port as observed by the relay.
     * \endif
     */
    uint16_t tcp_port = 0;
};

/**
 * \if RUSSIAN
 * \brief Собрать payload REGISTER (с version- и type-байтами).
 * \else
 * \brief Build the REGISTER payload (with the version and type bytes).
 * \endif
 */
std::vector<uint8_t> encode_register(const RegisterMsg& msg);

/**
 * \if RUSSIAN
 * \brief Разобрать payload REGISTER (ожидается version- и type-байты в
 *        начале; неподдерживаемая версия — ложь). Ложь на повреждённых
 *        данных.
 * \else
 * \brief Parse a REGISTER payload (the version and type bytes are expected
 *        first; an unsupported version is false). False on malformed data.
 * \endif
 */
bool decode_register(std::span<const uint8_t> payload, RegisterMsg& out);

/**
 * \if RUSSIAN
 * \brief Собрать payload RENDEZVOUS_REQ (с version- и type-байтами).
 * \else
 * \brief Build the RENDEZVOUS_REQ payload (with the version and type bytes).
 * \endif
 */
std::vector<uint8_t> encode_rendezvous_req(const std::array<uint8_t, 32>& target_fp);

/**
 * \if RUSSIAN
 * \brief Разобрать payload RENDEZVOUS_REQ. Ложь на повреждённых данных.
 * \else
 * \brief Parse a RENDEZVOUS_REQ payload. False on malformed data.
 * \endif
 */
bool decode_rendezvous_req(std::span<const uint8_t> payload, std::array<uint8_t, 32>& target_fp);

/**
 * \if RUSSIAN
 * \brief Собрать payload REGISTER_OK (с version- и type-байтами):
 *        наблюдаемый TCP-адрес пира.
 * \else
 * \brief Build the REGISTER_OK payload (with the version and type bytes):
 *        the peer's observed TCP address.
 * \endif
 */
std::vector<uint8_t> encode_register_ok(const std::string& host, uint16_t port);

/**
 * \if RUSSIAN
 * \brief Разобрать payload REGISTER_OK. Ложь на повреждённых данных.
 * \else
 * \brief Parse a REGISTER_OK payload. False on malformed data.
 * \endif
 */
bool decode_register_ok(std::span<const uint8_t> payload, std::string& host, uint16_t& port);

/**
 * \if RUSSIAN
 * \brief Собрать payload RENDEZVOUS_RSP (с version- и type-байтами).
 * \else
 * \brief Build the RENDEZVOUS_RSP payload (with the version and type bytes).
 * \endif
 */
std::vector<uint8_t> encode_rendezvous_rsp(const RendezvousInfo& info);

/**
 * \if RUSSIAN
 * \brief Разобрать payload RENDEZVOUS_RSP. Ложь на повреждённых данных.
 * \else
 * \brief Parse a RENDEZVOUS_RSP payload. False on malformed data.
 * \endif
 */
bool decode_rendezvous_rsp(std::span<const uint8_t> payload, RendezvousInfo& out);

/**
 * \if RUSSIAN
 * \brief Параметры rendezvous-сервера (политика, PLAN §5.3).
 * \else
 * \brief The rendezvous server parameters (policy, PLAN §5.3).
 * \endif
 */
struct RendezvousServerOptions
{
    /**
     * \if RUSSIAN
     * \brief Максимум одновременных соединений (излишние принимаются и
     *        сразу закрываются).
     * \else
     * \brief The maximum number of concurrent connections (the excess are
     *        accepted and closed immediately).
     * \endif
     */
    std::size_t max_connections = 64;
    /**
     * \if RUSSIAN
     * \brief Таймаут ввода-вывода соединения, мс: зависший пир не вешает
     *        поток обработки.
     * \else
     * \brief The connection I/O timeout, ms: a stalled peer does not wedge
     *        the handling thread.
     * \endif
     */
    uint32_t io_timeout_ms = 5000;
};

/**
 * \if RUSSIAN
 * \brief Максимум РАЗЛИЧНЫХ отпечатков, которые одно соединение может
 *        зарегистрировать (защита от исчерпания памяти). Легитимный клиент
 *        регистрирует свой один отпечаток (перерегистрации переиспользуют
 *        его); кап ограничивает вредоносного клиента, флудящего REGISTER с
 *        случайными отпечатками на одном соединении. Вместе с
 *        max_connections ограничивает таблицу регистраций.
 * \else
 * \brief The maximum number of DISTINCT fingerprints one connection may
 *        register (a memory-exhaustion guard). A legitimate client registers
 *        its own single fingerprint (re-registrations reuse it); the cap
 *        bounds a malicious client flooding REGISTER with random
 *        fingerprints on one connection. Together with max_connections it
 *        bounds the registration table.
 * \endif
 */
inline constexpr std::size_t kMaxRegistrationsPerConnection = 16;

/**
 * \if RUSSIAN
 * \brief Rendezvous-сервер (intro point): принимает постоянные соединения
 *        пиров, хранит регистрации, отвечает на запросы адресов.
 *
 * Конструктор привязывает сокет и запускает accept-поток; на каждое
 * соединение — свой поток. Не копируется и не перемещается; деструктор
 * останавливает сервер и соединяет все потоки.
 * \else
 * \brief The rendezvous server (intro point): accepts peers' persistent
 *        connections, keeps registrations, answers address requests.
 *
 * The constructor binds the socket and starts the accept thread; one thread
 * per connection. Non-copyable and non-movable; the destructor stops the
 * server and joins all threads.
 * \endif
 */
class RendezvousServer
{
public:
    /**
     * \if RUSSIAN
     * \brief Привязать слушающий сокет и запустить accept-поток (host —
     *        имя/IPv4/IPv6 или пусто — все интерфейсы; port=0 — эфемерный,
     *        см. port()). Бросает NetError при неудаче.
     * \else
     * \brief Bind the listening socket and start the accept thread (host —
     *        a name/IPv4/IPv6 or empty — all interfaces; port=0 — ephemeral,
     *        see port()). Throws NetError on failure.
     * \endif
     */
    explicit RendezvousServer(const std::string&             host,
                              uint16_t                       port,
                              const RendezvousServerOptions& opts = {});

    /**
     * \if RUSSIAN
     * \brief Останавливает сервер и соединяет все потоки (идемпотентно).
     * \else
     * \brief Stops the server and joins all threads (idempotent).
     * \endif
     */
    ~RendezvousServer();

    /**
     * \if RUSSIAN
     * \brief Копирование запрещено.
     * \else
     * \brief Copying is disabled.
     * \endif
     */
    RendezvousServer(const RendezvousServer&) = delete;
    /**
     * \if RUSSIAN
     * \brief Копирование запрещено.
     * \else
     * \brief Copying is disabled.
     * \endif
     */
    RendezvousServer& operator=(const RendezvousServer&) = delete;
    /**
     * \if RUSSIAN
     * \brief Перемещение запрещено (потоки ссылаются на *this).
     * \else
     * \brief Moving is disabled (the threads refer to *this).
     * \endif
     */
    RendezvousServer(RendezvousServer&&) = delete;
    /**
     * \if RUSSIAN
     * \brief Перемещение запрещено.
     * \else
     * \brief Moving is disabled.
     * \endif
     */
    RendezvousServer& operator=(RendezvousServer&&) = delete;

    /**
     * \if RUSSIAN
     * \brief Фактический порт сервера (port=0 при привязке -> эфемерный).
     * \else
     * \brief The actual server port (port=0 at bind -> ephemeral).
     * \endif
     */
    uint16_t port() const { return listener_.port(); }

    /**
     * \if RUSSIAN
     * \brief Число живых соединений (для тестов/статистики).
     * \else
     * \brief The number of live connections (for tests/statistics).
     * \endif
     */
    std::size_t connection_count() const { return live_connections_.load(); }

    /**
     * \if RUSSIAN
     * \brief Число регистраций в памяти (для тестов/статистики).
     * \else
     * \brief The number of registrations in memory (for tests/statistics).
     * \endif
     */
    std::size_t registration_count() const
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return registrations_.size();
    }

    /**
     * \if RUSSIAN
     * \brief Остановить: флаг + probe-соединение (разбудить accept) +
     *        соединение всех потоков. Идемпотентно.
     * \else
     * \brief Stop: a flag + a probe connection (wake accept) + join all
     *        threads. Idempotent.
     * \endif
     */
    void stop();

private:
    /**
     * \if RUSSIAN
     * \brief Запись регистрации пира (под мьютексом).
     * \else
     * \brief A peer registration entry (under the mutex).
     * \endif
     */
    struct Registration
    {
        /**
         * \if RUSSIAN
         * \brief Наблюдаемый ретранслятором TCP-хост пира.
         * \else
         * \brief The peer's TCP host as observed by the relay.
         * \endif
         */
        std::string tcp_host;
        /**
         * \if RUSSIAN
         * \brief Наблюдаемый ретранслятором TCP-порт пира.
         * \else
         * \brief The peer's TCP port as observed by the relay.
         * \endif
         */
        uint16_t tcp_port = 0;
        /**
         * \if RUSSIAN
         * \brief Есть ли наблюдаемый UDP-адрес.
         * \else
         * \brief Whether an observed UDP address is present.
         * \endif
         */
        bool has_udp = false;
        /**
         * \if RUSSIAN
         * \brief Семейство UDP-адреса.
         * \else
         * \brief The UDP address family.
         * \endif
         */
        uint8_t udp_family = 0;
        /**
         * \if RUSSIAN
         * \brief Байты UDP-адреса.
         * \else
         * \brief The UDP address bytes.
         * \endif
         */
        std::array<uint8_t, 16> udp_addr{};
        /**
         * \if RUSSIAN
         * \brief Порт UDP-адреса.
         * \else
         * \brief The UDP address port.
         * \endif
         */
        uint16_t udp_port = 0;
        /**
         * \if RUSSIAN
         * \brief Идентификатор соединения-владельца: удаление записи при
         *        отключении — только если владелец ещё этот.
         * \else
         * \brief The owner connection id: erase on disconnect only while the
         *        owner is still this one.
         * \endif
         */
        std::size_t owner = 0;
    };

    /**
     * \if RUSSIAN
     * \brief Accept-поток: принимает соединения, спавнит поток обработки на
     *        каждое (с учётом max_connections), подрезает завершившиеся.
     * \else
     * \brief The accept thread: accepts connections, spawns a handling
     *        thread per connection (up to max_connections), prunes finished
     *        ones.
     * \endif
     */
    void run();

    /**
     * \if RUSSIAN
     * \brief Обработка одного соединения: цикл ACCEPT/REGISTER/REQ/PING до
     *        отключения пира или остановки сервера; при регистрации —
     *        удалении записи при выходе.
     * \else
     * \brief Handling one connection: the REGISTER/REQ/PING loop until the
     *        peer disconnects or the server stops; on exit — erasing every
     *        registration this connection owns (owner-guarded).
     * \endif
     */
    void handle_connection(TcpConnection conn, std::size_t conn_id);

    /**
     * \if RUSSIAN
     * \brief Диспетчеризация одного принятого фрейма соединения. Бросает
     *        NetError, если пир исчез при отправке ответа.
     * \else
     * \brief Dispatch one received frame of the connection. Throws NetError
     *        if the peer vanished while sending the answer.
     * \endif
     */
    void dispatch_frame(TcpConnection&                        conn,
                        std::span<const uint8_t>              frame,
                        std::size_t                           conn_id,
                        std::vector<std::array<uint8_t, 32>>& conn_fps);

    /**
     * \if RUSSIAN
     * \brief Обработать REGISTER: сохранить регистрацию, ответить
     *        REGISTER_OK; отпечаток добавляется в conn_fps (для очистки при
     *        disconnect). Новые отпечатки сверх kMaxRegistrationsPerConnection
     *        игнорируются (защита от исчерпания памяти); повторная регистрация
     *        уже зарегистрированного отпечатка разрешена. Повреждённый фрейм
     *        игнорируется.
     * \else
     * \brief Handle REGISTER: store the registration, answer REGISTER_OK; the
     *        fingerprint is added to conn_fps (for cleanup on disconnect). New
     *        fingerprints beyond kMaxRegistrationsPerConnection are ignored (a
     *        memory-exhaustion guard); re-registering an already-registered
     *        fingerprint is allowed. A malformed frame is ignored.
     * \endif
     */
    void handle_register(TcpConnection&                        conn,
                         std::span<const uint8_t>              frame,
                         std::size_t                           conn_id,
                         std::vector<std::array<uint8_t, 32>>& conn_fps);

    /**
     * \if RUSSIAN
     * \brief Обработать RENDEZVOUS_REQ: найти таргет, ответить
     *        RENDEZVOUS_RSP. Повреждённый фрейм игнорируется.
     * \else
     * \brief Handle RENDEZVOUS_REQ: look up the target, answer
     *        RENDEZVOUS_RSP. A malformed frame is ignored.
     * \endif
     */
    void handle_rendezvous_req(TcpConnection& conn, std::span<const uint8_t> frame);

    /**
     * \if RUSSIAN
     * \brief Probe-соединение, разблокирующее accept() при остановке.
     * \else
     * \brief A probe connection unblocking accept() on stop.
     * \endif
     */
    bool wake_accept() const;

    /**
     * \if RUSSIAN
     * \brief Подрезать завершившиеся потоки обработки (join + erase).
     * \else
     * \brief Prune finished handling threads (join + erase).
     * \endif
     */
    void prune_finished_threads();

    /**
     * \if RUSSIAN
     * \brief Наблюдаемый TCP-адрес соединения (getpeername): хост + порт.
     *        Ложь, если неизвестен.
     * \else
     * \brief The connection's observed TCP address (getpeername): host +
     *        port. False if unknown.
     * \endif
     */
    static bool observed_peer_address(const TcpConnection& conn, std::string& host, uint16_t& port);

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
     * \brief Хост для probe-соединения при остановке.
     * \else
     * \brief The host for the stop probe connection.
     * \endif
     */
    std::string host_;
    /**
     * \if RUSSIAN
     * \brief Политика сервера.
     * \else
     * \brief The server policy.
     * \endif
     */
    RendezvousServerOptions opts_;
    /**
     * \if RUSSIAN
     * \brief Флаг «сервер работает» (атомарный; проверка в циклах обработки).
     *        Установлен при построении; сбрасывается stop() и при выходе run()
     *        из цикла. run(), вызванный после stop(), сразу возвращается (иначе
     *        гонка: stop() до старта accept-потока терялся бы, а пробное
     *        соединение принималось как обычное, и join в stop() вис бы
     *        навсегда).
     * \else
     * \brief The "server is running" flag (atomic; checked in the handling
     *        loops). Set at construction; reset by stop() and when run()
     *        leaves the loop. run() called after stop() returns immediately
     *        (otherwise a stop() before the accept thread starts would be
     *        lost, the probe connection would be accepted as a regular one,
     *        and the join in stop() would hang forever).
     * \endif
     */
    std::atomic<bool> running_{ true };
    /**
     * \if RUSSIAN
     * \brief Accept-поток.
     * \else
     * \brief The accept thread.
     * \endif
     */
    std::thread accept_thread_;
    /**
     * \if RUSSIAN
     * \brief Потоки обработки соединений по идентификатору (под мьютексом).
     * \else
     * \brief The connection handling threads by id (under the mutex).
     * \endif
     */
    std::map<std::size_t, std::thread> conn_threads_;
    /**
     * \if RUSSIAN
     * \brief Идентификаторы завершившихся соединений (под мьютексом;
     *        подрезаются в run()/stop()).
     * \else
     * \brief The ids of finished connections (under the mutex; pruned in
     *        run()/stop()).
     * \endif
     */
    std::vector<std::size_t> finished_conns_;
    /**
     * \if RUSSIAN
     * \brief Число живых соединений (атомарный).
     * \else
     * \brief The number of live connections (atomic).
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
    std::atomic<std::size_t> next_conn_id_{ 1 };
    /**
     * \if RUSSIAN
     * \brief Регистрации: отпечаток -> запись (под мьютексом).
     * \else
     * \brief The registrations: fingerprint -> entry (under the mutex).
     * \endif
     */
    std::map<std::array<uint8_t, 32>, Registration> registrations_;
    /**
     * \if RUSSIAN
     * \brief Мьютекс: registrations_ + потоки + счётчики.
     * \else
     * \brief The mutex: registrations_ + threads + counters.
     * \endif
     */
    mutable std::mutex mutex_;
};

/**
 * \if RUSSIAN
 * \brief Rendezvous-клиент: постоянное соединение с ретранслятором,
 *        регистрация, heartbeat, запросы адресов.
 *
 * Конструктор подключается и запускает фоновый поток (heartbeat + приём +
 * диспетчеризация). Один незавершённый запрос одновременно; отправка
 * защищена мьютексом. Не копируется и не перемещается; деструктор
 * останавливает поток. Методы бросают NetError при ошибке транспорта;
 * таймаут ответа — false / std::nullopt.
 * \else
 * \brief The rendezvous client: a persistent connection to the relay,
 *        registration, heartbeats, address requests.
 *
 * The constructor connects and starts the background thread (heartbeat +
 * receive + dispatch). One outstanding request at a time; sends are
 * mutex-guarded. Non-copyable and non-movable; the destructor stops the
 * thread. Methods throw NetError on a transport error; an answer timeout
 * yields false / std::nullopt.
 * \endif
 */
class RendezvousClient
{
public:
    /**
     * \if RUSSIAN
     * \brief Подключиться к ретранслятору relay_host:relay_port и запустить
     *        фоновый поток. Бросает NetError при неудаче.
     * \else
     * \brief Connect to the relay at relay_host:relay_port and start the
     *        background thread. Throws NetError on failure.
     * \endif
     */
    RendezvousClient(const std::string& relay_host,
                     uint16_t           relay_port,
                     uint32_t           heartbeat_ms = kDefaultHeartbeatMs);

    /**
     * \if RUSSIAN
     * \brief Останавливает фоновый поток и закрывает соединение
     *        (идемпотентно).
     * \else
     * \brief Stops the background thread and closes the connection
     *        (idempotent).
     * \endif
     */
    ~RendezvousClient();

    /**
     * \if RUSSIAN
     * \brief Копирование запрещено.
     * \else
     * \brief Copying is disabled.
     * \endif
     */
    RendezvousClient(const RendezvousClient&) = delete;
    /**
     * \if RUSSIAN
     * \brief Копирование запрещено.
     * \else
     * \brief Copying is disabled.
     * \endif
     */
    RendezvousClient& operator=(const RendezvousClient&) = delete;
    /**
     * \if RUSSIAN
     * \brief Перемещение запрещено (поток ссылается на *this).
     * \else
     * \brief Moving is disabled (the thread refers to *this).
     * \endif
     */
    RendezvousClient(RendezvousClient&&) = delete;
    /**
     * \if RUSSIAN
     * \brief Перемещение запрещено.
     * \else
     * \brief Moving is disabled.
     * \endif
     */
    RendezvousClient& operator=(RendezvousClient&&) = delete;

    /**
     * \if RUSSIAN
     * \brief Живо ли соединение (поток работает).
     * \else
     * \brief Whether the connection is alive (the thread runs).
     * \endif
     */
    bool connected() const { return connected_.load(); }

    /**
     * \if RUSSIAN
     * \brief Зарегистрироваться на ретрансляторе: отпечаток fp +
     *        необязательный наблюдаемый UDP-адрес (из addr-echo). При
     *        успехе заполняет observed_host/observed_port — наблюдаемый
     *        TCP-адрес, который видит ретранслятор. Возвращает false при
     *        таймауте; бросает NetError при ошибке транспорта.
     * \else
     * \brief Register with the relay: the fp + an optional observed UDP
     *        address (from addr-echo). On success fills observed_host /
     *        observed_port — the observed TCP address the relay sees.
     *        Returns false on a timeout; throws NetError on a transport
     *        error.
     * \endif
     */
    bool register_peer(const std::array<uint8_t, 32>& fp,
                       const ObservedAddr*            udp,
                       std::string&                   observed_host,
                       uint16_t&                      observed_port,
                       uint32_t                       timeout_ms = 5000);

    /**
     * \if RUSSIAN
     * \brief Запросить адрес пира target_fp у ретранслятора. std::nullopt —
     *        таймаут или ошибка транспорта (бросается); значение с
     *        found=false — таргет не подключён.
     * \else
     * \brief Request the address of the peer target_fp from the relay.
     *        std::nullopt — a timeout or a transport error (thrown); a value
     *        with found=false — the target is not connected.
     * \endif
     */
    std::optional<RendezvousInfo> request_addr(const std::array<uint8_t, 32>& target_fp,
                                               uint32_t                       timeout_ms = 5000);

private:
    /**
     * \if RUSSIAN
     * \brief Фоновый поток: heartbeat по расписанию + poll(100 мс) + приём
     *        фреймов + диспетчеризация (REGISTER_OK / RENDEZVOUS_RSP / PONG).
     *        Ошибка сокета завершает поток (соединение мертво).
     * \else
     * \brief The background thread: scheduled heartbeats + poll(100 ms) +
     *        frame receive + dispatch (REGISTER_OK / RENDEZVOUS_RSP / PONG).
     *        A socket error ends the thread (the connection is dead).
     * \endif
     */
    void run();

    /**
     * \if RUSSIAN
     * \brief Диспетчеризация принятого фрейма (под мьютексом + cv).
     * \else
     * \brief Dispatch a received frame (under the mutex + cv).
     * \endif
     */
    void dispatch(std::span<const uint8_t> frame);

    /**
     * \if RUSSIAN
     * \brief Отправить фрейм (под send-мьютексом); бросает NetError.
     * \else
     * \brief Send a frame (under the send mutex); throws NetError.
     * \endif
     */
    void send_frame_locked(std::span<const uint8_t> frame);

    /**
     * \if RUSSIAN
     * \brief Соединение с ретранслятором.
     * \else
     * \brief The connection to the relay.
     * \endif
     */
    TcpConnection conn_;
    /**
     * \if RUSSIAN
     * \brief Интервал heartbeat, мс.
     * \else
     * \brief The heartbeat interval, ms.
     * \endif
     */
    uint32_t heartbeat_ms_;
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
     * \brief Флаг «пир говорит неподдерживаемую версию»: фоновый поток
     *        завершает соединение (см. dispatch).
     * \else
     * \brief The "the peer speaks an unsupported version" flag: the
     *        background thread ends the connection (see dispatch).
     * \endif
     */
    bool version_rejected_ = false;
    /**
     * \if RUSSIAN
     * \brief Флаг «соединение живо» (атомарный).
     * \else
     * \brief The "connection is alive" flag (atomic).
     * \endif
     */
    std::atomic<bool> connected_{ false };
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
     * \brief Мьютекс: состояние ответов + cv.
     * \else
     * \brief The mutex: the answer state + cv.
     * \endif
     */
    mutable std::mutex mutex_;
    /**
     * \if RUSSIAN
     * \brief Уведомляет ждущих о новом ответе/остановке/смерти соединения.
     * \else
     * \brief Wakes waiters about a new answer / a stop / a dead connection.
     * \endif
     */
    std::condition_variable cv_;
    /**
     * \if RUSSIAN
     * \brief Пришёл ли REGISTER_OK (под мьютексом).
     * \else
     * \brief Whether a REGISTER_OK has arrived (under the mutex).
     * \endif
     */
    bool have_register_ok_ = false;
    /**
     * \if RUSSIAN
     * \brief Наблюдаемый TCP-хост из REGISTER_OK (под мьютексом).
     * \else
     * \brief The observed TCP host from REGISTER_OK (under the mutex).
     * \endif
     */
    std::string register_ok_host_;
    /**
     * \if RUSSIAN
     * \brief Наблюдаемый TCP-порт из REGISTER_OK (под мьютексом).
     * \else
     * \brief The observed TCP port from REGISTER_OK (under the mutex).
     * \endif
     */
    uint16_t register_ok_port_ = 0;
    /**
     * \if RUSSIAN
     * \brief Пришёл ли RENDEZVOUS_RSP (под мьютексом).
     * \else
     * \brief Whether a RENDEZVOUS_RSP has arrived (under the mutex).
     * \endif
     */
    bool have_rsp_ = false;
    /**
     * \if RUSSIAN
     * \brief Информация из RENDEZVOUS_RSP (под мьютексом).
     * \else
     * \brief The information from RENDEZVOUS_RSP (under the mutex).
     * \endif
     */
    RendezvousInfo rsp_;
    /**
     * \if RUSSIAN
     * \brief Мьютекс отправки (один отправитель за раз).
     * \else
     * \brief The send mutex (one sender at a time).
     * \endif
     */
    std::mutex send_mutex_;
};

} // namespace p33r0x::net

#endif // P33R0X_CORE_NET_RENDEZVOUS_H