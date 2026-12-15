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
 * \brief Ядро надёжного UDP: формат пакета и ARQ-машина (PLAN §5.1).
 *
 * Надёжная доставка сообщений поверх «сырых» датаграмм (core/net/udp):
 * нумерация (seq), подтверждения (ack), ретрансмиссия только потерянного
 * (selective-repeat), переупорядочивание и отбрасывание дублей, сдача вверх
 * строго по порядку. Надёжность — на уровне узла (как UTP/RAW): одна машина
 * на соединение, независимые последовательности в каждую сторону.
 *
 * Это чистая логика без сокетов: `ReliableArq` принимает разобранные пакеты
 * и время, выдаёт пакеты к отправке и доставленные сообщения — поэтому
 * ARQ-поведение (потери/порядок/дубли) проверяется юнит-тестами на
 * crafted-пакетах. Соединение (сокет + поток) строится поверх.
 *
 * Пакет: `[type u8][seq u32 LE][ack u32 LE][payload]`; type = Data / Ack /
 * Keepalive. Шифрование — на уровне сессии (§3), не здесь.
 * \else
 * \file
 * \brief The reliable-UDP core: packet format and ARQ state machine
 *        (PLAN §5.1).
 *
 * Reliable message delivery over raw datagrams (core/net/udp): numbering
 * (seq), acknowledgements (ack), retransmission of only what was lost
 * (selective-repeat), reordering and duplicate dropping, in-order delivery to
 * the application. Reliability is per node (like UTP/RAW): one machine per
 * connection, independent sequence numbers in each direction.
 *
 * This is pure logic without sockets: `ReliableArq` takes parsed packets and
 * time, and emits packets to send and delivered messages — so the ARQ
 * behaviour (loss/order/duplicates) is unit-tested on crafted packets. The
 * connection (socket + thread) is built on top.
 *
 * Packet: `[type u8][seq u32 LE][ack u32 LE][payload]`; type = Data / Ack /
 * Keepalive. Encryption is at the session layer (§3), not here.
 * \endif
 */
#ifndef P33R0X_CORE_NET_UDP_RELIABLE_H
#define P33R0X_CORE_NET_UDP_RELIABLE_H

#include "net/udp.h"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace p33r0x::net
{

/**
 * \if RUSSIAN
 * \brief Размер заголовка надёжного пакета: type(1) + seq(4) + ack(4) = 9.
 * \else
 * \brief The reliable packet header size: type(1) + seq(4) + ack(4) = 9.
 * \endif
 */
inline constexpr std::size_t kReliableHeaderSize = 9;

/**
 * \if RUSSIAN
 * \brief Максимальный размер полезной нагрузки сообщения (в пределах одного
 *        датаграммы, с запасом под MTU 1500: заголовок 9 + payload <= MTU -
 *        IP(20) - UDP(8)). Фрагментация — не v1.
 * \else
 * \brief The maximum message payload size (within one datagram, with headroom
 *        under MTU 1500: header 9 + payload <= MTU - IP(20) - UDP(8)).
 *        Fragmentation is not in v1.
 * \endif
 */
inline constexpr std::size_t kMaxReliablePayload = 1400;

/**
 * \if RUSSIAN
 * \brief Таймаут ретрансмиссии по умолчанию, мс: через это время после
 *        отправки DATA без ack пакет ретранслируется.
 * \else
 * \brief The default retransmission timeout, ms: a DATA sent without an ack is
 *        retransmitted after this long.
 * \endif
 */
inline constexpr uint64_t kDefaultRtoMs = 500;

/**
 * \if RUSSIAN
 * \brief Тип надёжного пакета.
 * \else
 * \brief The type of a reliable packet.
 * \endif
 */
enum class ReliableType : uint8_t
{
    /**
     * \if RUSSIAN
     * \brief Сообщение с полезной нагрузкой (нумеруется seq).
     * \else
     * \brief A message with payload (numbered by seq).
     * \endif
     */
    Data = 1,
    /**
     * \if RUSSIAN
     * \brief Подтверждение получения DATA с номером `ack`.
     * \else
     * \brief Acknowledgement of a DATA received with number `ack`.
     * \endif
     */
    Ack = 2,
    /**
     * \if RUSSIAN
     * \brief Keepalive (поддержание NAT-отверстия / живости пира); в v1 не
     *        используется машиной, тип зарезервирован форматом.
     * \else
     * \brief Keepalive (holds the NAT hole / peer liveness); unused by the
     *        machine in v1, the type is reserved by the format.
     * \endif
     */
    Keepalive = 3
};

/**
 * \if RUSSIAN
 * \brief Разобранный надёжный пакет.
 * \else
 * \brief A parsed reliable packet.
 * \endif
 */
struct ReliablePacket
{
    /**
     * \if RUSSIAN
     * \brief Тип пакета.
     * \else
     * \brief The packet type.
     * \endif
     */
    ReliableType type = ReliableType::Ack;
    /**
     * \if RUSSIAN
     * \brief Номер DATA (для Data — свой seq; для Ack — подтверждаемый номер).
     * \else
     * \brief The DATA number (for Data — its own seq; for Ack — the number
     *        being acknowledged).
     * \endif
     */
    uint32_t seq = 0;
    /**
     * \if RUSSIAN
     * \brief Подтверждаемый номер DATA (для Ack); для Data не используется.
     * \else
     * \brief The acknowledged DATA number (for Ack); unused for Data.
     * \endif
     */
    uint32_t ack = 0;
    /**
     * \if RUSSIAN
     * \brief Полезная нагрузка (только для Data).
     * \else
     * \brief The payload (Data only).
     * \endif
     */
    std::vector<uint8_t> payload;
};

/**
 * \if RUSSIAN
 * \brief Собрать DATA-пакет `[Data][seq][payload]` (зеркало
 *        decode_reliable_packet).
 * \else
 * \brief Build a DATA packet `[Data][seq][payload]` (mirror of
 *        decode_reliable_packet).
 * \endif
 */
std::vector<uint8_t> encode_reliable_data(uint32_t seq, std::span<const uint8_t> payload);

/**
 * \if RUSSIAN
 * \brief Собрать ACK-пакет `[Ack][0][ack_seq]` (зеркало decode_reliable_packet).
 * \else
 * \brief Build an ACK packet `[Ack][0][ack_seq]` (mirror of
 *        decode_reliable_packet).
 * \endif
 */
std::vector<uint8_t> encode_reliable_ack(uint32_t ack_seq);

/**
 * \if RUSSIAN
 * \brief Собрать KEEPALIVE-пакет `[Keepalive][0][0]`.
 * \else
 * \brief Build a KEEPALIVE packet `[Keepalive][0][0]`.
 * \endif
 */
std::vector<uint8_t> encode_reliable_keepalive();

/**
 * \if RUSSIAN
 * \brief Разобрать бинарный надёжный пакет в ReliablePacket.
 *
 * Ложь при нехватке данных под заголовок или неизвестном type; `out` не
 * меняется при ошибке.
 * \else
 * \brief Parse a binary reliable packet into a ReliablePacket.
 *
 * False on insufficient data for the header or an unknown type; `out` is left
 * unchanged on error.
 * \endif
 */
bool decode_reliable_packet(std::span<const uint8_t> data, ReliablePacket& out);

/**
 * \if RUSSIAN
 * \brief ARQ-машина надёжной доставки (selective-repeat), одна на соединение.
 *
 * Чистая логика (без сокетов): время передаётся вызывающей стороной.
 * Отправка — `prepare_send` (нумерует seq, запоминает для ретрансмиссии);
 * приём — `process_received` (подтверждает DATA, буферизует out-of-order,
 * сдаёт по порядку через `pop_delivered`); ретрансмиссия — `retransmit_due`.
 * Последовательности отправляемых и принимаемых DATA независимы (каждая
 * сторона нумерует свои).
 * \else
 * \brief The reliable-delivery ARQ machine (selective-repeat), one per
 *        connection.
 *
 * Pure logic (no sockets): time is supplied by the caller. Sending —
 * `prepare_send` (numbers seq, records for retransmission); receiving —
 * `process_received` (acks DATA, buffers out-of-order, delivers in order via
 * `pop_delivered`); retransmission — `retransmit_due`. The sequences of sent
 * and received DATA are independent (each side numbers its own).
 * \endif
 */
class ReliableArq
{
public:
    /**
     * \if RUSSIAN
     * \brief Построить машину с таймаутом ретрансмиссии `rto_ms`.
     * \else
     * \brief Build a machine with the retransmission timeout `rto_ms`.
     * \endif
     */
    explicit ReliableArq(uint64_t rto_ms = kDefaultRtoMs);

    /**
     * \if RUSSIAN
     * \brief Подготовить следующий DATA для `payload`: присвоить seq,
     *        запомнить для ретрансмиссии, вернуть пакет на провод.
     *        `payload` должен быть <= kMaxReliablePayload (проверяет
     *        вызывающий — соединение).
     * \else
     * \brief Prepare the next DATA for `payload`: assign seq, record for
     *        retransmission, return the packet for the wire. `payload` must be
     *        <= kMaxReliablePayload (the caller — the connection — checks).
     * \endif
     */
    std::vector<uint8_t> prepare_send(std::span<const uint8_t> payload, uint64_t now_ms);

    /**
     * \if RUSSIAN
     * \brief Обработать принятый от пира пакет. Вернуть пакет к отправке
     *        (ACK для Data; пусто иначе). Доставленные по порядку сообщения
     *        становятся доступны через pop_delivered().
     *
     * Data: подтвердить (даже дубль/out-of-order), при seq == next — сдать
     *        вверх и выдать соседние out-of-order; при seq > next — буфер;
     *        при seq < next — дубль (проигнорировать, но подтвердить).
     * Ack: снять соответствующий из неотподтверждённых.
     * \else
     * \brief Process a packet received from the peer. Return a packet to send
     *        back (an ACK for Data; empty otherwise). In-order delivered
     *        messages become available via pop_delivered().
     *
     * Data: acknowledge (even a duplicate/out-of-order); when seq == next,
     *       deliver it and release adjacent out-of-order ones; when seq >
     *       next, buffer; when seq < next, it is a duplicate (ignore, but ack).
     * Ack: clear the matching entry from the unacknowledged set.
     * \endif
     */
    std::vector<uint8_t> process_received(const ReliablePacket& pkt);

    /**
     * \if RUSSIAN
     * \brief Для каждого неотподтверждённого DATA, с момента отправки которого
     *        прошло >= rto_ms, добавить свежий пакет в `out` и обновить его
     *        таймер/счётчик попыток.
     * \else
     * \brief For every unacknowledged DATA sent at least rto_ms ago, append a
     *        fresh packet to `out` and refresh its timer/attempt count.
     * \endif
     */
    void retransmit_due(uint64_t now_ms, std::vector<std::vector<uint8_t>>& out);

    /**
     * \if RUSSIAN
     * \brief Есть ли готовое к выдаче сообщение (pop_delivered).
     * \else
     * \brief Whether a message is ready for delivery (pop_delivered).
     * \endif
     */
    bool has_delivered() const;

    /**
     * \if RUSSIAN
     * \brief Достать следующее сообщение по порядку; false, если готовых нет.
     * \else
     * \brief Pop the next in-order message; false if none is ready.
     * \endif
     */
    bool pop_delivered(std::vector<uint8_t>& data);

    /**
     * \if RUSSIAN
     * \brief Число отправленных, но ещё не подтверждённых DATA (для
     *        тестов/диагностики).
     * \else
     * \brief The number of sent but not-yet-acknowledged DATA (for
     *        tests/diagnostics).
     * \endif
     */
    std::size_t unacked_count() const { return unacked_.size(); }

    /**
     * \if RUSSIAN
     * \brief Число DATA, отложенных как out-of-order (ожидается пропуск).
     * \else
     * \brief The number of DATA held back as out-of-order (a gap is awaited).
     * \endif
     */
    std::size_t out_of_order_count() const { return ooo_.size(); }

private:
    /**
     * \if RUSSIAN
     * \brief Неотподтверждённая отправка: полезная нагрузка, время отправки, попытки.
     * \else
     * \brief An unacknowledged send: payload, send time, attempts.
     * \endif
     */
    struct Pending
    {
        /**
         * \if RUSSIAN
         * \brief Полезная нагрузка сообщения (для ретрансмиссии).
         * \else
         * \brief The message payload (for retransmission).
         * \endif
         */
        std::vector<uint8_t> payload;
        /**
         * \if RUSSIAN
         * \brief Время последней отправки, мс.
         * \else
         * \brief The time of the last send, ms.
         * \endif
         */
        uint64_t sent_ms = 0;
        /**
         * \if RUSSIAN
         * \brief Число попыток отправки.
         * \else
         * \brief The number of send attempts.
         * \endif
         */
        unsigned attempts = 0;
    };

    /**
     * \if RUSSIAN
     * \brief Следующий seq для отправляемых DATA.
     * \else
     * \brief The next seq for sent DATA.
     * \endif
     */
    uint32_t next_send_seq_ = 1;
    /**
     * \if RUSSIAN
     * \brief Следующий ожидаемый по порядку seq принимаемых DATA.
     * \else
     * \brief The next in-order seq expected among received DATA.
     * \endif
     */
    uint32_t next_recv_seq_ = 1;
    /**
     * \if RUSSIAN
     * \brief Отправленные DATA, ждущие подтверждения (seq -> отправка).
     * \else
     * \brief Sent DATA awaiting acknowledgement (seq -> send record).
     * \endif
     */
    std::map<uint32_t, Pending> unacked_;
    /**
     * \if RUSSIAN
     * \brief Принятые вне порядка DATA, ждущие пропуска (seq -> payload).
     * \else
     * \brief Received out-of-order DATA awaiting the gap (seq -> payload).
     * \endif
     */
    std::map<uint32_t, std::vector<uint8_t>> ooo_;
    /**
     * \if RUSSIAN
     * \brief Сообщения, готовые к выдаче приложению (по порядку).
     * \else
     * \brief Messages ready for the application (in order).
     * \endif
     */
    std::deque<std::vector<uint8_t>> delivered_;
    /**
     * \if RUSSIAN
     * \brief Таймаут ретрансмиссии, мс.
     * \else
     * \brief The retransmission timeout, ms.
     * \endif
     */
    uint64_t rto_ms_;
};

/**
 * \if RUSSIAN
 * \brief Соединение-ориентированный надёжный UDP-канал между локальным
 *        узлом и одним пиром (PLAN §5.1): надёжная доставка сообщений
 *        поверх датаграмм.
 *
 * Модель как в TCP: конструктор привязывает локальный сокет, `connect()`
 * задаёт пира и запускает фоновый поток (приём + ack + переупорядочивание +
 * ретрансмиссии по таймеру). `send()`/`recv()` — надёжные сообщения (recv
 * сдаёт строго по порядку). Не копируется и не перемещается (владеет сокетом
 * и потоком); деструктор останавливает поток.
 * \else
 * \brief A connection-oriented reliable-UDP channel between a local node
 *        and one peer (PLAN §5.1): reliable message delivery over
 *        datagrams.
 *
 * TCP-like model: the constructor binds the local socket, `connect()` sets the
 * peer and starts the background thread (receive + acks + reordering +
 * retransmissions on a timer). `send()`/`recv()` are reliable messages (recv
 * delivers strictly in order). Non-copyable and non-movable (owns the socket
 * and thread); the destructor stops the thread.
 * \endif
 */
class ReliableUdpConnection
{
public:
    /**
     * \if RUSSIAN
     * \brief Привязать локальный сокет к host:port (port=0 — эфемерный,
     *        см. local_port()). Пир задаётся позже через connect(). Бросает
     *        NetError, если сокет не привязывается.
     * \else
     * \brief Bind the local socket to host:port (port=0 — ephemeral, see
     *        local_port()). The peer is set later via connect(). Throws
     *        NetError if the socket cannot be bound.
     * \endif
     */
    ReliableUdpConnection(const std::string& local_host, uint16_t local_port, uint64_t rto_ms = kDefaultRtoMs);

    /**
     * \if RUSSIAN
     * rief Останавливает фоновый поток и закрывает сокет (идемпотентно).
     * \else
     * \brief Stops the background thread and closes the socket (idempotent).
     * \endif
     */
    ~ReliableUdpConnection();

    /**
     * \if RUSSIAN \brief Копирование запрещено (владеет сокетом и потоком).
     * \else \brief Copying is disabled (owns the socket and thread).
     * \endif */
    ReliableUdpConnection(const ReliableUdpConnection&) = delete;
    /**
     * \if RUSSIAN \brief Копирование запрещено. \else \brief Copying is disabled. \endif */
    ReliableUdpConnection& operator=(const ReliableUdpConnection&) = delete;
    /**
     * \if RUSSIAN \brief Перемещение запрещено (поток ссылается на *this).
     * \else \brief Moving is disabled (the thread refers to *this).
     * \endif */
    ReliableUdpConnection(ReliableUdpConnection&&) = delete;
    /**
     * \if RUSSIAN \brief Перемещение запрещено. \else \brief Moving is disabled. \endif */
    ReliableUdpConnection& operator=(ReliableUdpConnection&&) = delete;

    /**
     * \if RUSSIAN
     * \brief Задать пира и запустить фоновый поток. Бросает std::logic_error,
     *        если соединение уже установлено. Вызывается до send()/recv().
     * \else
     * \brief Set the peer and start the background thread. Throws
     *        std::logic_error if already connected. Call before send()/recv().
     * \endif
     */
    void connect(std::string peer_host, uint16_t peer_port);

    /**
     * \if RUSSIAN
     * \brief Фактический локальный порт (port=0 при привязке -> эфемерный).
     * \else
     * \brief The actual local port (port=0 at bind -> ephemeral).
     * \endif
     */
    uint16_t local_port() const { return socket_.local_port(); }

    /**
     * \if RUSSIAN
     * \brief Надёжно отправить сообщение пирy. Бросает std::logic_error, если
     *        соединение не установлено, std::invalid_argument, если сообщение
     *        больше kMaxReliablePayload, и NetError при ошибке сокета.
     * \else
     * \brief Reliably send a message to the peer. Throws std::logic_error if
     *        not connected, std::invalid_argument if the message is larger
     *        than kMaxReliablePayload, and NetError on a socket error.
     * \endif
     */
    void send(std::span<const uint8_t> data);

    /**
     * \if RUSSIAN
     * rief Принять следующее сообщение по порядку в `data`.
     * Ждёт до `timeout_ms` (<= 0 — неограниченно, но просыпается на close()). Возвращает true, если
     * сообщение принято; false при таймауте или после закрытия.
     * \else
     * \brief Receive the next in-order message into `data`. Waits up to
     *        `timeout_ms` (<= 0 — unbounded, but wakes on close()). Returns
     *        true if a message was received; false on timeout or after close.
     * \endif
     */
    bool recv(std::vector<uint8_t>& data, int timeout_ms);

    /**
     * \if RUSSIAN
     * rief Остановить соединение: флаг + пробуждение recv() +
     * ожидание потока + закрытие сокета. Идемпотентно.
     * \else
     * \brief Stop the connection: a flag + wake recv() + join the thread +
     *        close the socket. Idempotent.
     * \endif
     */
    void close();

private:
    /**
     * \if RUSSIAN
     * \brief Цикл фонового потока: приём пакета (короткий таймаут, чтобы
     *        вовремя видеть stop_), обработка (ack + доставка), ретрансмиссии
     *        по таймеру. Ошибки сокета приёма останавливают цикл; отправки
     *        (ack/ретрансмиссии) — best-effort.
     * \else
     * \brief The background thread loop: receive a packet (short timeout, to
     *        notice stop_ in time), process it (ack + delivery), retransmit on
     *        a timer. Receive socket errors stop the loop; sends (ack/retransmit)
     *        are best-effort.
     * \endif
     */
    void run();

    /**
     * \if RUSSIAN
     * rief Отправить пакет пирy; false при ошибке сокета (без
     * исключения — вызывающий трактует это как best-effort).
     * \else
     * \brief Send a packet to the peer; false on a socket error (no exception
     *        — the caller treats it as best-effort).
     * \endif
     */
    bool send_outbound(std::span<const uint8_t> data);

    /**
     * \if RUSSIAN \brief Локальный UDP-сокет. \else \brief The local UDP socket. \endif */
    UdpSocket socket_;
    /**
     * \if RUSSIAN \brief Хост пира (задаётся в connect()). \else \brief The peer host (set in connect()). \endif */
    std::string peer_host_;
    /**
     * \if RUSSIAN \brief Порт пира (задаётся в connect()). \else \brief The peer port (set in connect()). \endif */
    uint16_t peer_port_ = 0;
    /**
     * \if RUSSIAN \brief ARQ-машина соединения. \else \brief The connection's ARQ machine. \endif */
    ReliableArq arq_;
    /**
     * \if RUSSIAN \brief Фоновый поток (запускается в connect()). \else \brief The background thread (started in connect()). \endif */
    std::thread thread_;
    /**
     * \if RUSSIAN \brief Флаг «соединение остановлено» (атомарный). \else \brief The "connection stopped" flag (atomic). \endif */
    std::atomic<bool> stop_{ false };
    /**
     * \if RUSSIAN \brief Флаг «пир задан, поток запущен» (атомарный). \else \brief The "peer set, thread started" flag (atomic). \endif */
    std::atomic<bool> connected_{ false };
    /**
     * \if RUSSIAN \brief Мьютекс: arq_ + сигнал доставки (пишет поток, читает recv()). \else \brief The mutex: arq_ + the delivery signal (the thread writes, recv() reads). \endif */
    mutable std::mutex mutex_;
    /**
     * \if RUSSIAN \brief Уведомляет recv() о новом сообщении или остановке. \else \brief Wakes recv() on a new message or a stop. \endif */
    std::condition_variable cv_;
};

} // namespace p33r0x::net

#endif // P33R0X_CORE_NET_UDP_RELIABLE_H