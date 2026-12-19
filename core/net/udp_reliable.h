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
 * Пакет: `[ver u8][type u8][seq u32 LE][ack u32 LE][payload]`; type = Data /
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
 * Packet: `[ver u8][type u8][seq u32 LE][ack u32 LE][payload]`; type = Data /
 * Ack / Keepalive. Encryption is at the session layer (§3), not here.
 * \endif
 */
#ifndef P33R0X_CORE_NET_UDP_RELIABLE_H
#define P33R0X_CORE_NET_UDP_RELIABLE_H

#include "net/udp.h"

#include <array>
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
 * \brief Размер заголовка надёжного пакета: version(1) + type(1) + seq(4) +
 *        ack(4) = 10.
 * \else
 * \brief The reliable packet header size: version(1) + type(1) + seq(4) +
 *        ack(4) = 10.
 * \endif
 */
inline constexpr std::size_t kReliableHeaderSize = 10;

/**
 * \if RUSSIAN
 * \brief Максимальный размер полезной нагрузки сообщения (в пределах одного
 *        датаграммы, с запасом под MTU 1500: заголовок 10 + payload <= MTU -
 *        IP(20) - UDP(8)). Фрагментация — не v1.
 * \else
 * \brief The maximum message payload size (within one datagram, with headroom
 *        under MTU 1500: header 10 + payload <= MTU - IP(20) - UDP(8)).
 *        Fragmentation is not in v1.
 * \endif
 */
inline constexpr std::size_t kMaxReliablePayload = 1400;

/**
 * \if RUSSIAN
 * \brief Максимум out-of-order DATA-пакетов в буфере ARQ. Защита от
 *        неаутентифицированного исчерпания памяти: атакующий, открывающий
 *        дыру в seq и флудящий высокие seq, не может растить ooo_ без
 *        предела. При kMaxReliablePayload на запись это ~716 КБ.
 * \else
 * \brief The maximum number of out-of-order DATA packets buffered by the
 *        ARQ. Protection against unauthenticated memory exhaustion: an
 *        attacker opening a gap in seq and flooding high seqs cannot grow
 *        ooo_ without bound. With kMaxReliablePayload per entry this is
 *        ~716 KiB.
 * \endif
 */
inline constexpr std::size_t kMaxOooEntries = 512;

/**
 * \if RUSSIAN
 * \brief Максимум доставленных сообщений в очереди приёма ARQ.
 *        Защита от неаутентифицированного исчерпания памяти (та же модель,
 *        что и kMaxOooEntries): при полной очереди DATA отбрасывается без
 *        ack, и пир ретранслирует их, когда приложение опустошит очередь
 *        (recv()). Без капа атакующий, знающий порт ARQ, безгранично растит
 *        очередь потоком последовательных DATA.
 * \else
 * \brief The maximum number of delivered messages in the ARQ receive queue.
 *        Unauthenticated memory-exhaustion protection (the same model as
 *        kMaxOooEntries): when the queue is full, DATA is dropped without an
 *        ack and the peer retransmits once the application drains the queue
 *        (recv()). Without the cap an attacker who knows the ARQ port grows
 *        the queue without bound with a stream of sequential DATA.
 * \endif
 */
inline constexpr std::size_t kMaxDeliveredEntries = 1024;

/**
 * \if RUSSIAN
 * \brief Максимум попыток ретрансмиссии DATA до отказа.
 *
 * Пир, который никогда не ack'ит, иначе удерживал бы запись в unacked_ и
 * полосу весь срок соединения (аудит L4). После этой доли сообщений
 * сдаётся: запись удаляется, верхний уровень видит отсутствие прогресса.
 * При RTO 500 мс это ~5 с ретрансляций.
 * \else
 * \brief The maximum DATA retransmission attempts before giving up.
 *
 * A peer that never acks would otherwise hold the entry in unacked_ (and
 * the bandwidth) for the whole connection (audit L4). After this share the
 * message is given up on: the entry is erased and the upper layer sees the
 * lack of progress. At a 500 ms RTO this is ~5 s of retransmissions.
 * \endif
 */
inline constexpr unsigned kMaxRetransmitAttempts = 10;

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
    Keepalive = 3,
    /**
     * \if RUSSIAN
     * \brief Punch-датаграмма hole punching (PLAN §5.2): НЕ ARQ-пакет — без
     *        seq/ack, разбирается отдельно (decode_punch). Занят тип, чтобы
     *        случайная датаграмма с этим тип-байтом не ушла в ARQ.
     * \else
     * \brief A hole-punching datagram (PLAN §5.2): NOT an ARQ packet — no
     *        seq/ack, parsed separately (decode_punch). The type is taken so
     *        a stray datagram with this type byte cannot fall into the ARQ.
     * \endif
     */
    Punch = 4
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
 * Ложь при нехватке данных под заголовок, неподдерживаемой версии или
 * неизвестном type; `out` не меняется при ошибке.
 * \else
 * \brief Parse a binary reliable packet into a ReliablePacket.
 *
 * False on insufficient data for the header, an unsupported version or an
 * unknown type; `out` is left unchanged on error.
 * \endif
 */
bool decode_reliable_packet(std::span<const uint8_t> data, ReliablePacket& out);

/**
 * \if RUSSIAN
 * \brief Размер punch-датаграммы: version(1) + type(1) + fingerprint(32) +
 *        nonce(8) = 42.
 * \else
 * \brief The punch datagram size: version(1) + type(1) + fingerprint(32) +
 *        nonce(8) = 42.
 * \endif
 */
inline constexpr std::size_t kPunchPacketSize = 42;

/**
 * \if RUSSIAN
 * \brief Разобранная punch-датаграмма.
 * \else
 * \brief A parsed punch datagram.
 * \endif
 */
struct PunchPacket
{
    /**
     * \if RUSSIAN
     * \brief Отпечаток идентичности отправителя (32 байта): фильтр
     *        «нашего» пира до аутентификации.
     * \else
     * \brief The sender's identity fingerprint (32 bytes): the "our peer"
     *        filter before authentication.
     * \endif
     */
    std::array<uint8_t, 32> fp{};
    /**
     * \if RUSSIAN
     * rief Монотонный номер punch-пакета отправителя
     * (уникальность/ диагностика, не защита).
     * \else
     * \brief The sender's monotonic punch number (uniqueness/diagnostics,
     *        not protection).
     * \endif
     */
    uint64_t nonce = 0;
};

/**
 * \if RUSSIAN
 * \brief Собрать punch-датаграмму `[ver][Punch][fp][nonce u64 LE]`.
 * \else
 * \brief Build a punch datagram `[ver][Punch][fp][nonce u64 LE]`.
 * \endif
 */
std::vector<uint8_t> encode_punch(std::span<const uint8_t> fp32, uint64_t nonce);

/**
 * \if RUSSIAN
 * \brief Разобрать punch-датаграмму. Ложь при размере != kPunchPacketSize,
 *        неподдерживаемой версии или type-байте != Punch; `out` не меняется
 *        при ошибке.
 * \else
 * \brief Parse a punch datagram. False if the size != kPunchPacketSize, the
 *        version is unsupported or the type byte != Punch; `out` is left
 *        unchanged on error.
 * \endif
 */
bool decode_punch(std::span<const uint8_t> data, PunchPacket& out);

/**
 * \if RUSSIAN
 * \brief Параметры hole punching для connect() (PLAN §5.2).
 * \else
 * \brief Hole-punching parameters for connect() (PLAN §5.2).
 * \endif
 */
struct PunchOptions
{
    /**
     * \if RUSSIAN
     * \brief Наш отпечаток идентичности: передаётся в punch-датаграммах,
     *        чтобы пир отфильтровал «чужие» punchи.
     * \else
     * \brief Our identity fingerprint: carried in punch datagrams so the
     *        peer filters out "alien" punches.
     * \endif
     */
    std::array<uint8_t, 32> own_fp{};
    /**
     * \if RUSSIAN
     * \brief Отпечаток пира, к которому подключаемся: входящие punchи с
     *        другим отпечатком игнорируются (фильтр pending-set).
     * \else
     * \brief The fingerprint of the peer we connect to: incoming punches
     *        with a different fingerprint are ignored (the pending-set
     *        filter).
     * \endif
     */
    std::array<uint8_t, 32> peer_fp{};
    /**
     * \if RUSSIAN
     * \brief Окно punchинга, мс: пока не истекло, шлём punchи через
     *        interval_ms — в том числе после успеха (дырки остаются свежими,
     *        пока трафик не взял на себя ARQ/handshake). По истечении без
     *        ответа пира — PunchState::Failed.
     * \else
     * \brief The punching window, ms: while it has not expired, punches are
     *        sent every interval_ms — also after success (the holes stay
     *        fresh until the ARQ/handshake traffic takes over). After it
     *        expires with no peer answer — PunchState::Failed.
     * \endif
     */
    uint32_t window_ms = 3000;
    /**
     * \if RUSSIAN
     * \brief Интервал между punch-датаграммами, мс.
     * \else
     * \brief The interval between punch datagrams, ms.
     * \endif
     */
    uint32_t interval_ms = 150;
    /**
     * \if RUSSIAN
     * \brief Ограничение скорости ответных punchей в секунду (защита от
     *        флуда punchами с правильным отпечатком).
     * \else
     * \brief The rate limit of reply punches per second (protection against
     *        a flood of punches carrying the right fingerprint).
     * \endif
     */
    uint32_t max_responses_per_sec = 20;
    /**
     * \if RUSSIAN
     * \brief Начальный номер nonce (0 — случайный). Только для тестов.
     * \else
     * \brief The initial nonce (0 — random). Tests only.
     * \endif
     */
    uint64_t nonce_base = 0;
};

/**
 * \if RUSSIAN
 * \brief Состояние hole punching соединения.
 * \else
 * \brief The hole-punching state of a connection.
 * \endif
 */
enum class PunchState : uint8_t
{
    /**
     * \if RUSSIAN
     * \brief Punchинг не запрашивался (connect() без PunchOptions).
     * \else
     * \brief Punching was not requested (connect() without PunchOptions).
     * \endif
     */
    NotStarted,
    /**
     * \if RUSSIAN
     * \brief Идёт: punchи шлются/принимаются, ответа пира ещё не было.
     * \else
     * \brief In progress: punches are sent/received, the peer's answer has
     *        not arrived yet.
     * \endif
     */
    Pending,
    /**
     * \if RUSSIAN
     * \brief Успех: получен punch от пира (или первый ARQ-пакет) — NAT-
     *        отверстие открыто, путь к пиру подтверждён.
     * \else
     * \brief Success: a punch from the peer arrived (or the first ARQ
     *        packet) — the NAT hole is open, the path to the peer is
     *        confirmed.
     * \endif
     */
    Punched,
    /**
     * \if RUSSIAN
     * \brief Неудача: окно истекло, ответа пира не было. Решение о
     *        повторе/релее — за вызывающим.
     * \else
     * \brief Failure: the window expired with no peer answer. The retry/
     *        relay decision is up to the caller.
     * \endif
     */
    Failed
};

/**
 * \if RUSSIAN
 * \brief Счётчики punchинга (для статистики успеха >= 70%, PLAN §5.2).
 * \else
 * \brief Punching counters (for the >= 70% success statistics, PLAN §5.2).
 * \endif
 */
struct PunchStats
{
    /** \if RUSSIAN \brief Отправлено punch-датаграмм. \else \brief Punch datagrams sent. \endif */
    uint64_t punches_sent = 0;
    /** \if RUSSIAN \brief Принято punchей с верным отпечатком пира. \else \brief Punches received with the peer's right fingerprint. \endif */
    uint64_t punches_received = 0;
    /** \if RUSSIAN \brief Отправлено ответных punchей. \else \brief Reply punches sent. \endif */
    uint64_t responses_sent = 0;
    /** \if RUSSIAN \brief Ответных punchей отброшено rate-limit'ом. \else \brief Reply punches dropped by the rate limit. \endif */
    uint64_t responses_dropped = 0;
    /** \if RUSSIAN \brief Punchей с чужим отпечатком проигнорировано. \else \brief Punches with an alien fingerprint ignored. \endif */
    uint64_t ignored_wrong_fp = 0;
};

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
     *        вверх и выдать соседние out-of-order; при seq > next — буфер
     *        (но не более kMaxOooEntries записей: новые сверх капа
     *        отбрасываются без ack); payload > kMaxReliablePayload — отклонить.
     *        при seq < next — дубль (проигнорировать, но подтвердить).
     * Ack: снять соответствующий из неотподтверждённых.
     * \else
     * \brief Process a packet received from the peer. Return a packet to send
     *        back (an ACK for Data; empty otherwise). In-order delivered
     *        messages become available via pop_delivered().
     *
     * Data: acknowledge (even a duplicate/out-of-order); when seq == next,
     *       deliver it and release adjacent out-of-order ones; when seq >
     *       next, buffer it — but at most kMaxOooEntries entries (new ones
     *       beyond the cap are dropped without an ack); a payload larger than
     *       kMaxReliablePayload is rejected; when seq < next, it is a
     *       duplicate (ignore, but ack).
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
 *
 * Hole punching (PLAN §5.2): `connect()` с PunchOptions на ТОМ ЖЕ сокете
 * шлёт punch-датаграммы пирy в окне времени и принимает его punchи; источник
 * принятого punchа становится авторитетным адресом пира (важно для
 * симметричных NAT). ARQ работает параллельно: ретрансмиссии догонят,
 * если пир начал ARQ поздно. Успех/неудача — wait_punched()/punch_state().
 * \else
 * \brief A connection-oriented reliable-UDP channel between a local node
 *        and one peer (PLAN §5.1): reliable message delivery over
 *        datagrams.
 *
 * TCP-like model: the constructor binds the local socket, `connect()` sets
 * the peer and starts the background thread (receive + acks + reordering +
 * retransmissions on a timer). `send()`/`recv()` are reliable messages (recv
 * delivers strictly in order). Non-copyable and non-movable (owns the socket
 * and thread); the destructor stops the thread.
 *
 * Hole punching (PLAN §5.2): `connect()` with PunchOptions sends punch
 * datagrams to the peer on the SAME socket for a time window and receives
 * its punches; the source of a received punch becomes the authoritative
 * peer address (matters for symmetric NATs). The ARQ runs in parallel:
 * retransmissions catch up if the peer starts its ARQ late. Success/failure
 * — wait_punched()/punch_state().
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
     *
     * `punch` (необязательно) — параметры hole punching (PLAN §5.2): в окне
     * window_ms поток шлёт punch-датаграммы на peer_host:peer_port и
     * принимает punchи пира; статус — wait_punched()/punch_state(). Без
     * punch — обычное соединение (punch_state() == NotStarted).
     * \else
     * \brief Set the peer and start the background thread. Throws
     *        std::logic_error if already connected. Call before send()/recv().
     *
     * `punch` (optional) — hole-punching parameters (PLAN §5.2): for the
     * window_ms window the thread sends punch datagrams to
     * peer_host:peer_port and receives the peer's punches; the status —
     * wait_punched()/punch_state(). Without punch — a plain connection
     * (punch_state() == NotStarted).
     * \endif
     */
    void connect(std::string peer_host, uint16_t peer_port, const PunchOptions* punch = nullptr);

    /**
     * \if RUSSIAN
     * \brief Локальный UDP-сокет соединения (только чтение): например, чтобы
     *        запросить наблюдаемый адрес (addr-echo) через тот же сокет, с
     *        которого идут punch-датаграммы — NAT-отображение должно
     *        совпадать.
     * \else
     * \brief The connection's local UDP socket (read-only): e.g. to query
     *        the observed address (addr-echo) through the same socket the
     *        punch datagrams travel on — the NAT mapping must match.
     * \endif
     */
    const UdpSocket& socket() const { return socket_; }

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
     * \brief Остановить соединение: флаг + пробуждение recv() +
     *        ожидание потока + закрытие сокета. Идемпотентно.
     * \else
     * \brief Stop the connection: a flag + wake recv() + join the thread +
     *        close the socket. Idempotent.
     * \endif
     */
    void close();

    /**
     * \if RUSSIAN
     * \brief Текущее состояние punchинга (без блокировки дольше мьютекса).
     *        NotStarted, если connect() был без PunchOptions.
     * \else
     * \brief The current punching state (no blocking beyond the mutex).
     *        NotStarted if connect() was called without PunchOptions.
     * \endif
     */
    PunchState punch_state() const;

    /**
     * \if RUSSIAN
     * \brief Ждать завершения punchинга: пока состояние Pending и не истёк
     *        timeout_ms. Возвращает состояние на момент выхода (Punched /
     *        Failed / Pending по таймауту). Без PunchOptions — сразу
     *        NotStarted. Деструктор/close() тоже пробуждают (Pending или
     *        Failed — по состоянию).
     * \else
     * \brief Wait for the punching to finish: while the state is Pending and
     *        timeout_ms has not expired. Returns the state on exit (Punched /
     *        Failed / Pending on timeout). Without PunchOptions — immediately
     *        NotStarted. The destructor/close() also wake it (Pending or
     *        Failed — per the state).
     * \endif
     */
    PunchState wait_punched(uint64_t timeout_ms);

    /**
     * \if RUSSIAN
     * \brief Счётчики punchинга (статистика успеха, PLAN §5.2).
     * \else
     * \brief The punching counters (success statistics, PLAN §5.2).
     * \endif
     */
    PunchStats punch_stats() const;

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
     * \brief Отправить пакет пирy; false при ошибке сокета (без
     *        исключения — вызывающий трактует это как best-effort).
     * \else
     * \brief Send a packet to the peer; false on a socket error (no exception
     *        — the caller treats it as best-effort).
     * \endif
     */
    bool send_outbound(std::span<const uint8_t> data);

    /**
     * \if RUSSIAN
     * \brief Обработать принятый punch-датаграмм (вызывается из run()).
     *
     * Чужой отпечаток — проигнорировать. Свой: обновить цель соединения на
     * источник датаграммы (авторитетный адрес пира), ответить punchем (с
     * rate-limit), пометить Punched. Путь к пиру меняется под мьютексом.
     * \else
     * \brief Handle a received punch datagram (called from run()).
     *
     * An alien fingerprint — ignore. Ours: update the connection target to
     * the datagram source (the authoritative peer address), answer with a
     * punch (rate-limited), mark Punched. The path to the peer changes
     * under the mutex.
     * \endif
     */
    void handle_punch(std::span<const uint8_t> data, const std::string& src_host, uint16_t src_port);

    /**
     * \if RUSSIAN
     * \brief Один такт окна punchинга (PLAN §5.2): если окно открыто и пришёл
     *        срок — заполнить pkt следующим punchем. По истечении окна без
     *        ответа пира — пометить Failed. Возвращает true, если pkt
     *        заполнен (вызывающий отправляет его best-effort).
     * \else
     * \brief One tick of the punching window (PLAN §5.2): if the window is
     *        open and it is time — fill pkt with the next punch. On the
     *        window expiring with no peer answer — mark Failed. Returns true
     *        when pkt was filled (the caller sends it best-effort).
     * \endif
     */
    bool punch_tick(std::vector<uint8_t>& pkt);

    /**
     * \if RUSSIAN
     * \brief Best-effort ретрансмиссия всего, что просрочило RTO (вызывается
     *        из run()).
     * \else
     * \brief Best-effort retransmission of anything past its RTO (called from
     *        run()).
     * \endif
     */
    void retransmit_pending(uint64_t now);

    /**
     * \if RUSSIAN \brief Локальный UDP-сокет. \else \brief The local UDP socket. \endif */
    UdpSocket socket_;
    /**
     * \if RUSSIAN
     * \brief Хост пира (connect(); может обновляться handle_punch на источник
     *        принятых punchей; под мьютексом).
     * \else
     * \brief The peer host (connect(); may be updated by handle_punch to the
     *        source of received punches; under the mutex).
     * \endif
     */
    std::string peer_host_;
    /**
     * \if RUSSIAN
     * \brief Порт пира (connect(); может обновляться handle_punch; под
     *        мьютексом).
     * \else
     * \brief The peer port (connect(); may be updated by handle_punch; under
     *        the mutex).
     * \endif
     */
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
     * \if RUSSIAN
     * \brief Уведомляет recv() о новом сообщении или остановке; также
     *        wait_punched() о смене состояния punchинга.
     * \else
     * \brief Wakes recv() on a new message or a stop; also wait_punched() on
     *        a punching state change.
     * \endif
     */
    std::condition_variable cv_;

    // --- Hole punching (PLAN 5.2) ---

    /**
     * \if RUSSIAN
     * \brief Запрошен ли punchинг (connect() с PunchOptions); после
     *        connect() не меняется.
     * \else
     * \brief Is punching requested (connect() with PunchOptions); not
     *        changed after connect().
     * \endif
     */
    bool punch_enabled_ = false;
    /**
     * \if RUSSIAN
     * \brief Наш отпечаток (PunchOptions::own_fp); после connect() не
     *        меняется.
     * \else
     * \brief Our fingerprint (PunchOptions::own_fp); not changed after
     *        connect().
     * \endif
     */
    std::array<uint8_t, 32> own_fp_{};
    /**
     * \if RUSSIAN
     * \brief Отпечаток пира-фильтр (PunchOptions::peer_fp); после connect()
     *        не меняется.
     * \else
     * \brief The peer fingerprint filter (PunchOptions::peer_fp); not
     *        changed after connect().
     * \endif
     */
    std::array<uint8_t, 32> peer_fp_{};
    /**
     * \if RUSSIAN
     * \brief Интервал между punchами, мс; после connect() не меняется.
     * \else
     * \brief The interval between punches, ms; not changed after connect().
     * \endif
     */
    uint32_t punch_interval_ms_ = 150;
    /**
     * \if RUSSIAN
     * \brief Rate-limit ответных punchей в секунду; после connect() не
     *        меняется.
     * \else
     * \brief The reply-punch rate limit per second; not changed after
     *        connect().
     * \endif
     */
    uint32_t max_resp_per_sec_ = 20;
    /**
     * \if RUSSIAN
     * \brief Дедлайн окна punchинга (монотонные мс): пишет connect(),
     *        читает run().
     * \else
     * \brief The punching window deadline (monotonic ms): written by
     *        connect(), read by run().
     * \endif
     */
    uint64_t punch_deadline_ = 0;
    /**
     * \if RUSSIAN
     * \brief Ближайший момент отправки punchа (монотонные мс); только run().
     * \else
     * \brief The next punch send time (monotonic ms); run() only.
     * \endif
     */
    uint64_t next_punch_ms_ = 0;
    /**
     * \if RUSSIAN
     * \brief Текущий номер nonce; только run().
     * \else
     * \brief The current nonce; run() only.
     * \endif
     */
    uint64_t nonce_ = 0;
    /**
     * \if RUSSIAN
     * \brief Начало текущего секундного окна rate-limit (монотонные мс);
     *        только run().
     * \else
     * \brief The start of the current rate-limit second window (monotonic
     *        ms); run() only.
     * \endif
     */
    uint64_t resp_window_start_ = 0;
    /**
     * \if RUSSIAN
     * \brief Ответных punchей в текущем окне rate-limit; только run().
     * \else
     * \brief Reply punches in the current rate-limit window; run() only.
     * \endif
     */
    uint32_t resp_count_ = 0;
    /**
     * \if RUSSIAN
     * \brief Состояние punchинга (под мьютексом; пишет run(), читает
     *        wait_punched()/punch_state()).
     * \else
     * \brief The punching state (under the mutex; written by run(), read by
     *        wait_punched()/punch_state()).
     * \endif
     */
    PunchState punch_state_ = PunchState::NotStarted;
    /**
     * \if RUSSIAN
     * \brief Счётчики punchинга (под мьютексом; пишет run()).
     * \else
     * \brief The punching counters (under the mutex; written by run()).
     * \endif
     */
    PunchStats punch_stats_;
};

} // namespace p33r0x::net

#endif // P33R0X_CORE_NET_UDP_RELIABLE_H