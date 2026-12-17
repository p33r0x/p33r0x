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
 * \brief Установленная сессия: конверты с защитой от replay и проверкой TTL.
 *
 * Формат конверта на wire:
 *   [0..98)    открытая часть (AAD): ver(1) type(1) ttl(8 LE) sender_fp(32)
 *              recipient_fp(32) msg_id(16) seq(8 LE)
 *   [98..102)  ct_len (u32 LE) — длина шифротекста без тега
 *   [102..)    sealed = Кузнечик-CTR(pt) || тег(32)
 * nonce(16) = nonce_base(8) || seq(8 LE); pt = ratchet_epoch(4 LE, v1=0) || body.
 * \else
 * \file
 * \brief An established session: envelopes with replay protection and TTL.
 *
 * Wire envelope format:
 *   [0..98)    plaintext part (AAD): ver(1) type(1) ttl(8 LE) sender_fp(32)
 *              recipient_fp(32) msg_id(16) seq(8 LE)
 *   [98..102)  ct_len (u32 LE) — ciphertext length without the tag
 *   [102..)    sealed = Kuznechik-CTR(pt) || tag(32)
 * nonce(16) = nonce_base(8) || seq(8 LE); pt = ratchet_epoch(4 LE, v1=0) || body.
 * \endif
 */
#ifndef P33R0X_CORE_PROTOCOL_SESSION_H
#define P33R0X_CORE_PROTOCOL_SESSION_H

#include "protocol/handshake.h" // SessionKeys
#include "protocol/protocol.h"
#include "protocol/suite.h" // SuiteId

#include <span>
#include <vector>

namespace p33r0x::protocol
{

/**
 * \if RUSSIAN
 * \brief Установленная сессия: шифрование/дешифрование конвертов.
 *
 * Монотонный счётчик seq защищает от replay, TTL отсекает недоставленные
 * сообщения. Потокобезопасности нет: один Session — одно направление
 * использования (seal/open вызываются из одного потока или снаружи
 * синхронизируются).
 * \else
 * \brief An established session: envelope encryption/decryption.
 *
 * A monotonic seq counter protects against replay; TTL drops undelivered
 * messages. Not thread-safe: one Session is used from a single thread, or
 * calls are synchronized externally.
 * \endif
 */
class Session
{
public:
    /**
     * \if RUSSIAN
     * \brief Собрать сессию из ключей handshake и отпечатков обеих сторон.
     *
     * Бросает ProtocolError, если размеры ключей/отпечатков неверны.
     * \param keys      сессионные ключи (направления уже разделены)
     * \param my_fp     отпечаток моей идентичности (32 байта)
     * \param peer_fp   отпечаток пира (32 байта)
     * \else
     * \brief Build a session from handshake keys and both fingerprints.
     *
     * Throws ProtocolError if the key/fingerprint sizes are wrong.
     * \param keys      session keys (directions already separated)
     * \param my_fp     my identity fingerprint (32 bytes)
     * \param peer_fp   peer fingerprint (32 bytes)
     * \endif
     */
    Session(const SessionKeys& keys, std::vector<uint8_t> my_fp, std::vector<uint8_t> peer_fp);

    /**
     * \if RUSSIAN
     * \brief Запечатать сообщение -> wire-формат.
     * \param type         тип сообщения
     * \param ttl_deadline срок жизни в unix-мс или 0 (без TTL)
     * \param body         открытые данные сообщения
     * \else
     * \brief Seal a message -> wire format.
     * \param type         message type
     * \param ttl_deadline lifetime in unix-ms or 0 (no TTL)
     * \param body         plaintext message data
     * \endif
     */
    std::vector<uint8_t> seal(MessageType type, uint64_t ttl_deadline, std::span<const uint8_t> body);

    /**
     * \if RUSSIAN
     * \brief Распаковать wire -> body.
     *
     * Бросает ProtocolError при повреждении, replay, истечении TTL, чужом
     * получателе/отправителе или неверной версии/типе.
     * \param wire      байты конверта
     * \param type_out  тип сообщения (out-параметр)
     * \else
     * \brief Unpack wire -> body.
     *
     * Throws ProtocolError on corruption, replay, TTL expiry, a foreign
     * recipient/sender, or a wrong version/type.
     * \param wire      envelope bytes
     * \param type_out  message type (out parameter)
     * \endif
     */
    std::vector<uint8_t> open(std::span<const uint8_t> wire, MessageType& type_out);

    /** \if RUSSIAN \brief Отпечаток моей идентичности. \else \brief My identity fingerprint. \endif */
    const std::vector<uint8_t>& my_fingerprint() const { return my_fp_; }

    /** \if RUSSIAN \brief Отпечаток пира. \else \brief Peer fingerprint. \endif */
    const std::vector<uint8_t>& peer_fingerprint() const { return peer_fp_; }

    /**
     * \if RUSSIAN
     * \brief ID согласованного криптографического набора (набор фиксирован на всю жизнь
     * сессии; VERSIONING.ru.md §4). Живые конверты suite_id не несут — набор
     * известен из контекста сессии.
     * \else
     * \brief The negotiated crypto-suite ID (the suite is fixed for the whole
     * life of the session; VERSIONING.en.md §4). Live envelopes do not carry
     * suite_id — the suite is known from the session context.
     * \endif
     */
    SuiteId suite_id() const { return static_cast<SuiteId>(keys_.suite); }

    /** \if RUSSIAN \brief Последний отправленный seq. \else \brief The last sent seq. \endif */
    uint64_t seq_send() const { return seq_send_ - 1; }

private:
    /**
     * \if RUSSIAN
     * \brief Проверка размеров ключей и отпечатков (бросает ProtocolError).
     * \else
     * \brief Validates key and fingerprint sizes (throws ProtocolError).
     * \endif
     */
    static void validate_keys(const SessionKeys& k);

    /**
     * \if RUSSIAN
     * \brief Сессионные ключи (разделы по направлениям).
     * \else
     * \brief Session keys (direction-separated).
     * \endif
     */
    SessionKeys keys_;
    /**
     * \if RUSSIAN
     * \brief Отпечаток моей идентичности (32 байта).
     * \else
     * \brief My identity fingerprint (32 bytes).
     * \endif
     */
    std::vector<uint8_t> my_fp_;
    /**
     * \if RUSSIAN
     * \brief Отпечаток пира (32 байта).
     * \else
     * \brief Peer fingerprint (32 bytes).
     * \endif
     */
    std::vector<uint8_t> peer_fp_;
    /**
     * \if RUSSIAN
     * \brief Счётчик отправленных сообщений; первый seq = 1
     * (0 зарезервирован как "нет").
     * \else
     * \brief Sent-message counter; the first seq is 1
     * (0 is reserved as "none").
     * \endif
     */
    uint64_t seq_send_ = 1;
    /**
     * \if RUSSIAN
     * \brief Максимальный принятый seq (защита от replay: принимаем
     * только seq больше этого).
     * \else
     * \brief Highest accepted seq (replay protection: only a larger seq
     * is accepted).
     * \endif
     */
    uint64_t seq_recv_max_ = 0;
};

} // namespace p33r0x::protocol

#endif // P33R0X_CORE_PROTOCOL_SESSION_H