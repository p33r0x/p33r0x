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
 * \brief Запись DHT: ключ + значение, подписанные владельцем.
 *
 * `{key, pub, value, sig_by_owner, expires_at}` (PLAN §4.1). DHT — лишь
 * хранилище: значение подписано ключом владельца, а публичный ключ владельца
 * несётся в самой записи — поэтому и стор, и потребитель могут проверить
 * подпись без внешних сведений. Стор разрешает перезапись ключа только тем
 * же ключом (first-writer-wins владение); для addr-записи ключ выводится из
 * pub (key == node_id(pub)), что связывает запись с владельцем. Значение —
 * непрозрачные байты (дескриптор пользователя §4.2 или запись сервиса имён §4.3).
 * \else
 * \file
 * \brief A DHT record: key + owner-signed value.
 *
 * `{key, pub, value, sig_by_owner, expires_at}` (PLAN §4.1). The DHT is only
 * a store: the value is signed by the owner's key, and the owner's public key
 * travels inside the record — so both the store and the consumer can verify
 * the signature without outside knowledge. The store allows overwriting a key
 * only with the same key (first-writer-wins ownership); for addr records the
 * key is derived from pub (key == node_id(pub)), binding the record to its
 * owner. The value is opaque bytes (a user descriptor §4.2 or a name-service
 * record §4.3).
 * \endif
 */
#ifndef P33R0X_CORE_DHT_RECORD_H
#define P33R0X_CORE_DHT_RECORD_H

#include "crypto/gost.h"
#include "dht/node_id.h"

#include <cstdint>
#include <span>
#include <vector>

namespace p33r0x::dht
{

/**
 * \if RUSSIAN
 * \brief Запись DHT.
 *
 * Ключ, публичный ключ владельца и значение; значение подписано закрытым
 * ключом владельца (подпись покрывает key||pub||value). DHT хранит и
 * реплицирует записи, не доверяя им сверх проверки подписи; стор разрешает
 * перезапись ключа только тем же публичным ключом.
 * \else
 * \brief A DHT record.
 *
 * Key, the owner's public key and value; the value is signed by the owner's
 * private key (the signature covers key||pub||value). The DHT stores and
 * replicates records without trusting them beyond the signature check; the
 * store allows overwriting a key only with the same public key.
 * \endif
 */
struct Record
{
    /**
     * \if RUSSIAN
     * \brief Ключ записи (256 бит; Стрибог-256 от имени/отпечатка).
     * \else
     * \brief The record key (256 bits; Streebog-256 of the name/fingerprint).
     * \endif
     */
    NodeId key;
    /**
     * \if RUSSIAN
     * \brief Публичный ключ владельца (raw x||y, 128 байт, 34.10-2012).
     *        Несётся в записи: подпись проверяется по нему без внешних
     *        сведений; стор сверяет его при перезаписи ключа.
     * \else
     * \brief The owner's public key (raw x||y, 128 bytes, 34.10-2012).
     *        Carried inside the record: the signature is verified against it
     *        without outside knowledge; the store compares it on overwrite.
     * \endif
     */
    std::vector<uint8_t> pub;
    /**
     * \if RUSSIAN
     * \brief Непрозрачное значение (дескриптор пользователя или запись имени).
     * \else
     * \brief The opaque value (a user descriptor or a name record).
     * \endif
     */
    std::vector<uint8_t> value;
    /**
     * \if RUSSIAN
     * \brief Подпись владельца покрывающая key||value (128 байт, 34.10-512).
     * \else
     * \brief The owner signature over key||value (128 bytes, 34.10-512).
     * \endif
     */
    std::vector<uint8_t> sig;
    /**
     * \if RUSSIAN
     * \brief Срок жизни: абсолютный дедлайн в unix-мс; 0 — бессрочно.
     *        Владелец при публикации ставит now + ttl.
     * \else
     * \brief Lifetime: an absolute deadline in unix-ms; 0 = never expires.
     *        The publisher sets now + ttl on publication.
     * \endif
     */
    uint64_t expires_at = 0;

    /**
     * \if RUSSIAN
     * \brief Что подписывает sig: key(32) || pub(128) || value.
     * \else
     * \brief What sig covers: key(32) || pub(128) || value.
     * \endif
     */
    std::vector<uint8_t> signing_payload() const;

    /**
     * \if RUSSIAN
     * \brief Истекла ли запись к моменту now_ms (0-дедлайн — никогда).
     * \else
     * \brief Whether the record has expired as of now_ms (deadline 0 = never).
     * \endif
     */
    bool expired(uint64_t now_ms) const;

    /**
     * \if RUSSIAN
     * \brief Проверка подписи владельца по key||pub||value ключом pub из
     *        самой записи. Возвращает false при любой ошибке (не бросает):
     *        пустой/некорректный pub, несовпадение подписи.
     * \else
     * \brief Verifies the owner signature over key||pub||value against the
     *        pub carried by the record itself. Returns false on any error
     *        (does not throw): empty/malformed pub, signature mismatch.
     * \endif
     */
    bool verify() const;

    /**
     * \if RUSSIAN
     * \brief Wire-формат: key(32) || pub(128) || value_len(u32 LE) || value ||
     *        sig_len(u32 LE) || sig || expires_at(u64 LE).
     * \else
     * \brief Wire format: key(32) || pub(128) || value_len(u32 LE) || value ||
     *        sig_len(u32 LE) || sig || expires_at(u64 LE).
     * \endif
     */
    std::vector<uint8_t> to_wire() const;

    /**
     * \if RUSSIAN
     * \brief Разбор wire-формата. Возвращает false на повреждённых данных
     *        (в том числе если pub не 128 байт).
     * \else
     * \brief Parses the wire format. Returns false on malformed data
     *        (including a pub that is not 128 bytes).
     * \endif
     */
    static bool from_wire(std::span<const uint8_t> data, Record& out);
};

} // namespace p33r0x::dht

#endif // P33R0X_CORE_DHT_RECORD_H