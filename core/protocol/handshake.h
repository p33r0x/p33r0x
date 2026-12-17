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
 * \brief Handshake v1: взаимная аутентификация и сессионные ключи.
 *
 * Сообщения hs_init/hs_resp, транскрипты подписей (основа подписей A и B
 * и KDF-соли), ECDH-секрет (X-координата) + HKDF-Streebog, привязанный к
 * транскрипту => раздельные ключи по направлениям (AB/BA).
 *
 * \warning Сверка отпечатка пира (expected_peer_fp) обязательна для защиты
 * от MITM: подпись MITM валидна для его собственного ключа.
 * \else
 * \file
 * \brief Handshake v1: mutual authentication and session keys.
 *
 * hs_init/hs_resp messages, signature transcripts (the basis of A's and
 * B's signatures and the KDF salt), the ECDH secret (X-coordinate) +
 * HKDF-Streebog bound to the transcript => direction-separated keys
 * (AB/BA).
 *
 * \warning The peer fingerprint check (expected_peer_fp) is mandatory for
 * MITM protection: a MITM's signature is valid for its own key.
 * \endif
 */
#ifndef P33R0X_CORE_PROTOCOL_HANDSHAKE_H
#define P33R0X_CORE_PROTOCOL_HANDSHAKE_H

#include "crypto/gost.h"
#include "protocol/protocol.h"

#include <span>
#include <vector>

namespace p33r0x::protocol
{

/**
 * \if RUSSIAN
 * \brief Сообщение hs_init (инициатор -> респондент).
 * \else
 * \brief The hs_init message (initiator -> responder).
 * \endif
 */
struct HandshakeInitMsg
{
    /**
     * \if RUSSIAN
     * \brief Публичный ключ идентичности A: 128 байт (raw x||y).
     * \else
     * \brief Identity public key of A: 128 bytes (raw x||y).
     * \endif
     */
    std::vector<uint8_t> ikpub;
    /**
     * \if RUSSIAN
     * \brief Эфемерный публичный ключ A: 128 байт.
     * \else
     * \brief Ephemeral public key of A: 128 bytes.
     * \endif
     */
    std::vector<uint8_t> epkpub;
    /**
     * \if RUSSIAN
     * \brief Случайный nonce: 16 байт.
     * \else
     * \brief Random nonce: 16 bytes.
     * \endif
     */
    std::vector<uint8_t> nonce;
    /**
     * \if RUSSIAN
     * \brief Подпись A по transcript_1: 128 байт.
     * \else
     * \brief A's signature over transcript_1: 128 bytes.
     * \endif
     */
    std::vector<uint8_t> sig;
    /**
     * \if RUSSIAN
     * \brief Список наборов инициатора по убыванию приоритета (1..kMaxSuites).
     *
     * Попадает в transcript_1, поэтому подпись A покрывает список —
     * подменить/урезать его по пути нельзя (VERSIONING.ru.md §4).
     * \else
     * \brief The initiator's suite list in decreasing priority order
     *        (1..kMaxSuites).
     *
     * Part of transcript_1, so A's signature covers the list — it cannot be
     * swapped or truncated in transit (VERSIONING.en.md §4).
     * \endif
     */
    std::vector<uint16_t> suites;
};

/**
 * \if RUSSIAN
 * \brief Сообщение hs_resp (респондент -> инициатор).
 * \else
 * \brief The hs_resp message (responder -> initiator).
 * \endif
 */
struct HandshakeRespMsg
{
    /**
     * \if RUSSIAN
     * \brief Публичный ключ идентичности B: 128 байт (raw x||y).
     * \else
     * \brief Identity public key of B: 128 bytes (raw x||y).
     * \endif
     */
    std::vector<uint8_t> ikpub;
    /**
     * \if RUSSIAN
     * \brief Эфемерный публичный ключ B: 128 байт.
     * \else
     * \brief Ephemeral public key of B: 128 bytes.
     * \endif
     */
    std::vector<uint8_t> epkpub;
    /**
     * \if RUSSIAN
     * \brief Случайный nonce: 16 байт.
     * \else
     * \brief Random nonce: 16 bytes.
     * \endif
     */
    std::vector<uint8_t> nonce;
    /**
     * \if RUSSIAN
     * \brief Подпись B по transcript_2: 128 байт.
     * \else
     * \brief B's signature over transcript_2: 128 bytes.
     * \endif
     */
    std::vector<uint8_t> sig;
    /**
     * \if RUSSIAN
     * \brief Набор, выбранный респондентом из списка инициатора.
     *
     * Попадает в transcript_2, поэтому подпись B покрывает выбор — его
     * нельзя подменить; инициатор проверяет suite in suites из подписанного
     * transcript_1 (VERSIONING.en.md §4).
     * \else
     * \brief The suite the responder chose from the initiator's list.
     *
     * Part of transcript_2, so B's signature covers the choice — it cannot
     * be swapped; the initiator checks suite in suites from the signed
     * transcript_1 (VERSIONING.en.md §4).
     * \endif
     */
    uint16_t suite = 0;
};

/**
 * \if RUSSIAN
 * \brief Сессионные ключи, раздельные по направлениям.
 *
 * Ключи и nonce_base — по 32/32/8 байт; каждое направление шифруется своим
 * ключом (key separation). Деструктор затирает ключевой материал (аудит L7).
 * \else
 * \brief Session keys, separated per direction.
 *
 * Keys and nonce_base are 32/32/8 bytes; each direction is encrypted with
 * its own key (key separation). The destructor wipes the key material
 * (audit L7).
 * \endif
 */
struct SessionKeys
{
    /**
     * \if RUSSIAN
     * \brief Деструктор: затирает все ключи и базы nonce (аудит L7).
     * \else
     * \brief Destructor: wipes all keys and nonce bases (audit L7).
     * \endif
     */
    ~SessionKeys();

    /**
     * \if RUSSIAN
     * \brief Ключ шифрования направления "я -> пир" (32 байта).
     * \else
     * \brief Encryption key for the "me -> peer" direction (32 bytes).
     * \endif
     */
    std::vector<uint8_t> k_enc;
    /**
     * \if RUSSIAN
     * \brief Ключ MAC направления "я -> пир" (32 байта).
     * \else
     * \brief MAC key for the "me -> peer" direction (32 bytes).
     * \endif
     */
    std::vector<uint8_t> k_mac;
    /**
     * \if RUSSIAN
     * \brief База nonce направления "я -> пир" (8 байт).
     * \else
     * \brief Nonce base for the "me -> peer" direction (8 bytes).
     * \endif
     */
    std::vector<uint8_t> nonce_base;
    /**
     * \if RUSSIAN
     * \brief Ключ шифрования направления "пир -> я" (32 байта).
     * \else
     * \brief Encryption key for the "peer -> me" direction (32 bytes).
     * \endif
     */
    std::vector<uint8_t> k_enc_r;
    /**
     * \if RUSSIAN
     * \brief Ключ MAC направления "пир -> я" (32 байта).
     * \else
     * \brief MAC key for the "peer -> me" direction (32 bytes).
     * \endif
     */
    std::vector<uint8_t> k_mac_r;
    /**
     * \if RUSSIAN
     * \brief База nonce направления "пир -> я" (8 байт).
     * \else
     * \brief Nonce base for the "peer -> me" direction (8 bytes).
     * \endif
     */
    std::vector<uint8_t> nonce_base_r;
    /**
     * \if RUSSIAN
     * \brief ID согласованного криптографического набора (набор фиксирован на всю жизнь
     * сессии; VERSIONING.ru.md §4).
     * \else
     * \brief The negotiated crypto-suite ID (the suite is fixed for the whole
     * life of the session; VERSIONING.en.md §4).
     * \endif
     */
    uint16_t suite = 0;
};

/**
 * \if RUSSIAN
 * \brief Транскрипт #1 (основа подписи A и KDF-соли).
 *
 * transcript_1 = kHsInit || ver || ikpub_A || epkpub_A || nonce_A.
 * \else
 * \brief Transcript #1 (basis of A's signature and the KDF salt).
 *
 * transcript_1 = kHsInit || ver || ikpub_A || epkpub_A || nonce_A.
 * \endif
 */
std::vector<uint8_t> transcript_1(const HandshakeInitMsg& init);

/**
 * \if RUSSIAN
 * \brief Транскрипт #2 (основа подписи B и KDF-соли).
 *
 * transcript_2 = transcript_1 || sig_A || kHsResp || ver || ikpub_B ||
 * epkpub_B || nonce_B.
 * \else
 * \brief Transcript #2 (basis of B's signature and the KDF salt).
 *
 * transcript_2 = transcript_1 || sig_A || kHsResp || ver || ikpub_B ||
 * epkpub_B || nonce_B.
 * \endif
 */
std::vector<uint8_t> transcript_2(const HandshakeInitMsg& init, const HandshakeRespMsg& resp);

/**
 * \if RUSSIAN
 * \brief Собрать hs_init (инициатор A).
 * \param identity ключ идентичности A (им подписывается transcript_1).
 * \param ephemeral эфемерная пара (приватный ключ хранится узлом до
 *        завершения handshake).
 * \param suites список наборов инициатора (по убыванию приоритета); nullptr —
 *        supported_suites(). Список попадает в transcript_1 и подписывается.
 * \else
 * \brief Build hs_init (initiator A).
 * \param identity the identity key of A (it signs transcript_1).
 * \param ephemeral the ephemeral pair (its private key is kept by the node
 *        until the handshake completes).
 * \param suites the initiator's suite list (decreasing priority); nullptr —
 *        supported_suites(). The list goes into transcript_1 and is signed.
 * \endif
 */
HandshakeInitMsg create_hs_init(const crypto::KeyPair&       identity,
                                const crypto::KeyPair&       ephemeral,
                                const std::vector<uint16_t>* suites = nullptr);

/**
 * \if RUSSIAN
 * \brief Завершение handshake инициатором: проверка подписи B и вывод ключей.
 *
 * Проверяет подпись B по transcript_2, выводит сессионные ключи
 * (send = направление AB, recv = BA). Бросает ProtocolError, если подпись
 * B не сходится или (если задан expected_peer_fp) отпечаток пира не
 * совпадает с ожидаемым.
 *
 * \warning ВАЖНО: без expected_peer_fp подпись MITM валидна для ЕГО ключа —
 * сверка отпечатка с известным контактом обязательна для защиты от MITM.
 *
 * \else
 * \brief Initiator-side handshake finish: verify B's signature, derive keys.
 *
 * Verifies B's signature over transcript_2 and derives the session keys
 * (send = AB direction, recv = BA). Throws ProtocolError if B's signature
 * does not verify or (if expected_peer_fp is set) the peer fingerprint does
 * not match the expected one.
 *
 * \warning IMPORTANT: without expected_peer_fp a MITM's signature is valid
 * for ITS OWN key — checking the fingerprint against a known contact is
 * mandatory for MITM protection.
 * \endif
 */
SessionKeys initiator_finish(const HandshakeInitMsg&     init,
                             const HandshakeRespMsg&     resp,
                             const crypto::KeyPair&      identity,
                             const crypto::KeyPair&      ephemeral,
                             const std::vector<uint8_t>* expected_peer_fp = nullptr);

/**
 * \if RUSSIAN
 * \brief Завершение handshake респондентом (B).
 *
 * Проверяет подпись A по transcript_1 (бросает ProtocolError при
 * несходстве), заполняет resp_out, выводит сессионные ключи
 * (send = BA, recv = AB). Если задан expected_peer_fp — сверяет отпечаток
 * инициатора (защита от подключения неизвестного узла).
 * \else
 * \brief Responder-side (B) handshake finish.
 *
 * Verifies A's signature over transcript_1 (throws ProtocolError on
 * mismatch), fills resp_out and derives the session keys
 * (send = BA, recv = AB). If expected_peer_fp is set, the initiator's
 * fingerprint is checked (protection against connecting to an unknown node).
 * \endif
 */
SessionKeys responder_finish(const HandshakeInitMsg&     init,
                             const crypto::KeyPair&      identity,
                             const crypto::KeyPair&      ephemeral,
                             HandshakeRespMsg&           resp_out,
                             const std::vector<uint8_t>* expected_peer_fp = nullptr);

/**
 * \if RUSSIAN
 * \brief Отпечаток идентичности пира из hs_init.
 *
 * Для проверки в UI / сопоставления с контактом.
 * \else
 * \brief Peer identity fingerprint from hs_init.
 *
 * For UI display / matching against a contact.
 * \endif
 */
std::vector<uint8_t> init_peer_fingerprint(const HandshakeInitMsg& m);

/**
 * \if RUSSIAN
 * \brief Отпечаток идентичности пира из hs_resp.
 * \else
 * \brief Peer identity fingerprint from hs_resp.
 * \endif
 */
std::vector<uint8_t> resp_peer_fingerprint(const HandshakeRespMsg& m);

/**
 * \if RUSSIAN
 * \brief Сериализация hs_init в wire-формат.
 * \else
 * \brief Serialize hs_init to the wire format.
 * \endif
 */
std::vector<uint8_t> serialize_init(const HandshakeInitMsg& m);

/**
 * \if RUSSIAN
 * \brief Разбор hs_init. Возвращает false на неверных данных.
 * \else
 * \brief Parse hs_init. Returns false on invalid data.
 * \endif
 */
bool parse_init(std::span<const uint8_t> data, HandshakeInitMsg& out);

/**
 * \if RUSSIAN
 * \brief Сериализация hs_resp в wire-формат.
 * \else
 * \brief Serialize hs_resp to the wire format.
 * \endif
 */
std::vector<uint8_t> serialize_resp(const HandshakeRespMsg& m);

/**
 * \if RUSSIAN
 * \brief Разбор hs_resp. Возвращает false на неверных данных.
 * \else
 * \brief Parse hs_resp. Returns false on invalid data.
 * \endif
 */
bool parse_resp(std::span<const uint8_t> data, HandshakeRespMsg& out);

} // namespace p33r0x::protocol

#endif // P33R0X_CORE_PROTOCOL_HANDSHAKE_H