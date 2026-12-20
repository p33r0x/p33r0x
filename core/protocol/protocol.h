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
 * \brief Общие определения протокола p33r0x.
 *
 * Версия протокола, размеры полей wire-форматов, типы сообщений и
 * handshake, info-строка KDF сессионных ключей, время для TTL и
 * побайтовые little-endian хелперы (namespace detail).
 * \else
 * \file
 * \brief Common p33r0x protocol definitions.
 *
 * Protocol version, wire-format field sizes, message and handshake types,
 * the session-key KDF info string, the TTL clock and little-endian byte
 * helpers (namespace detail).
 * \endif
 */
#ifndef P33R0X_CORE_PROTOCOL_PROTOCOL_H
#define P33R0X_CORE_PROTOCOL_PROTOCOL_H

#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace p33r0x::protocol
{

/**
 * \if RUSSIAN
 * \brief Ошибка протокола.
 *
 * Handshake, конверт, replay, TTL, повреждение данных.
 * \else
 * \brief A protocol error.
 *
 * Handshake, envelope, replay, TTL, data corruption.
 * \endif
 */
class ProtocolError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

/** \if RUSSIAN \brief Версия протокола. \else \brief Protocol version. \endif */
inline constexpr uint8_t kProtocolVersion = 3;

/**
 * \if RUSSIAN
 * \brief Минимальная поддерживаемая версия протокола.
 *
 * Версии ниже — «помечены неподдерживаемыми» (retired): ломющее изменение
 * формата поднимает и kProtocolVersion, и эту границу. Текущая пара
 * (3, 3): принимается только v3. v2 отозвана — DHT-RPC теперь требует
 * подтверждения владения node_id (PoP: сервер присылает одноразовый nonce,
 * клиент подписывает nonce||pub), формат заголовка запроса изменился и
 * старый не разбирается. v1 отозвана — в записи DHT появился pub владельца
 * (формат key||pub||value||sig), старый формат не разбирается.
 * \else
 * \brief The minimum supported protocol version.
 *
 * Versions below it are "marked unsupported" (retired): a breaking format
 * change raises both kProtocolVersion and this bound. The current pair
 * (3, 3): only v3 is accepted. v2 is retired — DHT-RPC now requires proof-of-
 * possession of the node_id (PoP: the server sends a one-time nonce, the
 * client signs nonce||pub); the request header format changed and the old one
 * is not parsed. v1 is retired — the DHT record gained the owner's pub
 * (key||pub||value||sig format); the old format is not parsed.
 * \endif
 */
inline constexpr uint8_t kMinSupportedProtocolVersion = 3;

/**
 * \if RUSSIAN
 * \brief Принимается ли wire-версия пакета/фрейма: \c kMinSupportedProtocolVersion
 *        <= v <= \c kProtocolVersion (см. VERSIONING §2.1).
 *
 * v больше текущей — «слишком новая» (пиры ещё не обновились); v ниже
 * минимальной — «помечена неподдерживаемой». Получатель отклоняет оба
 * случая (fail-closed).
 * \else
 * \brief Whether a packet/frame wire version is accepted: \c
 *        kMinSupportedProtocolVersion <= v <= \c kProtocolVersion (see
 *        VERSIONING §2.1).
 *
 * v above the current one — "too new" (the peers have not upgraded yet);
 * v below the minimum — "marked unsupported". The recipient rejects both
 * cases (fail-closed).
 * \endif
 */
inline bool is_wire_version_supported(uint8_t v)
{ return v >= kMinSupportedProtocolVersion && v <= kProtocolVersion; }

// --- Protocol field sizes (wire formats) ---
/** \if RUSSIAN \brief Отпечаток: Стрибог-512(pub)[0:32], 32 байта. \else \brief Fingerprint: Streebog-512(pub)[0:32], 32 bytes. \endif */
inline constexpr size_t kFingerprintSize = 32;
/** \if RUSSIAN \brief msg_id: случайный, для дедупликации, 16 байт. \else \brief msg_id: random, for deduplication, 16 bytes. \endif */
inline constexpr size_t kMsgIdSize = 16;
/** \if RUSSIAN \brief Публичный ключ: raw x||y, 34.10-2012, 512 бит, 128 байт. \else \brief Public key: raw x||y, 34.10-2012, 512-bit, 128 bytes. \endif */
inline constexpr size_t kPublicKeySize = 128;
/** \if RUSSIAN \brief Nonce handshake, 16 байт. \else \brief Handshake nonce, 16 bytes. \endif */
inline constexpr size_t kNonceSize = 16;
/** \if RUSSIAN \brief База nonce сессии (на направление), 8 байт. \else \brief Session nonce base (per direction), 8 bytes. \endif */
inline constexpr size_t kNonceBaseSize = 8;
/** \if RUSSIAN \brief Подпись 34.10-2012, 512 бит, 128 байт. \else \brief 34.10-2012 signature, 512-bit, 128 bytes. \endif */
inline constexpr size_t kSigSize = 128;
/** \if RUSSIAN \brief Тег AEAD, 32 байта. \else \brief AEAD tag, 32 bytes. \endif */
inline constexpr size_t kTagSize = 32;

/**
 * \if RUSSIAN
 * \brief Размер открытой части конверта (AAD), байт.
 *
 * ver(1)+type(1)+ttl(8)+sender_fp(32)+recipient_fp(32)+msg_id(16)+seq(8)
 * = 98.
 * \else
 * \brief Envelope plaintext part (AAD) size, bytes.
 *
 * ver(1)+type(1)+ttl(8)+sender_fp(32)+recipient_fp(32)+msg_id(16)+seq(8)
 * = 98.
 * \endif
 */
inline constexpr size_t kEnvelopePlainSize =
        1 + 1 + 8 + kFingerprintSize + kFingerprintSize + kMsgIdSize + 8;

/**
 * \if RUSSIAN
 * \brief Типы сообщений (поле type конверта).
 *
 * enum class : uint8_t — типобезопасно; на wire значение приводится к
 * uint8_t (см. session.cpp / handshake.cpp).
 * \else
 * \brief Message types (the envelope type field).
 *
 * enum class : uint8_t for type safety; on the wire the value is cast to
 * uint8_t (see session.cpp / handshake.cpp).
 * \endif
 */
enum class MessageType : uint8_t
{
    /**
     * \if RUSSIAN
     * \brief Текстовое сообщение.
     * \else
     * \brief A text message.
     * \endif
     */
    kMsgText = 1,
    /**
     * \if RUSSIAN
     * \brief Манифест файла: имя, размер, хеш.
     * \else
     * \brief File manifest: name, size, hash.
     * \endif
     */
    kMsgFileManifest = 2,
    /**
     * \if RUSSIAN
     * \brief Часть файла.
     * \else
     * \brief A file chunk.
     * \endif
     */
    kMsgFileChunk = 3,
    /**
     * \if RUSSIAN
     * \brief Квитанция о доставке.
     * \else
     * \brief Delivery receipt.
     * \endif
     */
    kMsgReceipt = 4,
    // kMsgCallSignal etc. — reserved for v2 (calls/voice).
};

/**
 * \if RUSSIAN
 * \brief Типы сообщений handshake.
 * \else
 * \brief Handshake message types.
 * \endif
 */
enum class HandshakeType : uint8_t
{
    /**
     * \if RUSSIAN
     * \brief hs_init: инициатор -> респондент.
     * \else
     * \brief hs_init: initiator -> responder.
     * \endif
     */
    kHsInit = 1,
    /**
     * \if RUSSIAN
     * \brief hs_resp: респондент -> инициатор.
     * \else
     * \brief hs_resp: responder -> initiator.
     * \endif
     */
    kHsResp = 2,
};

/** \if RUSSIAN \brief info-строка KDF сессионных ключей (доменная separation). \else \brief KDF info string for session keys (domain separation). \endif */
inline constexpr const char* kSessionKeyInfo = "p33r0x v1 session keys";

/**
 * \if RUSSIAN
 * \brief Текущее время в unix-мс (для TTL).
 * \else
 * \brief Current time in unix-ms (for TTL).
 * \endif
 */
inline uint64_t now_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

/**
 * \if RUSSIAN
 * \brief Побайтовые хелперы little-endian (внутренние).
 * \else
 * \brief Little-endian byte helpers (internal).
 * \endif
 */
namespace detail
{

/** \if RUSSIAN \brief Добавить u64 LE в конец v. \else \brief Append u64 LE to the end of v. \endif */
inline void push_u64_le(std::vector<uint8_t>& v, uint64_t x)
{
    for (int i = 0; i < 8; i++)
        v.push_back(static_cast<uint8_t>(x >> (8 * i)));
}
/** \if RUSSIAN \brief Добавить u32 LE в конец v. \else \brief Append u32 LE to the end of v. \endif */
inline void push_u32_le(std::vector<uint8_t>& v, uint32_t x)
{
    for (int i = 0; i < 4; i++)
        v.push_back(static_cast<uint8_t>(x >> (8 * i)));
}
/** \if RUSSIAN \brief Прочитать u64 LE из p (8 байт). \else \brief Read u64 LE from p (8 bytes). \endif */
inline uint64_t read_u64_le(const uint8_t* p)
{
    uint64_t x = 0;
    for (int i = 7; i >= 0; i--)
        x = (x << 8) | p[i];
    return x;
}
/** \if RUSSIAN \brief Прочитать u32 LE из p (4 байта). \else \brief Read u32 LE from p (4 bytes). \endif */
inline uint32_t read_u32_le(const uint8_t* p)
{
    uint32_t x = 0;
    for (int i = 3; i >= 0; i--)
        x = (x << 8) | p[i];
    return x;
}

} // namespace detail

} // namespace p33r0x::protocol

#endif // P33R0X_CORE_PROTOCOL_PROTOCOL_H