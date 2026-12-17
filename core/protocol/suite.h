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
 * \brief Реестр криптографических наборов (версионность и криптогибкость).
 *
 * Криптографический набор — именованный номерной набор алгоритмов (подпись, KEM, хеш, AEAD,
 * KDF), выбранный при handshake и фиксированный на всю жизнь сессии.
 * Подробно: docs/VERSIONING.ru.md (§3 реестр, §4 согласование, §6 привязка
 * отпечатка к набору).
 * \else
 * \file
 * \brief The crypto-suite registry (versioning and crypto agility).
 *
 * A suite is a named numbered set of algorithms (signature, KEM, hash,
 * AEAD, KDF) negotiated at the handshake and fixed for the whole life of
 * the session. Details: docs/VERSIONING.en.md (§3 registry, §4 negotiation,
 * §6 fingerprint binding to the suite).
 * \endif
 */
#ifndef P33R0X_CORE_PROTOCOL_SUITE_H
#define P33R0X_CORE_PROTOCOL_SUITE_H

#include "crypto/gost.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace p33r0x::protocol
{

/**
 * \if RUSSIAN
 * \brief Идентичность набора: число u16 (реестр ID — VERSIONING.ru.md §3).
 * \else
 * \brief A suite identity: a u16 number (the ID registry — VERSIONING.en.md §3).
 * \endif
 */
using SuiteId = uint16_t;

/**
 * \if RUSSIAN
 * \brief Максимальное число наборов в списке hs_init.
 * \else
 * \brief Maximum number of suites in the hs_init list.
 * \endif
 */
inline constexpr size_t kMaxSuites = 16;

/**
 * \if RUSSIAN
 * \brief ID набора GOST-512-V1 (текущий, v1).
 *
 * Числовое значение определено в crypto::kSuiteGost512V1, потому что вывод
 * отпечатка привязан к набору (VERSIONING.ru.md §6.1), а crypto не может
 * зависеть от этого слоя; здесь — псевдоним для реестра.
 * \else
 * \brief The GOST-512-V1 suite ID (the current one, v1).
 *
 * The numeric value is defined in crypto::kSuiteGost512V1 because the
 * fingerprint derivation is bound to the suite (VERSIONING.en.md §6.1) and
 * crypto cannot depend on this layer; here it is an alias for the registry.
 * \endif
 */
inline constexpr SuiteId kSuiteGost512V1 = crypto::kSuiteGost512V1;

/**
 * \if RUSSIAN
 * \brief Дескриптор набора: алгоритмы и размеры полей.
 *
 * Информационное описание для реестра и будущих наборов с иными размерами;
 * в фазе 1 все размеры совпадают с константами protocol.h.
 * \else
 * \brief A suite descriptor: algorithms and field sizes.
 *
 * An informational description for the registry and for future suites with
 * different sizes; in phase 1 all sizes match the protocol.h constants.
 * \endif
 */
struct SuiteDescriptor
{
    /** \if RUSSIAN \brief ID набора. \else \brief The suite ID. \endif */
    SuiteId id = 0;
    /** \if RUSSIAN \brief Человекочитаемое имя (реестр). \else \brief Human-readable name (registry). \endif */
    const char* name = nullptr;
    /** \if RUSSIAN \brief Публичный ключ raw x||y, байт. \else \brief The raw x||y public key, bytes. \endif */
    std::size_t public_key_size = 0;
    /** \if RUSSIAN \brief Подпись идентичности, байт. \else \brief The identity signature, bytes. \endif */
    std::size_t signature_size = 0;
    /** \if RUSSIAN \brief Общий секрет ECDH (X-координата), байт. \else \brief The ECDH shared secret (X-coordinate), bytes. \endif */
    std::size_t shared_secret_size = 0;
    /** \if RUSSIAN \brief Отпечаток, байт. \else \brief The fingerprint, bytes. \endif */
    std::size_t fingerprint_size = 0;
    /** \if RUSSIAN \brief Тег AEAD, байт. \else \brief The AEAD tag, bytes. \endif */
    std::size_t tag_size = 0;
    /** \if RUSSIAN \brief База nonce сессии, байт. \else \brief The session nonce base, bytes. \endif */
    std::size_t nonce_base_size = 0;
    /** \if RUSSIAN \brief Доменная info-строка KDF сессионных ключей. \else \brief The domain info string of the session-key KDF. \endif */
    const char* session_key_info = nullptr;
};

/**
 * \if RUSSIAN
 * \brief Найти дескриптор набора по ID. nullptr — если набор неизвестен
 *        этому узлу (не поддерживается).
 * \else
 * \brief Find a suite descriptor by ID. nullptr — if the suite is unknown
 *        (not supported) to this node.
 * \endif
 */
const SuiteDescriptor* find_suite(SuiteId id);

/**
 * \if RUSSIAN
 * \brief Список наборов, поддерживаемых сборкой, по убыванию приоритета
 *        (в hs_init). Сейчас — только GOST-512-V1.
 * \else
 * \brief The list of suites supported by the build, in decreasing priority
 *        order (for hs_init). Currently — GOST-512-V1 only.
 * \endif
 */
std::vector<SuiteId> supported_suites();

} // namespace p33r0x::protocol

#endif // P33R0X_CORE_PROTOCOL_SUITE_H