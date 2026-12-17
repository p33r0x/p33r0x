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
 * \brief Ротационные сертификаты (cross-signed key rollover).
 *
 * Смена ключа/набора идентичности меняет отпечаток; непрерывность обеспечивается
 * сертификатом, подписанным СТАРЫМ ключом и связывающим старый и новый
 * отпечатки (VERSIONING.ru.md §6.2). Правило принятия: sig_old валидна ключом,
 * которому контакт уже доверяет; цепочка ротаций проверяется по звену.
 * \else
 * \file
 * \brief Rotation certificates (cross-signed key rollover).
 *
 * Changing the identity key/suite changes the fingerprint; continuity is
 * provided by a certificate signed by the OLD key that binds the old and
 * the new fingerprints (VERSIONING.en.md §6.2). Acceptance rule: sig_old is
 * valid under the key the contact already trusts; a rotation chain is
 * verified link by link.
 * \endif
 */
#ifndef P33R0X_CORE_IDENTITY_ROTATION_CERT_H
#define P33R0X_CORE_IDENTITY_ROTATION_CERT_H

#include "crypto/gost.h"

#include <cstdint>
#include <span>
#include <vector>

namespace p33r0x::identity
{

/**
 * \if RUSSIAN
 * \brief Ротационный сертификат: старый ключ заверяет новый.
 *
 * Публикуется в DHT (с TTL) и рассылается контактам/устройствам. Подпись
 * sig_old покрывает каноническое тело; new_fp вычисляется по new_ikpub под
 * new_suite ( VERSIONING.en.md §6.2).
 * \else
 * \brief A rotation certificate: the old key attests the new one.
 *
 * Published to the DHT (with TTL) and sent to contacts/devices. The sig_old
 * signature covers the canonical body; new_fp is computed from new_ikpub
 * under new_suite (VERSIONING.en.md §6.2).
 * \endif
 */
struct RotationCert
{
    /**
     * \if RUSSIAN
     * \brief Версия формата: 1.
     * \else
     * \brief Format version: 1.
     * \endif
     */
    uint8_t ver = 1;
    /**
     * \if RUSSIAN
     * \brief Отпечаток СТАРОГО ключа идентичности: 32 байта.
     * \else
     * \brief The OLD identity key fingerprint: 32 bytes.
     * \endif
     */
    std::vector<uint8_t> old_fp;
    /**
     * \if RUSSIAN
     * \brief Отпечаток НОВОГО ключа: 32 байта (под new_suite).
     * \else
     * \brief The NEW key fingerprint: 32 bytes (under new_suite).
     * \endif
     */
    std::vector<uint8_t> new_fp;
    /**
     * \if RUSSIAN
     * \brief ID криптографического набора НОВОГО ключа (VERSIONING.ru.md §6).
     * \else
     * \brief The crypto-suite ID of the NEW key (VERSIONING.en.md §6).
     * \endif
     */
    uint16_t new_suite = 0;
    /**
     * \if RUSSIAN
     * \brief Публичный ключ НОВОЙ идентичности: 128 байт raw x||y.
     * \else
     * \brief The NEW identity public key: 128 bytes raw x||y.
     * \endif
     */
    std::vector<uint8_t> new_ikpub;
    /**
     * \if RUSSIAN
     * \brief Время выпуска, unix-мс (только для отображения, не авторитетно).
     * \else
     * \brief Issue time, unix-ms (display only, not authoritative).
     * \endif
     */
    uint64_t ts = 0;
    /**
     * \if RUSSIAN
     * \brief Подпись СТАРОГО ключа идентичности по каноническому телу:
     *        128 байт.
     * \else
     * \brief The OLD identity key signature over the canonical body:
     *        128 bytes.
     * \endif
     */
    std::vector<uint8_t> sig_old;

    /**
     * \if RUSSIAN
     * \brief Каноническое подписываемое тело.
     *
     * Формат: ver(1) || old_fp(32) || new_fp(32) || new_suite(2 LE) ||
     * new_ikpub(128) || ts(8 LE) = 203 байта.
     * \else
     * \brief The canonical signable body.
     *
     * Format: ver(1) || old_fp(32) || new_fp(32) || new_suite(2 LE) ||
     * new_ikpub(128) || ts(8 LE) = 203 bytes.
     * \endif
     */
    std::vector<uint8_t> canonical_body() const;
};

/**
 * \if RUSSIAN
 * \brief Создать ротационный сертификат: старый ключ подписывает тело.
 *
 * old_fp = fingerprint(old_identity); new_fp = fingerprint(new_ikpub,
 * new_suite). ts = 0 — подставить текущее время. Бросает CryptoError, если
 * new_ikpub не является корректным публичным ключом.
 * \else
 * \brief Create a rotation certificate: the old key signs the body.
 *
 * old_fp = fingerprint(old_identity); new_fp = fingerprint(new_ikpub,
 * new_suite). ts = 0 means "use the current time". Throws CryptoError if
 * new_ikpub is not a valid public key.
 * \endif
 */
RotationCert create_rotation_cert(const crypto::KeyPair&   old_identity,
                                  std::span<const uint8_t> new_ikpub,
                                  uint16_t                 new_suite,
                                  uint64_t                 ts = 0);

/**
 * \if RUSSIAN
 * \brief Проверка ротационного сертификата.
 *
 * Два условия (VERSIONING.ru.md §6.2): (1) sig_old валидна ключом
 * old_identity_pub по каноническому телу; (2) new_fp ==
 * fingerprint(new_ikpub, new_suite) — сертификат самосогласован. На любом
 * несоответствии возвращает false (не бросает).
 * \else
 * \brief Verify a rotation certificate.
 *
 * Two conditions (VERSIONING.en.md §6.2): (1) sig_old is valid under
 * old_identity_pub over the canonical body; (2) new_fp ==
 * fingerprint(new_ikpub, new_suite) — the certificate is self-consistent.
 * Returns false on any mismatch (does not throw).
 * \endif
 */
bool verify_rotation_cert(const RotationCert& cert, const crypto::KeyPair& old_identity_pub);

/**
 * \if RUSSIAN
 * \brief Сериализация: тело || sig_old — для wire/DHT (фикс. 331 байт).
 * \else
 * \brief Serialization: body || sig_old — for wire/DHT (fixed 331 bytes).
 * \endif
 */
std::vector<uint8_t> serialize_rotation_cert(const RotationCert& cert);

/**
 * \if RUSSIAN
 * \brief Разбор сертификата. На неверных данных возвращает false.
 * \else
 * \brief Parse a certificate. Returns false on invalid data.
 * \endif
 */
bool parse_rotation_cert(std::span<const uint8_t> data, RotationCert& out);

} // namespace p33r0x::identity

#endif // P33R0X_CORE_IDENTITY_ROTATION_CERT_H