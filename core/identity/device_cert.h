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
 * \brief Сертификаты устройств (мульт-устройство).
 *
 * Публичный ключ устройства, заверенный ключом идентичности пользователя
 * (модель Signal/Matrix): каноническое тело, создание, проверка, сериализация.
 * \else
 * \file
 * \brief Device certificates (multi-device).
 *
 * A device public key attested by the user's identity key (the
 * Signal/Matrix model): canonical body, creation, verification,
 * serialization.
 * \endif
 */
#ifndef P33R0X_CORE_IDENTITY_DEVICE_CERT_H
#define P33R0X_CORE_IDENTITY_DEVICE_CERT_H

#include "crypto/gost.h"

#include <cstdint>
#include <span>
#include <vector>

namespace p33r0x::identity
{

/**
 * \if RUSSIAN
 * \brief Сертификат устройства.
 *
 * Публичный ключ устройства, заверенный ключом идентичности пользователя
 * (модель мульт-устройства Signal/Matrix). Подпись покрывает каноническое
 * тело; потерянное устройство отзывается ключом идентичности (отзыв —
 * отдельная сущность протокола, не здесь).
 * \else
 * \brief A device certificate.
 *
 * A device public key attested by the user's identity key (the
 * Signal/Matrix multi-device model). The signature covers the canonical
 * body; a lost device is revoked by the identity key (revocation is a
 * separate protocol entity, not here).
 * \endif
 */
struct DeviceCert
{
    /**
     * \if RUSSIAN
     * \brief Публичный ключ устройства: 128 байт raw x||y.
     * \else
     * \brief The device public key: 128 bytes raw x||y.
     * \endif
     */
    std::vector<uint8_t> device_pub;
    /**
     * \if RUSSIAN
     * \brief Отпечаток идентичности: 32 байта.
     * \else
     * \brief The identity fingerprint: 32 bytes.
     * \endif
     */
    std::vector<uint8_t> identity_fp;
    /**
     * \if RUSSIAN
     * \brief ID криптографического набора, ключом которого подписан сертификат
     *        (VERSIONING.ru.md §5): получатель знает, каким ключом и каким
     *        хешем проверять запись — из suite_id сертификата.
     * \else
     * \brief The crypto-suite ID whose key signed the certificate
     *        (VERSIONING.en.md §5): the recipient knows which key and which
     *        hash to verify the record with — from the certificate's
     *        suite_id.
     * \endif
     */
    uint16_t suite = 0;
    /**
     * \if RUSSIAN
     * \brief Время выпуска, unix-мс (только для отображения, не авторитетно).
     * \else
     * \brief Issue time, unix-ms (display only, not authoritative).
     * \endif
     */
    uint64_t issued_at = 0;
    /**
     * \if RUSSIAN
     * \brief Подпись по каноническому телу: 128 байт.
     * \else
     * \brief Signature over the canonical body: 128 bytes.
     * \endif
     */
    std::vector<uint8_t> sig;

    /**
     * \if RUSSIAN
     * \brief Каноническое подписываемое тело.
     *
     * Формат (версия тела 2, VERSIONING.ru.md §5): ver(1)=2 ||
     * suite_id(2 LE) || device_pub(128) || identity_fp(32) ||
     * issued_at(8 LE). Bump версии тела — демонстрация правила §2.
     * \else
     * \brief The canonical signable body.
     *
     * Format (body version 2, VERSIONING.en.md §5): ver(1)=2 ||
     * suite_id(2 LE) || device_pub(128) || identity_fp(32) ||
     * issued_at(8 LE). The body version bump demonstrates the §2 rule.
     * \endif
     */
    std::vector<uint8_t> canonical_body() const;
};

/**
 * \if RUSSIAN
 * \brief Создать сертификат: ключ идентичности подписывает тело.
 *
 * issued_at = 0 — подставить текущее время. Набор сертификата —
 * crypto::kSuiteGost512V1 (ключом какого набора заверена запись, тот и
 * проверяет; VERSIONING.ru.md §5).
 * \else
 * \brief Create a certificate: the identity key signs the body.
 *
 * issued_at = 0 means "use the current time". The certificate's suite is
 * crypto::kSuiteGost512V1 (the record is verified with the key of the suite
 * that attested it; VERSIONING.en.md §5).
 * \endif
 */
DeviceCert create_device_cert(const crypto::KeyPair& identity,
                              const crypto::KeyPair& device,
                              uint64_t               issued_at = 0);

/**
 * \if RUSSIAN
 * \brief Проверка сертификата устройства.
 *
 * Подпись корректна И identity_fp ==
 * fingerprint(identity_pub, cert.suite) — отпечаток вычисляется хешем и
 * привязкой того набора, который несёт сертификат. На любом несоответствии
 * возвращает false (не бросает).
 * \else
 * \brief Verify a device certificate.
 *
 * The signature is valid AND identity_fp ==
 * fingerprint(identity_pub, cert.suite) — the fingerprint is computed with
 * the hash and the suite binding carried by the certificate. Returns false
 * on any mismatch (does not throw).
 * \endif
 */
bool verify_device_cert(const DeviceCert& cert, const crypto::KeyPair& identity_pub);

/**
 * \if RUSSIAN
 * \brief Сериализация: тело || sig_len(2 LE) || sig — для wire/DHT.
 * \else
 * \brief Serialization: body || sig_len(2 LE) || sig — for wire/DHT.
 * \endif
 */
std::vector<uint8_t> serialize_device_cert(const DeviceCert& cert);

/**
 * \if RUSSIAN
 * \brief Разбор сертификата. На неверных данных возвращает false.
 * \else
 * \brief Parse a certificate. Returns false on invalid data.
 * \endif
 */
bool parse_device_cert(std::span<const uint8_t> data, DeviceCert& out);

} // namespace p33r0x::identity

#endif // P33R0X_CORE_IDENTITY_DEVICE_CERT_H