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
 * \brief Идентичность пользователя.
 *
 * Ключ идентичности (34.10-2012) + отпечаток (публичный ID в сети);
 * сохранение/загрузка через зашифрованный контейнер keystore.
 * \else
 * \file
 * \brief The user identity.
 *
 * The identity key (34.10-2012) + fingerprint (the public network ID);
 * save/load via the encrypted keystore container.
 * \endif
 */
#ifndef P33R0X_CORE_IDENTITY_IDENTITY_H
#define P33R0X_CORE_IDENTITY_IDENTITY_H

#include "crypto/gost.h"
#include "identity/keystore.h"

#include <string>
#include <vector>

namespace p33r0x::identity
{

/**
 * \if RUSSIAN
 * \brief Идентичность пользователя.
 *
 * Ключ идентичности (34.10-2012) + отпечаток + человекочитаемое
 * представление. Отпечаток — публичный ID в сети (DHT, контакты,
 * сертификаты устройств).
 * \else
 * \brief A user identity.
 *
 * The identity key (34.10-2012) + fingerprint + a human-readable
 * representation. The fingerprint is the public network ID (DHT, contacts,
 * device certificates).
 * \endif
 */
struct Identity
{
    /**
     * \if RUSSIAN
     * \brief Пара ключей идентичности (34.10-2012).
     * \else
     * \brief The identity key pair (34.10-2012).
     * \endif
     */
    crypto::KeyPair key;
    /**
     * \if RUSSIAN
     * \brief Отпечаток: 32 байта = Стрибог-512(pub_raw)[0:32].
     * \else
     * \brief Fingerprint: 32 bytes = Streebog-512(pub_raw)[0:32].
     * \endif
     */
    std::vector<uint8_t> fingerprint;
    /**
     * \if RUSSIAN
     * \brief Человекочитаемое представление отпечатка (format_fingerprint).
     * \else
     * \brief Human-readable fingerprint representation (format_fingerprint).
     * \endif
     */
    std::string display;

    /**
     * \if RUSSIAN
     * \brief Сгенерировать новую идентичность.
     * \else
     * \brief Generate a new identity.
     * \endif
     */
    static Identity create();

    /**
     * \if RUSSIAN
     * \brief Собрать из существующего ключа (например, загруженного из контейнера).
     * \else
     * \brief Build from an existing key (e.g. loaded from a container).
     * \endif
     */
    static Identity from_key(crypto::KeyPair key);
};

/**
 * \if RUSSIAN
 * \brief Сохранить идентичность в контейнер keystore.
 *
 * По умолчанию — зашифрованный паролем; открытым PEM можно через
 * save_key_plaintext + from_key.
 * \else
 * \brief Save the identity to a keystore container.
 *
 * Encrypted with a password by default; plaintext PEM is possible via
 * save_key_plaintext + from_key.
 * \endif
 */
void save_identity(const std::string& path,
                   const Identity&    id,
                   std::string_view   password,
                   uint32_t           iterations = kDefaultKdfIterations);

/**
 * \if RUSSIAN
 * \brief Загрузить идентичность из контейнера (шифрованного или открытого PEM).
 * \else
 * \brief Load the identity from a container (encrypted or plaintext PEM).
 * \endif
 */
Identity load_identity(const std::string& path, std::string_view password);

} // namespace p33r0x::identity

#endif // P33R0X_CORE_IDENTITY_IDENTITY_H