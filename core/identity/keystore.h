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
 * \brief Хранилище ключей: зашифрованный контейнер паролем.
 *
 * Формат зашифрованного контейнера (целые — little-endian):
 * [0..10)   магия "P33R0XKEY" + версия 0x01
 * [10]      kdf_id = 1 (PBKDF2-HMAC-Streebog-512)
 * [11..19)  iterations u64
 * [19..35)  salt[16]
 * [35..51)  nonce[16]
 * [51..)    sealed = Кузнечик-CTR(PEM) || тег HMAC; aad = байты [0..51)
 * K_enc/K_mac = PBKDF2(password, salt, iterations, 64)[0:32]/[32:64].
 * \else
 * \file
 * \brief Key store: a password-encrypted container.
 *
 * Encrypted container format (integers are little-endian):
 * [0..10)   magic "P33R0XKEY" + version 0x01
 * [10]      kdf_id = 1 (PBKDF2-HMAC-Streebog-512)
 * [11..19)  iterations u64
 * [19..35)  salt[16]
 * [35..51)  nonce[16]
 * [51..)    sealed = Kuznechik-CTR(PEM) || HMAC tag; aad = bytes [0..51)
 * K_enc/K_mac = PBKDF2(password, salt, iterations, 64)[0:32]/[32:64].
 * \endif
 */
#ifndef P33R0X_CORE_IDENTITY_KEYSTORE_H
#define P33R0X_CORE_IDENTITY_KEYSTORE_H

#include "crypto/gost.h"
#include "identity/error.h"

#include <cstdint>
#include <string>
#include <string_view>

namespace p33r0x::identity
{

/**
 * \if RUSSIAN
 * \brief Число итераций PBKDF2 по умолчанию.
 *
 * 200k (повышено со 100k, аудит L8): OWASP рекомендует ~600k итераций для
 * PBKDF2-HMAC-SHA256; HMAC-Streebog-512 тяжелее на итерацию в несколько
 * раз (бенчмарк на машине разработки, 2026-12-17: 100k ~ 1.1 с, 200k ~ 2.3 с,
 * 500k ~ 5.8 с), поэтому 200k уже превышают бюджет OWASP для SHA-256 по
 * wall-clock-времени, а задержка разблокировки при старте остаётся
 * приемлемой.
 *
 * Хранится в контейнере — старые контейнеры остаются читаемыми, число можно
 * повышать.
 * \else
 * \brief Default PBKDF2 iteration count.
 *
 * 200k (raised from 100k, audit L8): OWASP recommends ~600k iterations for
 * PBKDF2-HMAC-SHA256; HMAC-Streebog-512 is several times heavier per
 * iteration (dev-machine benchmark, 2026-12-17: 100k ~ 1.1 s, 200k ~ 2.3 s,
 * 500k ~ 5.8 s), so 200k already exceed the OWASP SHA-256 budget in
 * wall-clock time while keeping the startup unlock latency acceptable.
 *
 * Stored in the container — old containers stay readable and the count can
 * be raised later.
 * \endif
 */
inline constexpr uint32_t kDefaultKdfIterations = 200'000;

/**
 * \if RUSSIAN
 * \brief Сохранить закрытый ключ в файл, зашифрованный паролем.
 *
 * Файл получается с правами 0600 (где файловая система это поддерживает).
 * \else
 * \brief Save the private key to a file, encrypted with a password.
 *
 * The file gets 0600 permissions where the filesystem supports them.
 * \endif
 */
void save_key_encrypted(const std::string&     path,
                        const crypto::KeyPair& kp,
                        std::string_view       password,
                        uint32_t               iterations = kDefaultKdfIterations);

/**
 * \if RUSSIAN
 * \brief Сохранить открытым PEM (только для разработки/тестов — без защиты).
 * \else
 * \brief Save as plaintext PEM (development/tests only — no protection).
 * \endif
 */
void save_key_plaintext(const std::string& path, const crypto::KeyPair& kp);

/**
 * \if RUSSIAN
 * \brief Загрузить ключ с автоопределением формата.
 *
 * Зашифрованный контейнер (нужен пароль) или открытый PEM.
 * Бросает crypto::CryptoError (неверный пароль / повреждение / не-ключ)
 * или IdentityError (ошибка ввода-вывода/формата).
 * \else
 * \brief Load a key with automatic format detection.
 *
 * An encrypted container (password required) or plaintext PEM.
 * Throws crypto::CryptoError (wrong password / corruption / not a key) or
 * IdentityError (I/O or format error).
 * \endif
 */
crypto::KeyPair load_key(const std::string& path, std::string_view password);

/**
 * \if RUSSIAN
 * \brief Проверка, является ли файл зашифрованным контейнером (магия + версия
 *        в первых байтах); открытый PEM не подходит. Ошибку ввода-вывода
 *        трактует как «не зашифрован» (false). Нужно демонам, которым нужен
 *        пароль до загрузки (интерактивного запроса у них нет).
 * \else
 * \brief Whether the file is an encrypted container (magic + version in the
 *        leading bytes); a plaintext PEM does not match. An I/O error is
 *        treated as "not encrypted" (false). Needed by daemons that must know
 *        whether a password is required before loading (they have no
 *        interactive prompt).
 * \endif
 */
bool is_encrypted_container(const std::string& path);

} // namespace p33r0x::identity

#endif // P33R0X_CORE_IDENTITY_KEYSTORE_H