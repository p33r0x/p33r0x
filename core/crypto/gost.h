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
 * \brief Обёртка над ГОСТ-провайдером (gostprov / gost-engine).
 *
 * Все примитивы: ГОСТ Р 34.10-2012 (512 бит, параметроет A), Стрибог-256/512,
 * Кузнечик-CTR, ВКО-подобная выработка секрета (ECDHE X-координата).
 *
 * ВАЖНЫЕ ОСОБЕННОСТИ ПРОВАЙДЕРА (проверено в Фазе 0, см. docs/PHASE0.ru.md):
 *  - property-запрос "provider=gostprov" НЕ работает — используем pq=NULL
 *    (имена gost-алгоритмов уникальны);
 *  - хеши fetch-ятся каноническими именами md_gost12_512 / md_gost12_256
 *    (алиасы streebog* EVP_MD_fetch не резолвит);
 *  - провайдер default должен быть загружен (keygen тянет CTR-DRBG оттуда);
 *  - генерация ключей требует явного параметроета ("A");
 *  - провайдерский ECDHE отдаёт сырую X-координату (64 байта для 512 бит),
 *    полный ВКО (Р 50.1.113) через API не экспортируется — поверх секрета
 *    применяется наш KDF, привязанный к транскрипту (см. kdf()).
 *
 * Публичный ключ на wire: raw x||y, 128 байт (X_le||Y_le), little-endian —
 * то, что отдаёт OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY.
 * \else
 * \file
 * \brief Wrapper around the GOST provider (gostprov / gost-engine).
 *
 * All primitives: GOST R 34.10-2012 (512-bit, paramset A), Streebog-256/512,
 * Kuznechik-CTR, VKO-like secret derivation (ECDHE X-coordinate).
 *
 * IMPORTANT PROVIDER QUIRKS (verified in Phase 0, see docs/PHASE0.en.md):
 *  - the "provider=gostprov" property query does NOT work — we use pq=NULL
 *    (GOST algorithm names are unique);
 *  - hashes are fetched by canonical names md_gost12_512 / md_gost12_256
 *    (streebog* aliases are not resolved by EVP_MD_fetch);
 *  - the default provider must be loaded (keygen pulls CTR-DRBG from it);
 *  - key generation requires an explicit paramset ("A");
 *  - the provider ECDHE returns the raw X-coordinate (64 bytes for 512 bits),
 *    the full VKO (P 50.1.113) is not exported via the API — our KDF bound to
 *    the transcript is applied on top of the secret (see kdf()).
 *
 * Public key on the wire: raw x||y, 128 bytes (X_le||Y_le), little-endian —
 * what OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY returns.
 * \endif
 */
#ifndef P33R0X_CORE_CRYPTO_GOST_H
#define P33R0X_CORE_CRYPTO_GOST_H

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

struct evp_pkey_st;

namespace p33r0x::crypto
{

/**
 * \if RUSSIAN
 * \brief Ошибка криптооперации.
 *
 * Наследует std::runtime_error; содержит текст OpenSSL-ошибки, где уместно.
 * \else
 * \brief A cryptographic operation error.
 *
 * Derives from std::runtime_error; carries the OpenSSL error text where
 * applicable.
 * \endif
 */
class CryptoError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

/**
 * \if RUSSIAN
 * \brief ID криптографического набора GOST-512-V1 (текущий, v1).
 *
 * Числовое значение определено здесь, а не в protocol/suite.h, потому что
 * вывод отпечатка (KeyPair::fingerprint) привязан к набору (VERSIONING.ru.md
 * §6.1), а crypto не может зависеть от слоя protocol. Реестр наборов —
 * protocol::kSuiteGost512V1 (псевдоним) и docs/VERSIONING.ru.md §3.
 * \else
 * \brief The GOST-512-V1 crypto-suite ID (the current one, v1).
 *
 * The numeric value is defined here, not in protocol/suite.h, because the
 * fingerprint derivation (KeyPair::fingerprint) is bound to the suite
 * (VERSIONING.en.md §6.1) and crypto cannot depend on the protocol layer.
 * The suite registry is protocol::kSuiteGost512V1 (an alias) and
 * docs/VERSIONING.en.md §3.
 * \endif
 */
inline constexpr uint16_t kSuiteGost512V1 = 0x0001;

/**
 * \if RUSSIAN
 * \brief Загрузка провайдеров (default + gostprov).
 *
 * Идемпотентно и потокобезопасно: повторные вызовы ничего не делают.
 * Бросает CryptoError, если gostprov недоступен. Вызывается автоматически
 * из остальных функций при необходимости.
 * \else
 * \brief Loads the providers (default + gostprov).
 *
 * Idempotent and thread-safe: repeated calls do nothing. Throws CryptoError
 * if gostprov is unavailable. Called automatically by the other functions
 * when needed.
 * \endif
 */
void init();

/**
 * \if RUSSIAN
 * \brief Стрибог-512: хеш произвольной длины, 64 байта на выходе.
 * \else
 * \brief Streebog-512: hash of arbitrary length, 64 bytes output.
 * \endif
 */
std::vector<uint8_t> streebog512(std::span<const uint8_t> data);

/**
 * \if RUSSIAN
 * \brief Стрибог-256: хеш произвольной длины, 32 байта на выходе.
 * \else
 * \brief Streebog-256: hash of arbitrary length, 32 bytes output.
 * \endif
 */
std::vector<uint8_t> streebog256(std::span<const uint8_t> data);

/**
 * \if RUSSIAN
 * \brief HMAC-Streebog-512 (блок 64 байта), вывод 64 байта.
 * \else
 * \brief HMAC-Streebog-512 (64-byte block), 64-byte output.
 * \endif
 */
std::vector<uint8_t> hmac_streebog512(std::span<const uint8_t> key, std::span<const uint8_t> data);

/**
 * \if RUSSIAN
 * \brief KDF вида HKDF (RFC 5869) поверх HMAC-Streebog-512.
 *
 * Формулы: PRK = HMAC(salt, ikm); T(i) = HMAC(PRK, T(i-1) || info || i).
 * Используется для выработки K_enc/K_mac из ECDHE-секрета + транскрипта.
 * \else
 * \brief HKDF-style KDF (RFC 5869) over HMAC-Streebog-512.
 *
 * Formulas: PRK = HMAC(salt, ikm); T(i) = HMAC(PRK, T(i-1) || info || i).
 * Used to derive K_enc/K_mac from the ECDH secret + transcript.
 * \endif
 */
std::vector<uint8_t> kdf(std::span<const uint8_t> ikm,
                         std::span<const uint8_t> salt,
                         std::span<const uint8_t> info,
                         size_t                   outlen);

/**
 * \if RUSSIAN
 * \brief PBKDF2 (RFC 8018) с PRF = HMAC-Streebog-512.
 *
 * Для обёртки контейнеров ключей паролем. iterations хранится в контейнере
 * (может расти со временем).
 * \else
 * \brief PBKDF2 (RFC 8018) with PRF = HMAC-Streebog-512.
 *
 * Used to wrap key containers with a password. The iteration count is stored
 * in the container (it may grow over time).
 * \endif
 */
std::vector<uint8_t> pbkdf2_streebog(std::string_view         password,
                                     std::span<const uint8_t> salt,
                                     uint32_t                 iterations,
                                     size_t                   outlen);

/**
 * \if RUSSIAN
 * \brief Криптостойкие случайные байты (DRBG OpenSSL; НЕ std::rand).
 * \else
 * \brief Cryptographically secure random bytes (OpenSSL DRBG; NOT std::rand).
 * \endif
 */
std::vector<uint8_t> random_bytes(size_t n);

/**
 * \if RUSSIAN
 * \brief Безопасное затирание памяти (OPENSSL_cleanse — компилятор не может
 *        оптимизировать запись). Для секретов (пароли, ключи, PEM, производные
 *        материалы) после использования (аудит L7).
 *
 * Ограничение: закрытые ключи внутри EVP_PKEY управляет OpenSSL — их
 * затирание при освобождении зависит от провайдера и не гарантируется API.
 * \else
 * \brief Secure memory wipe (OPENSSL_cleanse — the compiler cannot optimize
 *        the writes away). For secrets (passwords, keys, PEM, derived
 *        material) after use (audit L7).
 *
 * Limitation: private-key material inside an EVP_PKEY is managed by OpenSSL;
 * its zeroization on release depends on the provider and is not guaranteed
 * by the API.
 * \endif
 */
void secure_zeroize(void* data, size_t len);

/**
 * \if RUSSIAN
 * \brief То же secure_zeroize для std::string (аудит L7).
 * \else
 * \brief The same secure_zeroize for std::string (audit L7).
 * \endif
 */
void secure_zeroize(std::string& s);

/**
 * \if RUSSIAN
 * \brief То же secure_zeroize для std::vector<uint8_t> (аудит L7).
 * \else
 * \brief The same secure_zeroize for std::vector<uint8_t> (audit L7).
 * \endif
 */
void secure_zeroize(std::vector<uint8_t>& v);

/**
 * \if RUSSIAN
 * \brief Пара ключей ГОСТ Р 34.10-2012 (512 бит, параметроет A).
 *
 * Move-only (владеет EVP_PKEY). Копирование запрещено — используйте
 * std::move или public_from_raw() для создания public-only копии.
 * \else
 * \brief A GOST R 34.10-2012 key pair (512-bit, paramset A).
 *
 * Move-only (owns the EVP_PKEY). Copying is disabled — use std::move or
 * public_from_raw() to create a public-only copy.
 * \endif
 */
class KeyPair
{
public:
    /**
     * \if RUSSIAN
     * \brief Пустая пара (без ключа). handle() == nullptr.
     * \else
     * \brief An empty pair (no key). handle() == nullptr.
     * \endif
     */
    KeyPair();

    /**
     * \if RUSSIAN
     * \brief Освобождает EVP_PKEY.
     * \else
     * \brief Releases the EVP_PKEY.
     * \endif
     */
    ~KeyPair();

    /**
     * \if RUSSIAN
     * \brief Перемещение. other становится пустой парой.
     * \else
     * \brief Move. The source becomes an empty pair.
     * \endif
     */
    KeyPair(KeyPair&& other) noexcept;

    /**
     * \if RUSSIAN
     * \brief Перемещающее присваивание. other становится пустой парой.
     * \else
     * \brief Move assignment. The source becomes an empty pair.
     * \endif
     */
    KeyPair& operator=(KeyPair&& other) noexcept;

    /** \if RUSSIAN \brief Копирование запрещено (владеет EVP_PKEY); используйте std::move или public_from_raw(). \else \brief Copying is disabled (owns the EVP_PKEY); use std::move or public_from_raw(). \endif */
    KeyPair(const KeyPair&) = delete;
    /** \if RUSSIAN \brief Копирование запрещено; используйте std::move или public_from_raw(). \else \brief Copying is disabled; use std::move or public_from_raw(). \endif */
    KeyPair& operator=(const KeyPair&) = delete;

    /**
     * \if RUSSIAN
     * \brief Генерация новой пары (34.10-2012, параметроет A).
     * \else
     * \brief Generates a new key pair (34.10-2012, paramset A).
     * \endif
     */
    static KeyPair generate();

    /**
     * \if RUSSIAN
     * \brief Импорт закрытого ключа из PEM (PKCS#8).
     * \else
     * \brief Imports a private key from PEM (PKCS#8).
     * \endif
     */
    static KeyPair from_priv_pem(std::string_view pem);

    /**
     * \if RUSSIAN
     * \brief Импорт ПУБЛИЧНОГО ключа из raw x||y (128 байт) — для ECDH/verify.
     *
     * Строит SPKI DER вручную (формат провайдера: параметры параметроета
     * + digest, ключ обёрнут в OCTET STRING внутри BIT STRING).
     * \else
     * \brief Imports a PUBLIC key from raw x||y (128 bytes) — for ECDH/verify.
     *
     * Builds the SPKI DER manually (provider format: paramset parameters
     * + digest, the key wrapped in an OCTET STRING inside a BIT STRING).
     * \endif
     */
    static KeyPair public_from_raw(std::span<const uint8_t> xy);

    /**
     * \if RUSSIAN
     * \brief Экспорт закрытого ключа в PEM (PKCS#8).
     * \else
     * \brief Exports the private key as PEM (PKCS#8).
     * \endif
     */
    std::string to_priv_pem() const;

    /**
     * \if RUSSIAN
     * \brief Raw x||y (128 байт, X_le||Y_le) — wire-формат публичного ключа.
     * \else
     * \brief Raw x||y (128 bytes, X_le||Y_le) — the public key wire format.
     * \endif
     */
    std::vector<uint8_t> pub_raw() const;

    /**
     * \if RUSSIAN
     * \brief Отпечаток: 32 байта = Стрибог-512(suite_id_le || pub_raw)[0:32].
     *
     * Отпечаток привязан к криптографическому набору (VERSIONING.ru.md §6.1): отпечатки
     * разных наборов различимы и не коллизируют. По умолчанию — набор v1
     * (GOST-512); вызывающий для ключа другого набора обязан передать его ID
     * явно. Display-формат (format_fingerprint) не меняется.
     * \else
     * \brief Fingerprint: 32 bytes = Streebog-512(suite_id_le || pub_raw)[0:32].
     *
     * The fingerprint is bound to the crypto suite (VERSIONING.en.md §6.1):
     * fingerprints of different suites are distinguishable and do not
     * collide. The default is the v1 suite (GOST-512); a caller handling a
     * key of another suite must pass its ID explicitly. The display format
     * (format_fingerprint) is unchanged.
     * \endif
     */
    std::vector<uint8_t> fingerprint(uint16_t suite_id = kSuiteGost512V1) const;

    /**
     * \if RUSSIAN
     * \brief Подпись (34.10-2012 + Стрибог-512), 128 байт.
     *
     * Требует закрытый ключ.
     * \else
     * \brief Signature (34.10-2012 + Streebog-512), 128 bytes.
     *
     * Requires the private key.
     * \endif
     */
    std::vector<uint8_t> sign(std::span<const uint8_t> data) const;

    /**
     * \if RUSSIAN
     * \brief Проверка подписи. Работает и с public-only ключом.
     * \else
     * \brief Verifies a signature. Works with a public-only key too.
     * \endif
     */
    bool verify(std::span<const uint8_t> data, std::span<const uint8_t> sig) const;

    /**
     * \if RUSSIAN
     * \brief Выработка секрета (ECDHE): X-координата общей точки, 64 байта.
     *
     * Требует закрытый ключ у this; peer — публичный (или полная пара).
     * \else
     * \brief Secret derivation (ECDH): the X-coordinate of the shared point,
     * 64 bytes.
     *
     * Requires the private key on this; the peer may be public-only
     * (or a full pair).
     * \endif
     */
    std::vector<uint8_t> ecdh(const KeyPair& peer) const;

    /**
     * \if RUSSIAN
     * \brief Сырой EVP_PKEY (владелец не освобождает; может быть nullptr).
     * \else
     * \brief The raw EVP_PKEY (ownership is not transferred; may be nullptr).
     * \endif
     */
    evp_pkey_st* handle() const { return pkey_; }

    /**
     * \if RUSSIAN
     * \brief Есть ли закрытый ключ (public_from_raw -> false).
     * \else
     * \brief Whether a private key is present (public_from_raw -> false).
     * \endif
     */
    bool has_private() const;

private:
    /**
     * \if RUSSIAN
     * \brief Обёртка вокруг готового EVP_PKEY (принимает владение).
     * \else
     * \brief Wraps an existing EVP_PKEY (takes ownership).
     * \endif
     */
    explicit KeyPair(evp_pkey_st* k);

    /**
     * \if RUSSIAN
     * \brief Владеваемый EVP_PKEY (может быть nullptr).
     * \else
     * \brief The owned EVP_PKEY (may be nullptr).
     * \endif
     */
    evp_pkey_st* pkey_ = nullptr;
    /**
     * \if RUSSIAN
     * \brief Есть ли закрытый ключ (public_from_raw -> false).
     * \else
     * \brief Whether a private key is present (public_from_raw -> false).
     * \endif
     */
    bool priv_ = false;
};

/**
 * \if RUSSIAN
 * \brief AEAD-упаковка: Кузнечик-CTR + HMAC-Streebog-512 (Encrypt-then-MAC).
 *
 * Возвращает sealed = ct || tag(32). Nonce 16 байт = IV Кузнечика-CTR.
 * MAC считается по: key_enc || nonce || len(aad,8 LE) || aad ||
 * len(ct,8 LE) || ct. (key_enc привязан в MAC: неверный ключ шифрования
 * => ошибка тега, а не молчаливый мусор на выходе.)
 * \else
 * \brief AEAD seal: Kuznechik-CTR + HMAC-Streebog-512 (Encrypt-then-MAC).
 *
 * Returns sealed = ct || tag(32). The 16-byte nonce is the Kuznechik-CTR IV.
 * The MAC covers: key_enc || nonce || len(aad,8 LE) || aad ||
 * len(ct,8 LE) || ct. (key_enc is bound into the MAC: a wrong encryption
 * key => a tag error instead of silent garbage on output.)
 * \endif
 */
std::vector<uint8_t> aead_seal(std::span<const uint8_t> key_enc, // 32
                               std::span<const uint8_t> key_mac, // 32
                               std::span<const uint8_t> nonce,   // 16
                               std::span<const uint8_t> aad,
                               std::span<const uint8_t> pt);

/**
 * \if RUSSIAN
 * \brief AEAD-распаковка (пара к aead_seal).
 *
 * Бросает CryptoError при несовпадении тега (сравнение константное).
 * \else
 * \brief AEAD open (the pair of aead_seal).
 *
 * Throws CryptoError on a tag mismatch (constant-time comparison).
 * \endif
 */
std::vector<uint8_t> aead_open(std::span<const uint8_t> key_enc,
                               std::span<const uint8_t> key_mac,
                               std::span<const uint8_t> nonce,
                               std::span<const uint8_t> aad,
                               std::span<const uint8_t> sealed);

/**
 * \if RUSSIAN
 * \brief Отображение отпечатка в читаемый текст.
 *
 * Формат: base32 (RFC 4648, нижний регистр, без выравнивания) от
 * fp(32) || Стрибог-256(fp)[0:4], с группировкой по 4 символа через '-'.
 * \else
 * \brief Renders a fingerprint as human-readable text.
 *
 * Format: base32 (RFC 4648, lowercase, no padding) of
 * fp(32) || Streebog-256(fp)[0:4], grouped in 4-character blocks by '-'.
 * \endif
 */
std::string format_fingerprint(std::span<const uint8_t> fp32);

/**
 * \if RUSSIAN
 * \brief Разбор текста отпечатка (пара к format_fingerprint).
 *
 * Принимает с группировкой или без, проверяет контрольную сумму.
 * Возвращает false при ошибке; out32 заполняется только при успехе.
 * \else
 * \brief Parses fingerprint text (the pair of format_fingerprint).
 *
 * Accepts grouped or ungrouped input, verifies the checksum. Returns false
 * on error; out32 is filled only on success.
 * \endif
 */
bool parse_fingerprint(std::string_view text, std::span<uint8_t> out32);

/**
 * \if RUSSIAN
 * \brief base32 без выравнивания (нижний регистр) — для тестов/инструментов.
 * \else
 * \brief Unpadded base32 (lowercase) — for tests/tools.
 * \endif
 */
std::string base32_lower_nopad(std::span<const uint8_t> data);

/**
 * \if RUSSIAN
 * \brief Обратное base32-кодирование (decode). Пустой вектор при ошибке.
 * \else
 * \brief Inverse base32 decode. Returns an empty vector on error.
 * \endif
 */
std::vector<uint8_t> base32_lower_decode(std::string_view text); // empty vector on error

} // namespace p33r0x::crypto

#endif // P33R0X_CORE_CRYPTO_GOST_H