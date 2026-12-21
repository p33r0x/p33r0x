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
 * \brief Сервис имён (username service, PLAN §4.3): человекочитаемое имя ->
 *        аккаунт, без центрального реестра.
 *
 * Пир публикует в DHT **запись имени**: ключ = `name_record_key(name)` =
 * Стрибог-256 от домен-тега "p33r0x/username/v1" || name, значение =
 * {name, registered_at}, pub = публичный ключ аккаунта (IKpub), подпись —
 * закрытым ключом аккаунта по key||pub||value (Record подписывает сам). pub —
 * корень: из него выводятся и node_id, и отпечаток, поэтому запись имени
 * привязана к аккаунту (а не к устройству) и совместима с будущим
 * мультиустройством (§4.2-дескриптор аккаунта -> устройства добавится
 * аддитивно, запись имени не меняется).
 *
 * Разрешение: `resolve_name` ищет запись по имени, проверяет подпись по pub,
 * срок жизни и что имя в значении совпадает с запрошенным, и возвращает pub
 * аккаунта (дальше вызывающий выводит node_id и разрешает onion-дескриптор).
 *
 * Конфликты (PLAN §4.3): first-come-first-served + TTL (владелец обновляет
 * запись до истечения; стор DHT разрешает перезапись ключа только тем же pub —
 * угон имени без ключа невозможен). Squatting (занять чужое имя раньше
 * владельца) приемлем в v1; anti-squatting (PoW/whitelist) — фаза 4.
 * \else
 * \file
 * \brief The name service (username service, PLAN sec. 4.3): a human-readable
 *        name -> account, without a central registry.
 *
 * A peer publishes a **name record** in the DHT: key = `name_record_key(name)`
 * = Streebog-256 over the domain tag "p33r0x/username/v1" || name, value =
 * {name, registered_at}, pub = the account's public key (IKpub), the signature
 * by the account's private key over key||pub||value (the Record signs itself).
 * pub is the root: node_id and the fingerprint both derive from it, so the name
 * record is bound to the account (not a device) and is multi-device-compatible
 * (the future sec. 4.2 account -> devices descriptor is added additively; the
 * name record does not change).
 *
 * Resolution: `resolve_name` looks the record up by name, checks the signature
 * under pub, the expiry and that the value's name matches the requested one, and
 * returns the account's pub (the caller then derives node_id and resolves the
 * onion descriptor).
 *
 * Conflicts (PLAN sec. 4.3): first-come-first-served + TTL (the owner refreshes
 * the record before expiry; the DHT store allows overwriting a key only with the
 * same pub — a name cannot be stolen without the key). Squatting (taking a name
 * before its owner) is acceptable in v1; anti-squatting (PoW/whitelist) is
 * phase 4.
 * \endif
 */
#ifndef P33R0X_CORE_IDENTITY_NAME_SERVICE_H
#define P33R0X_CORE_IDENTITY_NAME_SERVICE_H

#include "crypto/gost.h"
#include "dht/dht_node.h"
#include "dht/node_id.h"
#include "dht/record.h"

#include <cstdint>
#include <optional>
#include <string_view>

namespace p33r0x::identity
{

/**
 * \if RUSSIAN
 * \brief Границы длины имени (символов): 3..32 (PLAN §4.3).
 * \else
 * \brief The name length bounds (characters): 3..32 (PLAN sec. 4.3).
 * \endif
 */
inline constexpr std::size_t kUsernameMinLen = 3;
/** \if RUSSIAN \brief Максимальная длина имени. \else \brief The maximum name length. \endif */
inline constexpr std::size_t kUsernameMaxLen = 32;

/**
 * \if RUSSIAN
 * \brief TTL записи имени по умолчанию: 7 дней (имя стабильно; владелец
 *        обновляет запись до истечения).
 * \else
 * \brief The default name-record TTL: 7 days (a name is stable; the owner
 *        refreshes the record before expiry).
 * \endif
 */
inline constexpr uint64_t kNameRecordTtlMs = 604'800'000;

/**
 * \if RUSSIAN
 * \brief Корректно ли имя: 3..32 символа из URL-безопасного набора
 *        [A-Za-z0-9_.-] (PLAN §4.3). Регистр значим (имя хешируется как есть).
 * \else
 * \brief Whether the name is valid: 3..32 characters from the URL-safe set
 *        [A-Za-z0-9_.-] (PLAN sec. 4.3). Case matters (the name is hashed as
 *        is).
 * \endif
 */
bool valid_username(std::string_view name);

/**
 * \if RUSSIAN
 * \brief Ключ записи имени: Стрибог-256 от "p33r0x/username/v1" || name.
 *        Домен-тег разделяет пространства ключей (как "p33r0x/nodeid/v1").
 * \else
 * \brief The name-record key: Streebog-256 over "p33r0x/username/v1" || name.
 *        The domain tag separates key spaces (as "p33r0x/nodeid/v1").
 * \endif
 */
dht::NodeId name_record_key(std::string_view name);

/**
 * \if RUSSIAN
 * \brief Собрать и подписать запись имени аккаунта.
 *
 * key = name_record_key(name), pub = публичный ключ owner (аккаунта),
 * значение = {name, registered_at=now_ms}, expires_at = now_ms + ttl_ms, sig —
 * подпись owner по key||pub||value. Бросает CryptoError, если owner без
 * закрытого ключа; std::invalid_argument, если имя некорректно
 * (см. valid_username).
 * \else
 * \brief Build and sign an account's name record.
 *
 * key = name_record_key(name), pub = the owner's (account's) public key, value
 * = {name, registered_at=now_ms}, expires_at = now_ms + ttl_ms, sig — the
 * owner's signature over key||pub||value. Throws CryptoError if owner has no
 * private key; std::invalid_argument if the name is invalid (see
 * valid_username).
 * \endif
 */
dht::Record make_name_record(const crypto::KeyPair& owner,
                             std::string_view       name,
                             uint64_t               now_ms,
                             uint64_t               ttl_ms = kNameRecordTtlMs);

/**
 * \if RUSSIAN
 * \brief Разрешить имя в публичный ключ аккаунта.
 *
 * Итеративный lookup по name_record_key(name), затем проверка: подпись записи
 * по её pub, срок жизни и что имя в значении совпадает с запрошенным.
 * Возвращает public-only KeyPair аккаунта (вызывающий выводит из него node_id и
 * разрешает onion-дескриптор). std::nullopt: не найдено / истекло / подпись не
 * сходится / имя в значении не совпадает / pub не разбирается. Бросает NetError
 * при ошибке транспорта DHT.
 * \else
 * \brief Resolve a name to the account's public key.
 *
 * An iterative lookup by name_record_key(name), then checks: the record's
 * signature under its pub, the expiry and that the value's name matches the
 * requested one. Returns the account's public-only KeyPair (the caller derives
 * node_id from it and resolves the onion descriptor). std::nullopt: not found /
 * expired / the signature does not verify / the value's name does not match /
 * the pub does not parse. Throws NetError on a DHT transport error.
 * \endif
 */
std::optional<crypto::KeyPair> resolve_name(dht::DhtNode& node, std::string_view name, uint64_t now_ms);

} // namespace p33r0x::identity

#endif // P33R0X_CORE_IDENTITY_NAME_SERVICE_H