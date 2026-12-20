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
 * \brief Onion-дескриптор: как получатель достижим через onion-цепочку
 *        (ONION.md §10). Получатель публикует его в DHT (подписанная запись,
 *        паттерн addr-записи peer_addr); отправитель находит его по node_id
 *        получателя и строит цепочку до intro-точки.
 *
 * Значение записи — {onion_addr, advertised_ip}; pub — ключ владельца, ttl —
 * её expires_at. Ключ записи — производный (onion_descriptor_key от node_id
 * владельца), а не сам node_id: DHT хранит по одному значению на ключ, и
 * ключ node_id у реле уже занят addr-записью — общий ключ затирал бы её.
 * Подпись и проверка — как у addr-записи (владелец подписывает key||pub||value;
 * потребитель сверяет pub с ключом контакта, что pub даёт ожидаемый node_id
 * и срок жизни).
 * \else
 * \file
 * \brief The onion descriptor: how a recipient is reachable through an onion
 *        chain (ONION.md §10). The recipient publishes it to the DHT (a signed
 *        record, the peer_addr addr-record pattern); the sender finds it by the
 *        recipient's node_id and builds a chain to the intro point.
 *
 * The record value is {onion_addr, advertised_ip}; pub is the owner's key, ttl
 * its expires_at. The record key is derived (onion_descriptor_key of the
 * owner's node_id), not the node_id itself: the DHT stores one value per key
 * and a relay's node_id key is already taken by its addr record — a shared key
 * would overwrite it. Signing and checks follow the addr record (the owner
 * signs key||pub||value; the consumer checks the pub against the contact key,
 * that the pub yields the expected node_id and the expiry).
 * \endif
 */
#ifndef P33R0X_CORE_ONION_ONION_DESCRIPTOR_H
#define P33R0X_CORE_ONION_ONION_DESCRIPTOR_H

#include "crypto/gost.h"
#include "dht/dht_node.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "dht/record.h"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace p33r0x::onion
{

/**
 * \if RUSSIAN
 * \brief Значение onion-дескриптора: адрес intro-точки получателя + его
 *        публичный IP (для /24-разнообразия пути). node_id/pub — key/pub
 *        записи, ttl — её expires_at (см. OnionDescriptor в §10).
 * \else
 * \brief The onion descriptor value: the recipient's intro-point address + its
 *        public IP (for /24 diversity of the path). node_id/pub are the
 *        record's key/pub, ttl its expires_at (see the §10 descriptor).
 * \endif
 */
struct OnionDescriptor
{
    /** \if RUSSIAN \brief Адрес intro-точки получателя (host:port), куда последний hop пересылает inner. \else \brief The recipient's intro-point address (host:port) where the last hop forwards the inner. \endif */
    dht::Endpoint onion_addr;
    /** \if RUSSIAN \brief Публичный IP получателя — для /24-разнообразия пути к intro-точке. \else \brief The recipient's public IP — for /24 diversity of the path to the intro point. \endif */
    std::string advertised_ip;
};

/**
 * \if RUSSIAN
 * \brief TTL записи onion-дескриптора по умолчанию: 1 час (дескриптор стабильнее
 *        наблюдаемого адреса, рефреш реже).
 * \else
 * \brief The default onion-descriptor record TTL: 1 h (a descriptor is more
 *        stable than an observed address, refreshed less often).
 * \endif
 */
inline constexpr uint64_t kOnionDescriptorTtlMs = 3'600'000;

/**
 * \if RUSSIAN
 * \brief Ключ записи onion-дескриптора: Стрибог-256 от домен-тега
 *        "p33r0x/onion/v1" || node_id владельца.
 *
 * Отдельное пространство ключей: DHT хранит по одному значению на ключ
 * (local_store_ — map), а ключ node_id у реле занят его addr-записью —
 * дескриптор под тем же ключом затёр бы её (и наоборот). Потребитель вычисляет
 * ключ по известному node_id владельца; подпись записи связывает key с pub
 * владельца, так что перенести запись на чужой ключ без подписи нельзя.
 * \else
 * \brief The onion-descriptor record key: Streebog-256 over the domain tag
 *        "p33r0x/onion/v1" || the owner's node_id.
 *
 * A separate key namespace: the DHT stores one value per key (local_store_ is
 * a map), and a relay's node_id key is taken by its addr record — a descriptor
 * under the same key would overwrite it (and vice versa). The consumer computes
 * the key from the owner's known node_id; the record's signature binds the key
 * to the owner's pub, so the record cannot be moved under another key without
 * a signature.
 * \endif
 */
dht::NodeId onion_descriptor_key(const dht::NodeId& node_id);

/**
 * \if RUSSIAN
 * \brief Собрать wire-формат значения дескриптора:
 *        host_len(u8) || host || port(u16 LE) || ip_len(u8) || ip.
 *        Ложь, если host или ip длиннее 255 байт (out не меняется).
 * \else
 * \brief Build the wire format of the descriptor value:
 *        host_len(u8) || host || port(u16 LE) || ip_len(u8) || ip.
 *        False if the host or ip is longer than 255 bytes (out unchanged).
 * \endif
 */
bool encode_onion_descriptor(const OnionDescriptor& descriptor, std::vector<uint8_t>& out);

/**
 * \if RUSSIAN
 * \brief Разобрать wire-формат значения дескриптора. Ложь на повреждённых
 *        данных (out не меняется).
 * \else
 * \brief Parse the wire format of the descriptor value. False on malformed data
 *        (out unchanged).
 * \endif
 */
bool decode_onion_descriptor(std::span<const uint8_t> data, OnionDescriptor& out);

/**
 * \if RUSSIAN
 * \brief Результат самодостаточного разрешения дескриптора: публичный ключ,
 *        который несёт запись (его node_id совпадает с ожидаемым), и значение.
 * \else
 * \brief The result of a self-contained descriptor resolution: the public key
 *        the record carries (its node_id matches the expected one) and the
 *        value.
 * \endif
 */
struct ResolvedOnionDescriptor
{
    /** \if RUSSIAN \brief Публичный ключ владельца: raw x||y, 128 байт. \else \brief The owner's public key: raw x||y, 128 bytes. \endif */
    std::vector<uint8_t> pub;
    /** \if RUSSIAN \brief Значение дескриптора. \else \brief The descriptor value. \endif */
    OnionDescriptor descriptor;
};

/**
 * \if RUSSIAN
 * \brief Самодостаточное разрешение onion-дескриптора по node_id узла
 *        (без ключа из книги контактов — так ищутся guard-реле, чей pub
 *        клиенту заранее неизвестен).
 *
 * key = onion_descriptor_key(node_id); проверка: подпись записи по её pub,
 * node_id_from_public_key(record.pub) == node_id и срок жизни. std::nullopt:
 * не найдено / истекло / подпись не сходится / pub не даёт ожидаемый node_id /
 * значение повреждено. Бросает NetError при ошибке транспорта DHT.
 * \else
 * \brief Self-contained onion-descriptor resolution by a node's node_id (no
 *        contact-book key — this is how guard relays are looked up, whose pub
 *        the client does not know in advance).
 *
 * key = onion_descriptor_key(node_id); checks: the record's signature under its
 * own pub, node_id_from_public_key(record.pub) == node_id and the expiry.
 * std::nullopt: not found / expired / the signature does not verify / the pub
 * does not yield the expected node_id / the value is malformed. Throws NetError
 * on a DHT transport error.
 * \endif
 */
std::optional<ResolvedOnionDescriptor> resolve_onion_descriptor(dht::DhtNode&      node,
                                                                const dht::NodeId& node_id,
                                                                uint64_t           now_ms);

/**
 * \if RUSSIAN
 * \brief Собрать и подписать запись onion-дескриптора получателя.
 *
 * key = onion_descriptor_key(node_id_from_public_key(owner)), value = wire-формат `descriptor`,
 * expires_at = now_ms + ttl_ms, sig — подпись владельца по key||pub||value.
 * Бросает CryptoError, если owner без закрытого ключа; std::invalid_argument —
 * если дескриптор не кодируется (host/ip > 255).
 * \else
 * \brief Build and sign a recipient's onion-descriptor record.
 *
 * key = onion_descriptor_key(node_id_from_public_key(owner)), value = the wire
 * format of `descriptor`, expires_at = now_ms + ttl_ms, sig — the owner's
 * signature over key||pub||value. Throws CryptoError if owner has no private key;
 * std::invalid_argument if the descriptor does not encode (host/ip > 255).
 * \endif
 */
dht::Record make_onion_descriptor_record(const crypto::KeyPair& owner,
                                         const OnionDescriptor& descriptor,
                                         uint64_t               now_ms,
                                         uint64_t               ttl_ms = kOnionDescriptorTtlMs);

/**
 * \if RUSSIAN
 * \brief Найти onion-дескриптор получателя: самодостаточное разрешение по его
 *        node_id (resolve_onion_descriptor), затем сверка pub с ключом контакта
 *        (peer_public) — как lookup_peer_addr.
 *
 * std::nullopt: не найдено / истекло / подпись не сходится / pub не совпадает
 * с ключом контакта / значение повреждено. Бросает NetError при ошибке
 * транспорта DHT.
 * \else
 * \brief Look up a recipient's onion descriptor: a self-contained resolution by
 *        its node_id (resolve_onion_descriptor), then the pub compare against
 *        the contact key (peer_public) — as lookup_peer_addr.
 *
 * std::nullopt: not found / expired / the signature does not verify / the pub
 * does not match the contact key / the value is malformed. Throws NetError on a
 * DHT transport error.
 * \endif
 */
std::optional<OnionDescriptor> lookup_onion_descriptor(dht::DhtNode&          node,
                                                       const dht::NodeId&     peer_key,
                                                       const crypto::KeyPair& peer_public,
                                                       uint64_t               now_ms);

} // namespace p33r0x::onion

#endif // P33R0X_CORE_ONION_ONION_DESCRIPTOR_H