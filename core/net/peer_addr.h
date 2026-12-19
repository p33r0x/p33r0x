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
 * \brief Публикация и поиск наблюдаемого адреса пира в DHT (PLAN §5.2, шаг A).
 *
 * Узел узнаёт свой внешний адрес (addr-echo, addr_echo.h) и публикует его в
 * DHT: ключ = node_id_from_public_key(открытый ключ), значение =
 * PeerAddrValue, подписано владельцем (Record подписывает key||pub||value и
 * несёт pub владельца — отравление чужим адресом отсекается проверкой
 * подписи потребителем и сверкой pub с ключом контакта).
 * TTL по умолчанию 600 с, рефреш — TTL/2 (решение 2026-12-16). При
 * соединении адрес пира ищется по его NodeId; подпись проверяется открытым
 * ключом из контакта.
 * \else
 * \file
 * \brief Publishing and looking up a peer's observed address in the DHT
 *        (PLAN §5.2, step A).
 *
 * A node learns its external address (addr-echo, addr_echo.h) and publishes
 * DHT: key = node_id_from_public_key(public key), value =
 * PeerAddrValue, signed by the owner (Record signs key||pub||value and carries
 * the owner's pub — poisoning with someone else's address is defeated by the
 * consumer's signature check and the pub-vs-contact-key comparison). The default TTL is 600 s, the
 * refresh is TTL/2 (decision 2026-12-16). When connecting, the peer's address is looked up by its
 * NodeId; the signature is checked against the public key from the contact.
 * \endif
 */
#ifndef P33R0X_CORE_NET_PEER_ADDR_H
#define P33R0X_CORE_NET_PEER_ADDR_H

#include "crypto/gost.h"
#include "dht/dht_node.h"
#include "dht/node_id.h"
#include "dht/record.h"
#include "net/addr_echo.h"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace p33r0x::net
{

/**
 * \if RUSSIAN
 * \brief Значение записи адреса в DHT (wire-формат, 27 байт):
 *        family(1) || addr(16) || port(u16 LE) || ts(u64 LE).
 * \else
 * \brief The address record value in the DHT (wire format, 27 bytes):
 *        family(1) || addr(16) || port(u16 LE) || ts(u64 LE).
 * \endif
 */
struct PeerAddrValue
{
    /**
     * \if RUSSIAN
     * \brief Семейство адреса: 4 (IPv4) или 6 (IPv6).
     * \else
     * \brief The address family: 4 (IPv4) or 6 (IPv6).
     * \endif
     */
    uint8_t family = 0;
    /**
     * \if RUSSIAN
     * \brief Байты адреса (IPv4 — первые 4; IPv6 — все 16).
     * \else
     * \brief The address bytes (IPv4 — the first 4; IPv6 — all 16).
     * \endif
     */
    std::array<uint8_t, 16> addr{};
    /**
     * \if RUSSIAN
     * \brief Порт.
     * \else
     * \brief The port.
     * \endif
     */
    uint16_t port = 0;
    /**
     * \if RUSSIAN
     * \brief Время наблюдения адреса (unix-мс): свежесть для потребителя.
     * \else
     * \brief The time the address was observed (unix ms): freshness for the
     *        consumer.
     * \endif
     */
    uint64_t ts = 0;
};

/**
 * \if RUSSIAN
 * \brief Размер значения адреса: 1 + 16 + 2 + 8 = 27 байт.
 * \else
 * \brief The address value size: 1 + 16 + 2 + 8 = 27 bytes.
 * \endif
 */
inline constexpr std::size_t kPeerAddrValueSize = 27;

/**
 * \if RUSSIAN
 * \brief TTL записи адреса по умолчанию: 600 с (решение 2026-12-16).
 * \else
 * \brief The default address record TTL: 600 s (decision 2026-12-16).
 * \endif
 */
inline constexpr uint64_t kPeerAddrTtlMs = 600'000;

/**
 * \if RUSSIAN
 * \brief Интервал рефреша записи адреса: TTL/2 = 300 с.
 * \else
 * \brief The address record refresh interval: TTL/2 = 300 s.
 * \endif
 */
inline constexpr uint64_t kPeerAddrRefreshMs = 300'000;

/**
 * \if RUSSIAN
 * \brief Собрать wire-формат значения адреса. Ложь при семействе вне {4, 6}
 *        (out не меняется).
 * \else
 * \brief Build the wire format of the address value. False for a family
 *        outside {4, 6} (out unchanged).
 * \endif
 */
bool encode_peer_addr_value(const PeerAddrValue& value, std::vector<uint8_t>& out);

/**
 * \if RUSSIAN
 * \brief Разобрать wire-формат значения адреса. Ложь на повреждённых данных
 *        или семействе вне {4, 6}.
 * \else
 * \brief Parse the wire format of the address value. False on malformed data
 *        or a family outside {4, 6}.
 * \endif
 */
bool decode_peer_addr_value(std::span<const uint8_t> data, PeerAddrValue& out);

/**
 * \if RUSSIAN
 * \brief Текстовая форма хоста значения адреса (inet_ntop); пуста при
 *        разборе.
 * \else
 * \brief The textual host form of the address value (inet_ntop); empty on a
 *        parse failure.
 * \endif
 */
std::string peer_addr_host(const PeerAddrValue& value);

/**
 * \if RUSSIAN
 * \brief Собрать и подписать запись публикации своего адреса.
 *
 * key = node_id_from_public_key(owner), value = PeerAddrValue из
 * `observed` (ts = now_ms), expires_at = now_ms + ttl_ms, sig — подпись
 * владельца по key||value. Бросает CryptoError, если owner без закрытого
 * ключа.
 * \else
 * \brief Build and sign a record publishing one's own address.
 *
 * key = node_id_from_public_key(owner), value = PeerAddrValue from
 * `observed` (ts = now_ms), expires_at = now_ms + ttl_ms, sig — the owner's
 * signature over key||value. Throws CryptoError if owner has no private key.
 * \endif
 */
dht::Record make_addr_record(const crypto::KeyPair& owner,
                             const ObservedAddr&    observed,
                             uint64_t               now_ms,
                             uint64_t               ttl_ms = kPeerAddrTtlMs);

/**
 * \if RUSSIAN
 * \brief Найти опубликованный адрес пира: итеративный lookup по его NodeId,
 *        затем проверка подписи (peer_public — открытый ключ из контакта) и
 *        срока жизни.
 *
 * std::nullopt: не найдено / истекло / подпись не сходится / значение
 * повреждено. Бросает NetError при ошибке транспорта DHT.
 * \else
 * \brief Look up a peer's published address: an iterative lookup by its
 *        NodeId, then an owner-signature check (peer_public — the public key
 *        from the contact) and an expiry check.
 *
 * std::nullopt: not found / expired / the signature does not verify / the
 * value is malformed. Throws NetError on a DHT transport error.
 * \endif
 */
std::optional<PeerAddrValue> lookup_peer_addr(dht::DhtNode&          node,
                                              const dht::NodeId&     peer_key,
                                              const crypto::KeyPair& peer_public,
                                              uint64_t               now_ms);

} // namespace p33r0x::net

#endif // P33R0X_CORE_NET_PEER_ADDR_H