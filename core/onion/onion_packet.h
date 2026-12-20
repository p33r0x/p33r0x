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
 * \brief Framing onion-пакета: wire-раскладка слоя, peel (реле) и wrap_layer
 *        (строитель). Слой на проводе:
 * `hdr(eph_pub||ver||hop||block_len||nonce) || ct || tag`, где
 * `block = relay_data || inner || padding`, relay_data — wire-формат Endpoint
 * (next-hop). Аутентификация/шифрование — примитивы onion_crypto (шаг 2).
 * Детали формата и решения — ONION.md §5/§6/§7.
 * \else
 * \file
 * \brief Onion packet framing: the layer wire layout, peel (relay) and
 *        wrap_layer (builder). A layer on the wire is
 * `hdr(eph_pub||ver||hop||block_len||nonce) || ct || tag`, where
 * `block = relay_data || inner || padding` and relay_data is the Endpoint wire
 * format (the next hop). Authentication/encryption — the onion_crypto
 * primitives (step 2). Format details and decisions — ONION.md §5/§6/§7.
 * \endif
 */
#ifndef P33R0X_CORE_ONION_ONION_PACKET_H
#define P33R0X_CORE_ONION_ONION_PACKET_H

#include "crypto/gost.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "onion/onion_crypto.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace p33r0x::onion
{

/**
 * \if RUSSIAN
 * \brief Фиксированная протокольная соль вывода ключей слоя (32 байта,
 *        Стрибог-256 от домен-строки).
 *
 * Решения шага 3 (вариант A): stateless-реле видят только свой заголовок,
 * поэтому per-chain/per-session соль обязана была бы лежать в заголовке — и
 * стала бы маркером сессии (корреляция пакетов, утечка traffic-analysis).
 * Домен-разделение здесь обеспечивает свежий per-packet eph_pub (в info) +
 * высокоэнтропийный секрет ecdh, поэтому публичная фиксированная соль
 * безопасна и не светит идентичность сессии.
 * \else
 * \brief The fixed protocol salt for layer key derivation (32 bytes,
 *        Streebog-256 of a domain string).
 *
 * Step-3 decision (option A): stateless relays see only their own header, so
 * a per-chain/per-session salt would have to live in the header — and become
 * a session marker (packet correlation, a traffic-analysis leak). Domain
 * separation here is provided by the fresh per-packet eph_pub (in info) + the
 * high-entropy ecdh secret, so a public fixed salt is safe and leaks no
 * session identity.
 * \endif
 */
const std::vector<uint8_t>& circuit_salt();

/**
 * \if RUSSIAN
 * \brief Реле: снять внешний слой onion-пакета (ONION.md §5/§9).
 *
 * Парсит заголовок, выводит ключи слоя из (my_priv, eph_pub из заголовка),
 * открывает ct (open_layer), unshuffle'ит, читает relay_data (next-hop
 * Endpoint) и отдаёт inner, добитый padding'ом до фикс-размера kPacketSize
 * (re-pad — иначе размер падал бы вдоль цепочки).
 *
 * Возвращает false, если пакет не для этого реле (AEAD не открылся — чужой
 * ключ / подмена / повреждение) или формат битый: вызывающий дропает молча
 * (без ответа — не отвечаем на мусор, §9). Бросаний наружу не делает.
 * \else
 * \brief Relay: peel the outer layer of an onion packet (ONION.md §5/§9).
 *
 * Parses the header, derives the layer keys from (my_priv, the header's
 * eph_pub), opens the ct (open_layer), unshuffles, reads relay_data (the
 * next-hop Endpoint) and returns the inner padded up to the fixed kPacketSize
 * (the re-pad — otherwise the size would shrink along the chain).
 *
 * Returns false when the packet is not for this relay (the AEAD does not open
 * — a wrong key / tampering / corruption) or the format is malformed: the
 * caller drops it silently (no answer — never answer garbage, §9). Does not
 * throw outward.
 * \endif
 */
bool peel(const crypto::KeyPair&   my_priv,
          const dht::NodeId&       my_node_id,
          std::span<const uint8_t> packet,
          dht::Endpoint&           next_hop,
          std::vector<uint8_t>&    inner_1232);

/**
 * \if RUSSIAN
 * \brief Строитель: завёрнуть один onion-слой вокруг `inner` (ONION.md §5/§8).
 *
 * `block = relay_data(next_hop) || inner || padding` (padding — нули до
 * block_len); заголовок `eph_pub || ver || hop_index || block_len || nonce`
 * (свежий eph и nonce на вызов); seal_layer шифрует и shuffle'ит block.
 * Возвращает слой `hdr || ct || tag` (= 148 + block_len + 32 байт).
 *
 * Для пакета из N hop'ов builder вызывает её накопительно (inside-out): самый
 * внутренний слой с block_len = kPacketSize - 148 - 32, внешние — с sizes,
 * в которые влезает inner (шаг 4). Бросает CryptoError, если inner с
 * relay_data не помещаются в block_len.
 * \else
 * \brief Builder: wrap one onion layer around `inner` (ONION.md §5/§8).
 *
 * `block = relay_data(next_hop) || inner || padding` (padding — zeros up to
 * block_len); the header is `eph_pub || ver || hop_index || block_len ||
 * nonce` (a fresh eph and nonce per call); seal_layer encrypts and shuffles
 * the block. Returns the layer `hdr || ct || tag` (= 148 + block_len + 32
 * bytes).
 *
 * For an N-hop packet the builder calls it cumulatively (inside-out): the
 * innermost layer with block_len = kPacketSize - 148 - 32, the outer ones
 * with sizes that fit the inner (step 4). Throws CryptoError if the inner
 * with the relay_data does not fit in block_len.
 * \endif
 */
std::vector<uint8_t> wrap_layer(uint8_t                  hop_index,
                                const crypto::KeyPair&   hop_pub,
                                const dht::NodeId&       hop_node_id,
                                const dht::Endpoint&     next_hop,
                                std::span<const uint8_t> inner,
                                std::size_t              block_len);

} // namespace p33r0x::onion

#endif // P33R0X_CORE_ONION_ONION_PACKET_H