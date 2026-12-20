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
 * \brief Построение onion-цепочки (клиент, шаг 4): накопительная завёртка
 *        фикс-пакета из hop'ов и /24-разнообразный выбор hop'ов.
 *
 * Накопительная завёртка (inside-out под фикс 1232 B) использует wrap_layer
 * из onion_packet (свежий eph + nonce на каждый слой). Выбор hop'ов из
 * списка кандидатов (/24-разнообразие) — здесь; сэмплинг самих реле из DHT
 * — шаг §10/6 (onion-дескрипторы {onion_addr, advertised_ip} ещё не публикуются).
 * \else
 * \file
 * \brief Onion chain construction (client, step 4): the cumulative wrap of a
 *        fixed packet from hops and the /24-diverse hop selection.
 *
 * The cumulative wrap (inside-out under the fixed 1232 B) uses wrap_layer from
 * onion_packet (a fresh eph + nonce per layer). The selection from a candidate
 * list (/24 diversity) is here; sampling the relays themselves from the DHT is
 * the §10/step-6 step (onion descriptors {onion_addr, advertised_ip} are not
 * published yet).
 * \endif
 */
#ifndef P33R0X_CORE_ONION_ONION_CHAIN_H
#define P33R0X_CORE_ONION_ONION_CHAIN_H

#include "crypto/gost.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "onion/onion_packet.h"

#include <cstddef>
#include <span>
#include <string>
#include <vector>

namespace p33r0x::onion
{

/**
 * \if RUSSIAN
 * \brief Описание hop'а цепочки: node_id + публичный ключ + onion-адрес +
 *        advertised_ip (для /24-разнообразия). Значение-тип (копируется).
 * \else
 * \brief A chain hop descriptor: node_id + public key + onion address +
 *        advertised_ip (for /24 diversity). A value type (copied).
 * \endif
 */
struct OnionHop
{
    /** \if RUSSIAN \brief node_id hop'а (= Стрибог-256 от домен-тега || pub). \else \brief The hop's node_id (= Streebog-256 of the domain tag || pub). \endif */
    dht::NodeId node_id;
    /** \if RUSSIAN \brief Публичный ключ hop'а: raw x||y, 128 байт (wire-формат). \else \brief The hop's public key: raw x||y, 128 bytes (wire format). \endif */
    std::vector<uint8_t> pub;
    /** \if RUSSIAN \brief Onion-адрес hop'а (host:port его onion-порта) — next-hop для предыдущего слоя. \else \brief The hop's onion address (host:port of its onion port) — the next hop for the preceding layer. \endif */
    dht::Endpoint onion_addr;
    /** \if RUSSIAN \brief Публичный IP hop'а — для /24-разнообразия выбора. \else \brief The hop's public IP — for /24 diversity of the selection. \endif */
    std::string advertised_ip;
};

/**
 * \if RUSSIAN
 * \brief Собрать фикс onion-пакет (kPacketSize B): накопительная завёртка
 *        `payload` через `hops` (inside-out), последний hop пересылает в
 *        `final_dest` (intro-точку / получателя).
 *
 * Слой hop'а i (0-based) несёт relay_data = адрес hops[i+1] (кроме самого
 * внутреннего — он несёт final_dest); эфемерные ключи — свежие на слой
 * (wrap_layer). Размеры блоков подобраны так, что пакет = ровно kPacketSize
 * (весь запас — padding самого внутреннего слоя). Бросает
 * std::invalid_argument, если hop'ов нет или payload с relay_data не влезают
 * в фикс-размер при этом N (тогда payload нужно дробить — слой сессии, §13).
 * \else
 * \brief Build a fixed onion packet (kPacketSize B): the cumulative wrap of
 *        `payload` through `hops` (inside-out); the last hop forwards to
 *        `final_dest` (the intro point / recipient).
 *
 * Layer i (0-based) carries relay_data = the address of hops[i+1] (except the
 * innermost, which carries final_dest); the ephemeral keys are fresh per layer
 * (wrap_layer). The block sizes are chosen so the packet is exactly
 * kPacketSize (all the slack is the innermost layer's padding). Throws
 * std::invalid_argument if there are no hops or the payload with the
 * relay_data does not fit the fixed size at this N (then the payload must be
 * fragmented — the session layer, §13).
 * \endif
 */
std::vector<uint8_t> build_onion_packet(const std::vector<OnionHop>& hops,
                                        std::span<const uint8_t>     payload,
                                        const dht::Endpoint&         final_dest);

/**
 * \if RUSSIAN
 * \brief Выбрать до `n` hop'ов, разнообразных по /24 advertised_ip, из
 *        `candidates` (детерминированно, сохраняя порядок; жадно — сначала
 *        с различающимся /24, при нехватке добирает остальными). Сэмплинг
 *        кандидатов из DHT — отдельный шаг (§10/6); здесь — выбор из списка.
 * \else
 * \brief Select up to `n` hops, diverse by the /24 of advertised_ip, from
 *        `candidates` (deterministic, order-preserving; greedy — first those
 *        with a distinct /24, then filling up with the rest if short). Sampling
 *        the candidates from the DHT is a separate step (§10/6); this is the
 *        selection from a list.
 * \endif
 */
std::vector<OnionHop> select_onion_hops(const std::vector<OnionHop>& candidates, std::size_t n);

} // namespace p33r0x::onion

#endif // P33R0X_CORE_ONION_ONION_CHAIN_H