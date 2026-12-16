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
 * \brief 256-битный идентификатор узла DHT (и ключа записи).
 *
 * Вычисляется как Стрибог-256 (PLAN §4.1). Хранится в порядке big-endian
 * (байт 0 — старший), поэтому лексикографическое сравнение байтов равно
 * сравнению 256-битных целых, а расстоянием служит XOR (как в классической
 * Kademlia). Метрики: common_prefix_bits (индекс k-bucket) и xor_distance.
 * \else
 * \file
 * \brief A 256-bit DHT node identifier (and record key).
 *
 * Computed as Streebog-256 (PLAN §4.1). Stored big-endian (byte 0 = most
 * significant), so lexicographic byte comparison equals 256-bit integer
 * comparison, and the distance metric is XOR (as in classic Kademlia).
 * Metrics: common_prefix_bits (the k-bucket index) and xor_distance.
 * \endif
 */
#ifndef P33R0X_CORE_DHT_NODE_ID_H
#define P33R0X_CORE_DHT_NODE_ID_H

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace p33r0x::crypto
{

class KeyPair;

} // namespace p33r0x::crypto

namespace p33r0x::dht
{

/**
 * \if RUSSIAN
 * \brief Идентификатор узла DHT или ключа записи: 256 бит (Стрибог-256).
 *
 * Значение-тип (копируется/перемещается); big-endian байты.
 * \else
 * \brief A DHT node identifier or record key: 256 bits (Streebog-256).
 *
 * A value type (copyable/movable); big-endian bytes.
 * \endif
 */
class NodeId
{
public:
    /**
     * \if RUSSIAN
     * \brief Размер в байтах (256 бит).
     * \else
     * \brief Size in bytes (256 bits).
     * \endif
     */
    static constexpr std::size_t kSize = 32;

    /**
     * \if RUSSIAN
     * \brief Пустой идентификатор (все нули).
     * \else
     * \brief An empty identifier (all zeros).
     * \endif
     */
    NodeId() : data_{} {}

    /**
     * \if RUSSIAN
     * \brief Хеш произвольных данных (Стрибог-256) -> идентификатор.
     *
     * Так получают ID узла из публичного ключа и ключ записи из имени.
     * \else
     * \brief Hash of arbitrary data (Streebog-256) -> an identifier.
     *
     * This is how a node ID is derived from a public key and a record key
     * from a name.
     * \endif
     */
    static NodeId from_data(std::span<const uint8_t> data);

    /**
     * \if RUSSIAN
     * \brief Собрать из ровно 32 байт. Бросает std::invalid_argument иначе.
     * \else
     * \brief Build from exactly 32 bytes. Throws std::invalid_argument otherwise.
     * \endif
     */
    static NodeId from_bytes(std::span<const uint8_t> bytes);

    /**
     * \if RUSSIAN
     * \brief Сырые байты (big-endian).
     * \else
     * \brief Raw bytes (big-endian).
     * \endif
     */
    const std::array<uint8_t, kSize>& bytes() const { return data_; }

    /**
     * \if RUSSIAN
     * \brief Равенство идентификаторов.
     * \else
     * \brief Identifier equality.
     * \endif
     */
    bool operator==(const NodeId& other) const { return data_ == other.data_; }

    /**
     * \if RUSSIAN
     * \brief Отличие идентификаторов.
     * \else
     * \brief Identifier inequality.
     * \endif
     */
    bool operator!=(const NodeId& other) const { return data_ != other.data_; }

    /**
     * \if RUSSIAN
     * \brief Лексикографическое сравнение (big-endian) = сравнение 256-битных
     *        целых; нужно для упорядочивания (set/map, сортировка).
     * \else
     * \brief Lexicographic comparison (big-endian) = 256-bit integer comparison;
     *        needed for ordering (set/map, sorting).
     * \endif
     */
    bool operator<(const NodeId& other) const { return data_ < other.data_; }

    /**
     * \if RUSSIAN
     * \brief Шестнадцатеричное представление (64 символа) — для логов/тестов.
     * \else
     * \brief Hexadecimal representation (64 chars) — for logs/tests.
     * \endif
     */
    std::string to_hex() const;

    /**
     * \if RUSSIAN
     * \brief Разбор hex (64 символа, регистр не важен). Возвращает false
     *        при ошибке; out не меняется.
     * \else
     * \brief Parse hex (64 chars, case-insensitive). Returns false on error;
     *        out is left unchanged.
     * \endif
     */
    static bool from_hex(std::string_view hex, NodeId& out);

private:
    /**
     * \if RUSSIAN
     * \brief Явный конструктор из байтов (используют from_bytes/from_hex).
     * \else
     * \brief Explicit constructor from bytes (used by from_bytes/from_hex).
     * \endif
     */
    explicit NodeId(const std::array<uint8_t, kSize>& data) : data_(data) {}

    /**
     * \if RUSSIAN
     * \brief Байты идентификатора (big-endian).
     * \else
     * \brief The identifier bytes (big-endian).
     * \endif
     */
    std::array<uint8_t, kSize> data_;
};

/**
 * \if RUSSIAN
 * \brief Число ведущих совпадающих бит двух идентификаторов (0..256;
 *        256 — если равны).
 *
 * Это индекс k-bucket для чужого узла относительно локального: узлы,
 * совпадающие с локальным в первых i битах, попадают в bucket i (Kademlia).
 * \else
 * \brief The number of leading common bits of two identifiers (0..256;
 *        256 if equal).
 *
 * This is the k-bucket index for a foreign node relative to the local one:
 * nodes matching the local ID in the first i bits fall into bucket i
 * (Kademlia).
 * \endif
 */
int common_prefix_bits(const NodeId& a, const NodeId& b);

/**
 * \if RUSSIAN
 * \brief XOR-расстояние (32 байта, big-endian) — метрика Kademlia.
 * \else
 * \brief The XOR distance (32 bytes, big-endian) — the Kademlia metric.
 * \endif
 */
std::array<uint8_t, NodeId::kSize> xor_distance(const NodeId& a, const NodeId& b);

/**
 * \if RUSSIAN
 * \brief Является ли `a` ближе к `target`, чем `b` (сравнение XOR-расстояний).
 * \else
 * \brief Is `a` closer to `target` than `b` (XOR-distance comparison).
 * \endif
 */
bool closer_to(const NodeId& a, const NodeId& target, const NodeId& b);

/**
 * \if RUSSIAN
 * \brief Вывести NodeId из открытого ключа идентичности (PLAN §5.2):
 *        Стрибог-256 от доменного префикса "p33r0x/nodeid/v1" || pub_xy.
 *
 * Доменный префикс разделяет пространства ключей: NodeId идентичности не
 * может случайно совпасть с ключом другой записи (например, сервиса имён,
 * который хеширует имя тем же Стрибогом-256). `public_key_xy` — сырой
 * открытый ключ x||y (128 байт, как ikpub в handshake). Бросает
 * std::invalid_argument при неверном размере.
 * \else
 * \brief Derive a NodeId from an identity public key (PLAN §5.2):
 *        Streebog-256 over the domain prefix "p33r0x/nodeid/v1" || pub_xy.
 *
 * The domain prefix separates key spaces: an identity NodeId cannot
 * accidentally collide with another record's key (e.g. a name-service one,
 * which hashes the name with the same Streebog-256). `public_key_xy` is the
 * raw x||y public key (128 bytes, like ikpub in the handshake). Throws
 * std::invalid_argument on a wrong size.
 * \endif
 */
NodeId node_id_from_public_key(std::span<const uint8_t> public_key_xy);

/**
 * \if RUSSIAN
 * \brief То же, что node_id_from_public_key(span), для пары ключей (берёт
 *        pub_raw()).
 * \else
 * \brief Same as node_id_from_public_key(span), for a key pair (takes
 *        pub_raw()).
 * \endif
 */
NodeId node_id_from_public_key(const crypto::KeyPair& key);

} // namespace p33r0x::dht

#endif // P33R0X_CORE_DHT_NODE_ID_H