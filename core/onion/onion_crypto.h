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
 * \brief Крипто-ядро onion-маршрутизации: ключи слоёв, AEAD-обёртка, shuffle.
 *
 * Примитивы над crypto:: (GOST 34.10-2012 / Стрибог / Кузнечик): вывод ключей
 * слоя (ECDHE -> kdf), запечатывание и распаковка слоя (AEAD Кузнечик-CTR +
 * HMAC-Streebog), обратимая ключевая перестановка блока (shuffle). Байтовая
 * раскладка пакета зафиксирована в ONION.md §5/§7 и в тест-векторах.
 * \else
 * \file
 * \brief The onion routing crypto core: layer keys, AEAD wrapping, shuffle.
 *
 * Primitives over crypto:: (GOST 34.10-2012 / Streebog / Kuznechik): per-layer
 * key derivation (ECDHE -> kdf), layer sealing and opening (Kuznechik-CTR +
 * HMAC-Streebog AEAD), an invertible keyed block permutation (shuffle). The
 * packet byte layout is fixed in ONION.md §5/§7 and in the test vectors.
 * \endif
 */
#ifndef P33R0X_CORE_ONION_ONION_CRYPTO_H
#define P33R0X_CORE_ONION_ONION_CRYPTO_H

#include "crypto/gost.h"
#include "dht/node_id.h"
#include "protocol/protocol.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace p33r0x::onion
{

// --- Wire-layout constants (ONION.md §5/§7) ---

/**
 * \if RUSSIAN
 * \brief Фиксированный размер onion-пакета, байт (MTU-safe: IPv6 min link
 *        1280 - 40 IPv6 - 8 UDP = 1232). Пакет 1232 B на всём пути.
 * \else
 * \brief The fixed onion packet size, bytes (MTU-safe: IPv6 min link
 *        1280 - 40 IPv6 - 8 UDP = 1232). The packet is 1232 B along the path.
 * \endif
 */
inline constexpr std::size_t kPacketSize = 1232;

/**
 * \if RUSSIAN
 * \brief Версия слоя onion-пакета (в AAD — версионная привязка заголовка).
 * \else
 * \brief The onion packet layer version (in the AAD — a version binding of
 *        the header).
 * \endif
 */
inline constexpr uint8_t kLayerVersion = 1;

/**
 * \if RUSSIAN
 * \brief Размер открытого заголовка слоя: eph_pub(128) + ver(1) + hop(1)
 *        + block_len(2) + nonce(16) = 148 байт. Он же AAD слоя (аутентифицирует
 *        заголовок). block_len нужен реле, чтобы найти свой ct в repadded-
 *        пакете (первый hop снимает слой во весь пакет, остальные — нет).
 * \else
 * \brief The clear layer header size: eph_pub(128) + ver(1) + hop(1)
 *        + block_len(2) + nonce(16) = 148 bytes. It is also the layer AAD
 *        (authenticates the header). block_len lets a relay find its ct in a
 *        repadded packet (the first hop peels the whole packet, the others
 *        do not).
 * \endif
 */
inline constexpr std::size_t kLayerHeaderSize =
        protocol::kPublicKeySize + 1 + 1 + 2 + protocol::kNonceSize; // 148

/**
 * \if RUSSIAN
 * \brief Размер соли вывода ключей слоя, байт (32). На шаге framing —
 *        фиксированная протокольная соль: stateless-реле видят только свой
 *        заголовок, а домен-разделение обеспечивает свежий per-packet eph_pub
 *        в info (плюс высокоэнтропийный секрет ecdh).
 * \else
 * \brief The layer key-derivation salt size, bytes (32). At the framing step
 *        it is a fixed protocol salt: stateless relays see only their own
 *        header, and domain separation is provided by the fresh per-packet
 *        eph_pub in info (plus the high-entropy ecdh secret).
 * \endif
 */
inline constexpr std::size_t kCircuitSaltSize = 32;

/**
 * \if RUSSIAN
 * \brief Размер ключевого материала слоя: K(32) || MAC(32) || shift(32)
 *        = 96 байт (выводится kdf из ECDHE-секрета).
 * \else
 * \brief The per-layer key material size: K(32) || MAC(32) || shift(32)
 *        = 96 bytes (derived by kdf from the ECDH secret).
 * \endif
 */
inline constexpr std::size_t kLayerKeySize = 96;

/**
 * \if RUSSIAN
 * \brief Ключи одного слоя: K (шифрование AEAD), MAC (аутентификация AEAD),
 *        shift (ключ shuffle). Затираются в деструкторе (паттерн SessionKeys,
 *        аудит L7) — эфемерный материал не должен переживать использование.
 * \else
 * \brief The keys of one layer: K (AEAD encryption), MAC (AEAD authentication),
 *        shift (the shuffle key). Wiped in the destructor (the SessionKeys
 *        pattern, audit L7) — ephemeral material must not outlive use.
 * \endif
 */
struct LayerKeys
{
    /**
     * \if RUSSIAN
     * \brief Деструктор: затирает K, MAC и shift.
     * \else
     * \brief Destructor: wipes K, MAC and shift.
     * \endif
     */
    ~LayerKeys();

    /** \if RUSSIAN \brief Ключ шифрования AEAD (Кузнечик-CTR), 32 байта. \else \brief The AEAD encryption key (Kuznechik-CTR), 32 bytes. \endif */
    std::array<uint8_t, 32> K{};
    /** \if RUSSIAN \brief Ключ аутентификации AEAD (HMAC-Streebog), 32 байта. \else \brief The AEAD authentication key (HMAC-Streebog), 32 bytes. \endif */
    std::array<uint8_t, 32> MAC{};
    /** \if RUSSIAN \brief Ключ перестановки shuffle, 32 байта. \else \brief The shuffle permutation key, 32 bytes. \endif */
    std::array<uint8_t, 32> shift{};
};

/**
 * \if RUSSIAN
 * \brief Вывод ключей слоя i цепочки.
 *
 * `X = ecdh(local_priv, peer_pub)` (64 байта, сырая ECDHE-координата); затем
 * `kdf(ikm=X, salt=circuit_salt, info, 96)`, где
 * `info = "p33r0x onion v1 hop {i} {hop_node_id_hex} {eph_pub_hex}"` — split
 * `K(32) || MAC(32) || shift(32)`.
 *
 * Симметрично ECDH: строитель A слоя к hop'у B вызывает с
 * `local=eph_A_priv, peer=pub_B`; целевой hop B (снимая слой) — с
 * `local=priv_B, peer=eph_A_pub`. Обе стороны дают один X и один info
 * (одинаковые `eph_pub`, `hop_node_id`, `i`) — значит, одни и те же ключи.
 * Бросает CryptoError при неверных размерах eph_pub/circuit_salt.
 * \else
 * \brief Derives the keys of chain layer i.
 *
 * `X = ecdh(local_priv, peer_pub)` (64 bytes, the raw ECDH coordinate); then
 * `kdf(ikm=X, salt=circuit_salt, info, 96)` where
 * `info = "p33r0x onion v1 hop {i} {hop_node_id_hex} {eph_pub_hex}"` — split
 * `K(32) || MAC(32) || shift(32)`.
 *
 * ECDH is symmetric: the builder A of a layer to hop B calls it with
 * `local=eph_A_priv, peer=pub_B`; the target hop B (peeling the layer) with
 * `local=priv_B, peer=eph_A_pub`. Both sides produce the same X and the same
 * info (the same `eph_pub`, `hop_node_id`, `i`) — hence the same keys. Throws
 * CryptoError on a wrong eph_pub/circuit_salt size.
 * \endif
 */
LayerKeys derive_layer_keys(const crypto::KeyPair&   local_priv,
                            const crypto::KeyPair&   peer_pub,
                            uint8_t                  hop_index,
                            const dht::NodeId&       hop_node_id,
                            std::span<const uint8_t> eph_pub,
                            std::span<const uint8_t> circuit_salt);

/**
 * \if RUSSIAN
 * \brief Случайный nonce слоя (16 байт, DRBG) — IV Кузнечика для AEAD слоя.
 * \else
 * \brief A random layer nonce (16 bytes, DRBG) — the Kuznechik IV for the
 *        layer AEAD.
 * \endif
 */
std::vector<uint8_t> random_nonce();

/**
 * \if RUSSIAN
 * \brief Ключевая обратимая перестановка блока (shuffle, ONION §7).
 *
 * Перестановка Фишера–Йетса на домен-разделённом keystream
 * `kdf(ikm=shift, salt=K, info="p33r0x onion v1 shuffle v1", 4*n)`: индекс i
 * берёт u32 #(n-1-i) потока. Размер блока не меняется, мультимножество байт
 * сохраняется (биекция позиций). Разный `shift` → разная перестановка.
 * \else
 * \brief A keyed invertible permutation of a block (shuffle, ONION §7).
 *
 * A Fisher–Yates permutation driven by a domain-separated keystream
 * `kdf(ikm=shift, salt=K, info="p33r0x onion v1 shuffle v1", 4*n)`: index i
 * takes keystream u32 #(n-1-i). The block size is unchanged; the byte
 * multiset is preserved (a bijection on positions). A different `shift` →
 * a different permutation.
 * \endif
 */
void shuffle(std::span<uint8_t> block, const LayerKeys& keys);

/**
 * \if RUSSIAN
 * \brief Обратная перестановка (unshuffle): точный обрат shuffle — тот же
 *        keystream, обмены в обратном порядке; unshuffle(shuffle(x)) == x.
 * \else
 * \brief The inverse permutation (unshuffle): the exact inverse of shuffle —
 *        the same keystream, the swaps in reverse order; unshuffle(shuffle(x)) == x.
 * \endif
 */
void unshuffle(std::span<uint8_t> block, const LayerKeys& keys);

/**
 * \if RUSSIAN
 * \brief Запечатать слой: shuffle(pt) -> AEAD (Кузнечик-CTR + HMAC-Streebog).
 *
 * Возвращает ct||tag (тег 32 байта). `aad` — открытый заголовок слоя
 * (eph_pub||ver||nonce): аутентифицируется, но не шифруется. Ключи K/MAC —
 * из derive_layer_keys. Shuffle скрывает положение payload в блоке.
 * \else
 * \brief Seal a layer: shuffle(pt) -> AEAD (Kuznechik-CTR + HMAC-Streebog).
 *
 * Returns ct||tag (a 32-byte tag). `aad` is the clear layer header
 * (eph_pub||ver||nonce): authenticated but not encrypted. The K/MAC keys come
 * from derive_layer_keys. The shuffle hides the payload position in the block.
 * \endif
 */
std::vector<uint8_t> seal_layer(const LayerKeys&         keys,
                                std::span<const uint8_t> nonce,
                                std::span<const uint8_t> aad,
                                std::span<const uint8_t> pt);

/**
 * \if RUSSIAN
 * \brief Распаковать слой: AEAD-open -> unshuffle. Бросает CryptoError при
 *        несовпадении тега (чужой ключ / подмена) — вызывающий дропает слой
 *        (тихое закрытие, без оракула).
 * \else
 * \brief Open a layer: AEAD-open -> unshuffle. Throws CryptoError on a tag
 *        mismatch (a wrong key / tampering) — the caller drops the layer
 *        (a silent close, no oracle).
 * \endif
 */
std::vector<uint8_t> open_layer(const LayerKeys&         keys,
                                std::span<const uint8_t> nonce,
                                std::span<const uint8_t> aad,
                                std::span<const uint8_t> ct_tag);

/**
 * \if RUSSIAN
 * \brief Добить блок padding'ом до фикс-размера (ONION §6/§7).
 *
 * После снятия слоя inner короче пакета; реле добавляет padding до `total`
 * (1232 B), чтобы размер не падал вдоль цепочки (иначе раскрывается позиция
 * hop'а). Если inner уже >= total — ничего не делает (никогда не обрезает).
 * Padding — нули; политика добивания фиксируется на шаге framing.
 * \else
 * \brief Pad a block up to a fixed size (ONION §6/§7).
 *
 * After peeling, the inner is shorter than the packet; the relay appends
 * padding up to `total` (1232 B) so the size does not shrink along the chain
 * (which would reveal the hop's position). If the inner is already >= total,
 * does nothing (never truncates). The padding is zeros; the padding policy is
 * fixed at the framing step.
 * \endif
 */
void repad_to(std::vector<uint8_t>& inner, std::size_t total);

} // namespace p33r0x::onion

#endif // P33R0X_CORE_ONION_ONION_CRYPTO_H