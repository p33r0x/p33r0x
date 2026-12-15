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
 * \brief DNS-seed: bootstrap-контакты из TXT-записей домена.
 *
 * Манифест seed — бинарный: `{ver u8, ts u64, ttl u64, count u16,
 * [node_id(32) | host_len u8 | host | port u16]…}`, отдаётся hex-строкой в
 * TXT-записях домена (строки манифеста склеиваются, затем hex-декод). Подписи
 * нет: бутстрап доставляет лишь кандидатов, доверие — сверка отпечатка в
 * handshake (§3.4/§5.8). Манифест считается устаревшим при `ttl > 0 &&
 * now >= ts + ttl`.
 * \else
 * \file
 * \brief The DNS seed: bootstrap contacts from a domain's TXT records.
 *
 * The seed manifest is binary: `{ver u8, ts u64, ttl u64, count u16,
 * [node_id(32) | host_len u8 | host | port u16]…}`, delivered as a hex string
 * in the domain's TXT records (the strings are concatenated, then hex-decoded).
 * There is no signature: bootstrap delivers only candidates, trust comes from
 * fingerprint verification in the handshake (§3.4/§5.8). The manifest is stale
 * when `ttl > 0 && now >= ts + ttl`.
 * \endif
 */
#ifndef P33R0X_CORE_BOOTSTRAP_DNS_SEED_H
#define P33R0X_CORE_BOOTSTRAP_DNS_SEED_H

#include "dht/endpoint.h"
#include "dht/node_id.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace p33r0x::bootstrap
{

/**
 * \if RUSSIAN
 * \brief Разобрать бинарный манифест DNS-seed в контакты.
 *
 * Пусто при несовпадении версии, повреждённых данных или устаревании
 * (`ttl > 0 && now_ms >= ts + ttl`).
 * \else
 * \brief Parse a binary DNS-seed manifest into contacts.
 *
 * Empty on a version mismatch, malformed data, or staleness
 * (`ttl > 0 && now_ms >= ts + ttl`).
 * \endif
 */
std::vector<dht::NodeContact> parse_dns_manifest(std::span<const uint8_t> data, uint64_t now_ms);

/**
 * \if RUSSIAN
 * \brief Собрать бинарный манифест DNS-seed (зеркало parse_dns_manifest):
 *        `{ver=1, ts, ttl, count, entries}`. Используется генератором seed.
 * \else
 * \brief Build a binary DNS-seed manifest (mirror of parse_dns_manifest):
 *        `{ver=1, ts, ttl, count, entries}`. Used by the seed generator.
 * \endif
 */
std::vector<uint8_t> build_dns_manifest(uint64_t ts, uint64_t ttl, std::span<const dht::NodeContact> entries);

/**
 * \if RUSSIAN
 * \brief Decode hex-текст (чётная длина, [0-9a-fA-F]) в байты.
 *        Пусто при нечётной длине или не-hex символе.
 * \else
 * \brief Decode hex text (even length, [0-9a-fA-F]) into bytes. Empty on odd
 *        length or a non-hex character.
 * \endif
 */
std::vector<uint8_t> hex_decode(std::string_view hex);

/**
 * \if RUSSIAN
 * \brief Закодировать байты в hex-строку (нижний регистр) — обратна hex_decode.
 * \else
 * \brief Encode bytes into a lower-case hex string — the inverse of hex_decode.
 * \endif
 */
std::string hex_encode(std::span<const uint8_t> data);

/**
 * \if RUSSIAN
 * \brief Извлечь TXT-строки из DNS-ответа (все TXT-записи секции answers,
 *        по порядку). Пусто, если TXT-записей нет или ответ повреждён.
 *        Отделено от res_query, чтобы парсер проверялся юнит-тестами.
 * \else
 * \brief Extract the TXT character-strings from a DNS response (all TXT answer
 *        RRs, in order). Empty if there are no TXT records or the message is
 *        malformed. Separated from res_query so the parser is unit-testable.
 * \endif
 */
std::vector<std::string> extract_dns_txt(std::span<const uint8_t> message);

/**
 * \if RUSSIAN
 * \brief Запросить DNS-seed домена `domain`: TXT-записи -> склейка -> hex-декод
 *        -> разбор манифеста (срок жизни сверяется по системным часам). Пусто
 *        при любой ошибке (нет DNS, битый ответ, устаревание).
 * \else
 * \brief Fetch a domain's DNS seed: TXT records -> concatenate -> hex-decode ->
 *        parse the manifest (expiry checked against the system clock). Empty on
 *        any failure (no DNS, malformed answer, stale).
 * \endif
 */
std::vector<dht::NodeContact> fetch_dns_seed(std::string_view domain);

} // namespace p33r0x::bootstrap

#endif // P33R0X_CORE_BOOTSTRAP_DNS_SEED_H