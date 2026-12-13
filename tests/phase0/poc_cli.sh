#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Alexey Shvetsov <alexxyum@gmail.com>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://gnu.org>.

# Phase 0: PoC tests of the GOST provider (gostprov) via the OpenSSL CLI.
# Checks: Streebog, Kuznechik-CTR/CBC, Magma-CBC (roundtrip + bit flip).
# Key generation and signing via the CLI do not work (genpkey does not pass
# the paramset to the provider) — that is covered in poc_vko.c.
set -e
cd "$(dirname "$0")"
P="-provider default -provider gostprov"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

printf 'p33r0x phase0 test message' > "$TMP/msg.txt"

echo "=== 1. Стрибог-256/512 ==="
# IMPORTANT: the dgst CLI does not resolve provider aliases (streebog512),
# only the canonical md_gost12_* names; EVP_MD_fetch in code does resolve
# them.
openssl dgst $P -md_gost12_512 "$TMP/msg.txt"
openssl dgst $P -md_gost12_256 "$TMP/msg.txt"
echo "OK: хеши вычислены"

echo "=== 2. Кузнечик-CTR: roundtrip + детерминированность ==="
K=0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210
IV=fedcba98765432100123456789abcdeffedcba9876543210
openssl enc $P -kuznyechik-ctr -K "$K" -iv "$IV" -in "$TMP/msg.txt" -out "$TMP/msg.enc"
openssl enc $P -d -kuznyechik-ctr -K "$K" -iv "$IV" -in "$TMP/msg.enc" -out "$TMP/msg.dec"
cmp "$TMP/msg.txt" "$TMP/msg.dec"
openssl enc $P -kuznyechik-ctr -K "$K" -iv "$IV" -in "$TMP/msg.txt" -out "$TMP/msg.enc2"
cmp "$TMP/msg.enc" "$TMP/msg.enc2"
echo "OK: CTR roundtrip + детерминированность ($(stat -c%s "$TMP/msg.enc") байт)"

echo "=== 3. Кузнечик-CBC: roundtrip ==="
openssl enc $P -kuznyechik-cbc -K "$K" -iv "$IV" -in "$TMP/msg.txt" -out "$TMP/msg.cbenc"
openssl enc $P -d -kuznyechik-cbc -K "$K" -iv "$IV" -in "$TMP/msg.cbenc" -out "$TMP/msg.cbdec"
cmp "$TMP/msg.txt" "$TMP/msg.cbdec"
echo "OK: CBC roundtrip совпал"

echo "=== 4. Магма-CBC: roundtrip ==="
openssl enc $P -magma-cbc -K "$K" -iv "$IV" -in "$TMP/msg.txt" -out "$TMP/msg.mgenc"
openssl enc $P -d -magma-cbc -K "$K" -iv "$IV" -in "$TMP/msg.mgenc" -out "$TMP/msg.mgdec"
cmp "$TMP/msg.txt" "$TMP/msg.mgdec"
echo "OK: Магма CBC roundtrip совпал"

echo "=== 5. Негативный тест: неверный ключ -> другой текст ==="
K2=ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100
openssl enc $P -d -kuznyechik-ctr -K "$K2" -iv "$IV" -in "$TMP/msg.enc" -out "$TMP/msg.bad" 2>/dev/null || true
if cmp -s "$TMP/msg.txt" "$TMP/msg.bad"; then
    echo "ПРОВАЛ: расшифровка неверным ключом дала исходный текст!"
    exit 1
else
    echo "OK: неверный ключ даёт другой текст (ожидаемо для CTR)"
fi

echo
echo "ВСЕ CLI-ТЕСТЫ ПРОЙДЕНЫ"