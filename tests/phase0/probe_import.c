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

/* Probe: import/export of gostprov provider keys.
 * Checks the chain needed for the handshake:
 *  1. key generation;
 *  2. public key export to DER (SubjectPublicKeyInfo);
 *  3. importing that DER back via OSSL_DECODER;
 *  4. obtaining raw x||y via OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY;
 *  5. building DER from raw x||y by hand and importing it;
 *  6. ECDHE between the original key and the imported one.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>

#define PQ NULL

static int fail(const char *w) { fprintf(stderr, "ПРОВАЛ: %s\n", w); ERR_print_errors_fp(stderr); return 1; }

static EVP_PKEY *gen(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "gost2012_512", PQ);
    EVP_PKEY *k = NULL;
    if (!ctx) return NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_group_name(ctx, "A") <= 0 ||
        EVP_PKEY_keygen(ctx, &k) <= 0) { EVP_PKEY_CTX_free(ctx); return NULL; }
    EVP_PKEY_CTX_free(ctx);
    return k;
}

static int pub_raw(EVP_PKEY *k, unsigned char *buf, size_t *len) {
    return EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, buf, *len, len) > 0;
}

static int export_pub_der(EVP_PKEY *k, unsigned char **out, size_t *outlen) {
    OSSL_ENCODER_CTX *ectx = OSSL_ENCODER_CTX_new_for_pkey(k, OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                                                           "SubjectPublicKeyInfo", "DER", NULL);
    if (!ectx) {
        fprintf(stderr, "  отладка: OSSL_ENCODER_CTX_new_for_pkey вернул NULL\n");
        ERR_print_errors_fp(stderr);
        /* try with an extra selection (domain parameters) */
        ectx = OSSL_ENCODER_CTX_new_for_pkey(k,
                    OSSL_KEYMGMT_SELECT_PUBLIC_KEY | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS,
                    "SubjectPublicKeyInfo", "DER", NULL);
        if (!ectx) { fprintf(stderr, "  отладка: и с domain_parameters тоже NULL\n"); ERR_print_errors_fp(stderr); return 0; }
    }
    BIO *bio = BIO_new(BIO_s_mem());
    int ok = OSSL_ENCODER_to_bio(ectx, bio);
    if (!ok) {
        fprintf(stderr, "  отладка: OSSL_ENCODER_to_bio вернул 0\n");
        ERR_print_errors_fp(stderr);
    }
    BUF_MEM *bmem = NULL;
    BIO_get_mem_ptr(bio, &bmem);
    if (ok) {
        *out = OPENSSL_malloc(bmem->length);
        memcpy(*out, bmem->data, bmem->length);
        *outlen = bmem->length;
    }
    BIO_free(bio);
    OSSL_ENCODER_CTX_free(ectx);
    return ok;
}

static EVP_PKEY *import_pub_der(const unsigned char *der, size_t derlen) {
    /* OpenSSL 4.x: the key is set via the pointer passed into
     * OSSL_DECODER_CTX_new_for_pkey (7 arguments, the last is propquery).
     * keytype is given explicitly: the provider decoders are registered
     * per-algorithm */
    EVP_PKEY *k = NULL;
    OSSL_DECODER_CTX *dctx = OSSL_DECODER_CTX_new_for_pkey(&k, "DER", "SubjectPublicKeyInfo",
                                                           "gost2012_512", OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                                                           NULL, NULL);
    if (!dctx) return NULL;
    BIO *bio = BIO_new_mem_buf(der, (int)derlen);
    int ok = OSSL_DECODER_from_bio(dctx, bio);
    BIO_free(bio);
    OSSL_DECODER_CTX_free(dctx);
    return ok ? k : NULL;
}

/* DER length in short/long form; returns the length-header size */
static size_t der_len_encode(size_t len, unsigned char *out) {
    if (len < 128) { out[0] = (unsigned char)len; return 1; }
    if (len < 256) { out[0] = 0x81; out[1] = (unsigned char)len; return 2; }
    out[0] = 0x82; out[1] = (unsigned char)(len >> 8); out[2] = (unsigned char)(len & 0xFF);
    return 3;
}

/* manual SPKI DER assembly from raw x||y:
 * SEQUENCE { SEQUENCE { OID 1.2.643.7.1.1.1.2 }, BIT STRING { 0x00 || xy } } */
static int build_spki(const unsigned char *xy, size_t xylen, unsigned char **out, size_t *outlen) {
    /* OID 1.2.643.7.1.1.1.2 (gost2012_512): 2A 85 03 07 01 01 01 02 */
    static const unsigned char oid_content[] = {0x2A, 0x85, 0x03, 0x07, 0x01, 0x01, 0x01, 0x02};
    unsigned char body[600];
    size_t pos = 0;

    /* AlgorithmIdentifier: SEQUENCE { OID } */
    body[pos++] = 0x30;
    pos += der_len_encode(2 + sizeof(oid_content), body + pos);
    body[pos++] = 0x06;
    pos += der_len_encode(sizeof(oid_content), body + pos);
    memcpy(body + pos, oid_content, sizeof(oid_content));
    pos += sizeof(oid_content);

    /* BIT STRING { 0x00 || xy } */
    body[pos++] = 0x03;
    pos += der_len_encode(1 + xylen, body + pos);
    body[pos++] = 0x00;
    memcpy(body + pos, xy, xylen);
    pos += xylen;

    /* outer SEQUENCE: header = 0x30 + length (hl bytes) */
    unsigned char lenbuf[4];
    size_t hl = der_len_encode(pos, lenbuf);
    memmove(body + 1 + hl, body, pos);
    body[0] = 0x30;
    memcpy(body + 1, lenbuf, hl);
    *outlen = 1 + hl + pos;
    memcpy(*out, body, *outlen);
    return 1;
}

int main(void) {
    OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER_load(NULL, "gostprov");

    EVP_PKEY *a = gen();
    if (!a) return fail("генерация");
    printf("[1] генерация ключа: OK\n");

    unsigned char xy[128]; size_t xylen = sizeof(xy);
    if (!pub_raw(a, xy, &xylen) || xylen != 128) return fail("pub_raw (x||y)");
    printf("[2] raw x||y: OK (%zu байт)\n", xylen);
    (void)0;

    unsigned char *der = NULL; size_t derlen = 0;
    if (export_pub_der(a, &der, &derlen)) {
        printf("[3] экспорт SPKI DER через OSSL_ENCODER: OK (%zu байт)\n", derlen);
        EVP_PKEY *a2 = import_pub_der(der, derlen);
        if (!a2) return fail("импорт SPKI DER");
        unsigned char xy2[128]; size_t xy2len = sizeof(xy2);
        if (!pub_raw(a2, xy2, &xy2len) || xy2len != 128 || memcmp(xy, xy2, 128) != 0)
            return fail("импортированный ключ != оригинальный");
        printf("[4] импорт SPKI DER + сравнение x||y: OK\n");
        /* ECDHE original <-> imported */
        unsigned char s1[64], s2[64]; size_t l1 = sizeof(s1), l2 = sizeof(s2);
        EVP_PKEY_CTX *c1 = EVP_PKEY_CTX_new_from_pkey(NULL, a, PQ);
        EVP_PKEY_derive_init(c1); EVP_PKEY_derive_set_peer(c1, a2);
        if (EVP_PKEY_derive(c1, s1, &l1) <= 0) return fail("ECDHE 1");
        EVP_PKEY_CTX *c2 = EVP_PKEY_CTX_new_from_pkey(NULL, a2, PQ);
        EVP_PKEY_derive_init(c2); EVP_PKEY_derive_set_peer(c2, a);
        if (EVP_PKEY_derive(c2, s2, &l2) <= 0) return fail("ECDHE 2");
        if (l1 == l2 && memcmp(s1, s2, l1) == 0)
            printf("[5] ECDHE оригинал<->импорт из DER: OK (%zu байт)\n", l1);
        else return fail("ECDHE не совпал");
        EVP_PKEY_free(a2);
        OPENSSL_free(der);
    } else {
        printf("[3] экспорт SPKI DER через OSSL_ENCODER: НЕ РАБОТАЕТ (не критично:"
               " для wire используется raw x||y + ручной SPKI)\n");
    }

    /* CRITICAL PATH for the handshake: raw x||y (128 B, what we send on
     * the wire) -> manual SPKI DER -> decoder import -> ECDHE */
    unsigned char *der2 = OPENSSL_malloc(600); size_t der2len = 0;
    if (!build_spki(xy, xylen, &der2, &der2len)) return fail("build_spki");
    /* dump for asn1parse */
    {
        FILE *df = fopen("der2.bin", "wb");
        if (df) { fwrite(der2, 1, der2len, df); fclose(df); printf("  отладка: der2.bin записан (%zu байт)\n", der2len); }
    }
    EVP_PKEY *a3 = import_pub_der(der2, der2len);
    if (!a3) return fail("импорт ручного SPKI DER (ключевой путь!)");
    unsigned char xy3[128]; size_t xy3len = sizeof(xy3);
    if (!pub_raw(a3, xy3, &xy3len) || xy3len != 128 || memcmp(xy, xy3, 128) != 0)
        return fail("ручной SPKI: ключи не совпали");
    printf("[6] КРИТИЧЕСКИЙ ПУТЬ raw x||y -> SPKI -> импорт: OK\n");

    unsigned char s1[64], s2[64]; size_t l1 = sizeof(s1), l2 = sizeof(s2);
    EVP_PKEY_CTX *c1 = EVP_PKEY_CTX_new_from_pkey(NULL, a, PQ);
    EVP_PKEY_derive_init(c1); EVP_PKEY_derive_set_peer(c1, a3);
    if (EVP_PKEY_derive(c1, s1, &l1) <= 0) return fail("ECDHE 3");
    EVP_PKEY_CTX *c2 = EVP_PKEY_CTX_new_from_pkey(NULL, a3, PQ);
    EVP_PKEY_derive_init(c2); EVP_PKEY_derive_set_peer(c2, a);
    if (EVP_PKEY_derive(c2, s2, &l2) <= 0) return fail("ECDHE 4");
    if (l1 == l2 && memcmp(s1, s2, l1) == 0)
        printf("[7] ECDHE оригинал<->импорт из raw: OK (%zu байт)\n", l1);
    else return fail("ECDHE не совпал");

    OPENSSL_free(der2);
    EVP_PKEY_free(a); if (a3) EVP_PKEY_free(a3);
    printf("\nПРОБА ИМПОРТА/ЭКСПОРТА: ВСЁ OK\n");
    return 0;
}