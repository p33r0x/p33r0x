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

/*_decisive probe: does OSSL_DECODER work at all — on a standard key
 * (default provider) and on a GOST key (gostprov). Identical call pattern.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/pem.h>
#include <openssl/core_names.h>

static void try_decode(const char *label, const char *input_type,
                       const char *input_struct, const char *keytype,
                       const unsigned char *data, size_t len) {
    EVP_PKEY *k = NULL;
    OSSL_DECODER_CTX *dctx = OSSL_DECODER_CTX_new_for_pkey(
        &k, input_type, input_struct, keytype,
        OSSL_KEYMGMT_SELECT_PUBLIC_KEY, NULL, NULL);
    if (!dctx) {
        printf("  %-45s -> CTX NULL\n", label);
        ERR_clear_error();
        return;
    }
    BIO *bio = BIO_new_mem_buf(data, (int)len);
    int ok = OSSL_DECODER_from_bio(dctx, bio);
    if (ok && k) {
        printf("  %-45s -> OK\n", label);
        EVP_PKEY_free(k);
    } else {
        printf("  %-45s -> FAIL (ok=%d)\n", label, ok);
        ERR_print_errors_fp(stdout);
        ERR_clear_error();
    }
    BIO_free(bio);
    OSSL_DECODER_CTX_free(dctx);
}

int main(void) {
    OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER_load(NULL, "gostprov");

    /* 1. standard key: Ed25519, SPKI DER export, import back */
    printf("== Ed25519 (default provider) ==\n");
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ED25519", NULL);
    EVP_PKEY *ed = NULL;
    if (ctx && EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_keygen(ctx, &ed) > 0) {
        OSSL_ENCODER_CTX *ectx = OSSL_ENCODER_CTX_new_for_pkey(
            ed, OSSL_KEYMGMT_SELECT_PUBLIC_KEY, "SubjectPublicKeyInfo", "DER", NULL);
        if (ectx) {
            BIO *bio = BIO_new(BIO_s_mem());
            if (OSSL_ENCODER_to_bio(ectx, bio)) {
                BUF_MEM *bm = NULL;
                BIO_get_mem_ptr(bio, &bm);
                printf("  экспорт SPKI DER: OK (%zu байт)\n", (size_t)bm->length);
                try_decode("Ed25519 DER SPKI, keytype=NULL", "DER", "SubjectPublicKeyInfo", NULL,
                           (const unsigned char *)bm->data, bm->length);
                try_decode("Ed25519 DER SPKI, keytype=ED25519", "DER", "SubjectPublicKeyInfo", "ED25519",
                           (const unsigned char *)bm->data, bm->length);
            } else {
                printf("  экспорт SPKI DER: FAIL\n");
                ERR_print_errors_fp(stdout);
                ERR_clear_error();
            }
            BIO_free(bio);
        } else {
            printf("  ENCODER_CTX NULL\n");
            ERR_clear_error();
        }
        EVP_PKEY_free(ed);
    } else {
        printf("  генерация ED25519 FAIL\n");
        ERR_clear_error();
    }
    EVP_PKEY_CTX_free(ctx);

    /* 2. GOST key: the same pattern */
    printf("== GOST 34.10-2012 512 (gostprov) ==\n");
    ctx = EVP_PKEY_CTX_new_from_name(NULL, "gost2012_512", NULL);
    EVP_PKEY *g = NULL;
    if (ctx && EVP_PKEY_keygen_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_group_name(ctx, "A") > 0 &&
        EVP_PKEY_keygen(ctx, &g) > 0) {
        printf("  генерация: OK\n");
        unsigned char xy[128]; size_t xylen = 0;
        if (EVP_PKEY_get_octet_string_param(g, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, xy, sizeof(xy), &xylen) > 0) {
            printf("  raw x||y: OK (%zu)\n", xylen);
            /* manual SPKI DER (verified: asn1parse says valid) */
            static const unsigned char oidc[] = {0x2A,0x85,0x03,0x07,0x01,0x01,0x01,0x02};
            unsigned char der[256]; size_t p = 0;
            #define LEN_ENC(l, o) ((l) < 128 ? ((*(o) = (unsigned char)(l), 1)) : \
                ((l) < 256 ? ((*(o) = 0x81, *(o+1) = (unsigned char)(l), 2)) : 0))
            der[p++] = 0x30; p += LEN_ENC(2 + sizeof(oidc), der + p);
            der[p++] = 0x06; p += LEN_ENC(sizeof(oidc), der + p);
            memcpy(der + p, oidc, sizeof(oidc)); p += sizeof(oidc);
            der[p++] = 0x03; p += LEN_ENC(1 + xylen, der + p);
            der[p++] = 0x00; memcpy(der + p, xy, xylen); p += xylen;
            unsigned char lenb[4]; size_t hl = LEN_ENC(p, lenb);
            memmove(der + 1 + hl, der, p);
            der[0] = 0x30; memcpy(der + 1, lenb, hl);
            size_t derlen = 1 + hl + p;
            printf("  ручной SPKI DER: %zu байт\n", derlen);
            try_decode("GOST DER SPKI, keytype=NULL", "DER", "SubjectPublicKeyInfo", NULL, der, derlen);
            try_decode("GOST DER SPKI, keytype=gost2012_512", "DER", "SubjectPublicKeyInfo", "gost2012_512", der, derlen);
            try_decode("GOST DER SPKI, keytype=OID", "DER", "SubjectPublicKeyInfo", "1.2.643.7.1.1.1.2", der, derlen);
        }
        /* PEM export/import */
        BIO *pbio = BIO_new(BIO_s_mem());
        if (PEM_write_bio_PUBKEY(pbio, g)) {
            BUF_MEM *bm = NULL; BIO_get_mem_ptr(pbio, &bm);
            printf("  PEM_write_bio_PUBKEY: OK (%zd байт): %.40s...\n", (ssize_t)bm->length, bm->data);
            try_decode("GOST PEM SPKI, keytype=NULL", "PEM", "SubjectPublicKeyInfo", NULL,
                       (const unsigned char *)bm->data, bm->length);
        } else {
            printf("  PEM_write_bio_PUBKEY: FAIL\n");
            ERR_print_errors_fp(stdout); ERR_clear_error();
        }
        BIO_free(pbio);
        EVP_PKEY_free(g);
    } else {
        printf("  генерация GOST FAIL\n");
        ERR_print_errors_fp(stdout); ERR_clear_error();
    }
    EVP_PKEY_CTX_free(ctx);
    return 0;
}