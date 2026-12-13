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

/* Phase 0: full PoC of the GOST provider (gostprov) via the EVP API.
 *
 * Checks:
 *  1. Programmatic generation of two GOST R 34.10-2012 key pairs (512-bit,
 *     paramset A) — the CLI genpkey does not pass parameters to the provider.
 *  2. VKO: shared key A(priv)+B(pub) == B(priv)+A(pub), 256 bits,
 *     determinism.
 *  3. Sign/verify (34.10-2012 + Streebog-512): a correct one passes,
 *     a modified message and a foreign key are rejected.
 *  4. Kuznechik-CTR via EVP: roundtrip + negative test (a flipped bit
 *     must yield a different plaintext — this checks that the mode is
 *     deterministic and sensitive, as CTR should be).
 *  5. Streebog-512/256 via EVP: determinism.
 *  6. Key export to PEM (for debugging/CLI checks).
 *
 * Build: gcc -O2 -Wall poc_vko.c -lcrypto -o poc_vko
 * Run: ./poc_vko [pem_output_dir]   (default: the current one)
 */
#include <stdio.h>
#include <string.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/pem.h>

/* IMPORTANT: the "provider=gostprov" property query does NOT work — the
 * provider matches by its own name ("OpenSSL GOST Provider"), not by the
 * module name. GOST algorithm names are unique, so pq=NULL is safe and was
 * verified in dbg_md_names.c. */
#define PQ NULL

static int fail(const char *what) {
    fprintf(stderr, "ПРОВАЛ: %s\n", what);
    ERR_print_errors_fp(stderr);
    return 1;
}

static EVP_PKEY *gen_gost512_paramset_a(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "gost2012_512", PQ);
    if (!ctx) return NULL;
    EVP_PKEY *key = NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0) goto err;
    /* The paramset is mandatory: the provider does not substitute a default */
    if (EVP_PKEY_CTX_set_group_name(ctx, "A") <= 0) goto err;
    if (EVP_PKEY_keygen(ctx, &key) <= 0) goto err;
    EVP_PKEY_CTX_free(ctx);
    return key;
err:
    EVP_PKEY_CTX_free(ctx);
    return NULL;
}

/* Derive the shared secret from (priv, peer_pub). buf >= 64 bytes, *len in/out.
 *
 * IMPORTANT (Phase 0 finding): the provider ECDHE (gost_prov_keyexch.c)
 * returns the RAW X-coordinate of the ECDH point (64 bytes for the 512-bit
 * curve), UKM fixed at {1}. The full VKO per P 50.1.113 (ECDH + Streebog
 * KDF, VKO_compute_key) is an internal engine function, NOT exported via
 * the provider API. This is not a problem for the protocol: authentication
 * is by the identity-key signature over the transcript (see PLAN §3.4), and
 * a Streebog KDF on top of the X-coordinate is our auditable layer (a VKO
 * equivalent with our KDF). */
static int vko_derive(EVP_PKEY *priv, EVP_PKEY *peer_pub,
                      unsigned char *buf, size_t *len) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, priv, PQ);
    if (!ctx) return 0;
    int ok = 0;
    if (EVP_PKEY_derive_init(ctx) <= 0) goto out;
    if (EVP_PKEY_derive_set_peer(ctx, peer_pub) <= 0) goto out;
    if (EVP_PKEY_derive(ctx, buf, len) <= 0) goto out;
    ok = 1;
out:
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

/* Kuznechik-CTR: encrypt or decrypt (enc=1/0). Returns 1 on success. */
/* CTR is symmetric: the same operation encrypts and decrypts. */
static int kuz_ctr(const unsigned char *key, const unsigned char *iv,
                   const unsigned char *in, size_t inlen,
                   unsigned char *out, size_t *outlen) {
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, "kuznyechik-ctr", PQ);
    if (!c) return 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ok = 0;
    int tmplen = 0;
    if (!ctx) goto out;
    if (EVP_EncryptInit_ex(ctx, c, NULL, NULL, NULL) <= 0) goto out;
    if (EVP_CIPHER_CTX_set_key_length(ctx, 32) <= 0) goto out;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) <= 0) goto out;
    if (EVP_EncryptUpdate(ctx, out, &tmplen, in, (int)inlen) <= 0) goto out;
    *outlen = (size_t)tmplen;
    if (EVP_EncryptFinal_ex(ctx, out + *outlen, &tmplen) <= 0) goto out;
    *outlen += (size_t)tmplen;
    ok = 1;
out:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(c);
    return ok;
}

static int streebog(const char *mdname, const unsigned char *data, size_t len,
                    unsigned char *out, size_t *outlen) {
    EVP_MD *md = EVP_MD_fetch(NULL, mdname, PQ);
    if (!md) return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = 0;
    unsigned int dlen = 0;
    if (!ctx) goto out;
    if (EVP_DigestInit_ex(ctx, md, NULL) <= 0) goto out;
    if (EVP_DigestUpdate(ctx, data, len) <= 0) goto out;
    if (EVP_DigestFinal_ex(ctx, out, &dlen) <= 0) goto out;
    *outlen = dlen;
    ok = 1;
out:
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    return ok;
}

int main(int argc, char **argv) {
    const char *pemdir = (argc > 1) ? argv[1] : ".";
    int rc = 0;
    char path[512];

    /* 'default' must be loaded explicitly: the provider keygen pulls
     * CTR-DRBG from it */
    OSSL_PROVIDER *defprov = OSSL_PROVIDER_load(NULL, "default");
    if (!defprov) return fail("загрузка провайдера default");
    OSSL_PROVIDER *prov = OSSL_PROVIDER_load(NULL, "gostprov");
    if (!prov) return fail("загрузка провайдера gostprov");

    /* IMPORTANT: EVP_MD_fetch does not resolve streebog* aliases — only
     * the canonical names */
    EVP_MD *md512 = EVP_MD_fetch(NULL, "md_gost12_512", PQ);
    EVP_MD *md256 = EVP_MD_fetch(NULL, "md_gost12_256", PQ);
    if (!md512 || !md256) { rc = fail("fetch md_gost12_512/256"); goto cleanup_md; }

    EVP_PKEY *a = gen_gost512_paramset_a();
    EVP_PKEY *b = gen_gost512_paramset_a();
    if (!a || !b) { rc = fail("генерация ключей 34.10-2012 (paramset A)"); goto cleanup_md; }
    printf("[1] Генерация двух пар ключей 34.10-2012 (512 бит, paramset A): OK\n");

    /* --- VKO --- */
    unsigned char shared_ab[64], shared_ba[64], shared_ab2[64];
    size_t len_ab = sizeof(shared_ab), len_ba = sizeof(shared_ba),
           len_ab2 = sizeof(shared_ab2);

    if (!vko_derive(a, b, shared_ab, &len_ab))
        { rc = fail("ВКО A(priv)+B(pub)"); goto cleanup_keys; }
    if (!vko_derive(b, a, shared_ba, &len_ba))
        { rc = fail("ВКО B(priv)+A(pub)"); goto cleanup_keys; }
    if (len_ab != 64) {
        fprintf(stderr, "ПРОВАЛ: длина X-координаты %zu != 64 (кривая 512 бит)\n", len_ab);
        rc = 1; goto cleanup_keys;
    }
    if (memcmp(shared_ab, shared_ba, len_ab) != 0) {
        fprintf(stderr, "ПРОВАЛ: общие ключи не совпадают (A->B != B->A)\n");
        rc = 1; goto cleanup_keys;
    }
    printf("[2] ECDHE: X-координата 512 бит, A->B == B->A: OK\n");

    if (!vko_derive(a, b, shared_ab2, &len_ab2) ||
        memcmp(shared_ab, shared_ab2, len_ab) != 0) {
        fprintf(stderr, "ПРОВАЛ: выработка секрета недетерминирована\n");
        rc = 1; goto cleanup_keys;
    }
    printf("[3] ECDHE детерминирован (повторный derive совпал): OK\n");

    /* --- sign/verify --- */
    const char *msg = "p33r0x phase0 VKO+sign test";
    size_t msglen = strlen(msg);
    unsigned char sig[128];
    size_t siglen = 0;

    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx) { rc = fail("EVP_MD_CTX_new"); goto cleanup_keys; }
    if (EVP_DigestSignInit(mctx, NULL, md512, NULL, a) <= 0)
        { rc = fail("DigestSignInit"); goto cleanup_mdctx; }
    if (EVP_DigestSignUpdate(mctx, msg, msglen) <= 0)
        { rc = fail("DigestSignUpdate"); goto cleanup_mdctx; }
    if (EVP_DigestSignFinal(mctx, NULL, &siglen) <= 0)
        { rc = fail("DigestSignFinal(size)"); goto cleanup_mdctx; }
    if (siglen > sizeof(sig))
        { rc = fail("подпись больше буфера"); goto cleanup_mdctx; }
    if (EVP_DigestSignFinal(mctx, sig, &siglen) <= 0)
        { rc = fail("DigestSignFinal"); goto cleanup_mdctx; }
    printf("[4] Подпись 34.10-2012+Стрибог-512: OK (%zu байт)\n", siglen);
    EVP_MD_CTX_free(mctx);
    mctx = NULL;

    EVP_MD_CTX *vctx = EVP_MD_CTX_new();
    if (!vctx) { rc = fail("EVP_MD_CTX_new(verify)"); goto cleanup_keys; }
    if (EVP_DigestVerifyInit(vctx, NULL, md512, NULL, a) <= 0)
        { rc = fail("DigestVerifyInit"); goto cleanup_vctx; }
    if (EVP_DigestVerifyUpdate(vctx, msg, msglen) <= 0)
        { rc = fail("DigestVerifyUpdate"); goto cleanup_vctx; }
    if (EVP_DigestVerifyFinal(vctx, sig, siglen) <= 0)
        { rc = fail("DigestVerifyFinal (корректная подпись)"); goto cleanup_vctx; }
    printf("[5] Проверка корректной подписи: OK\n");
    EVP_MD_CTX_free(vctx);
    vctx = NULL;

    /* negative test 1: modified message */
    {
        char bad[128];
        memcpy(bad, msg, msglen);
        bad[msglen] = 'X';
        bad[msglen + 1] = 0;
        vctx = EVP_MD_CTX_new();
        if (EVP_DigestVerifyInit(vctx, NULL, md512, NULL, a) <= 0)
            { rc = fail("DigestVerifyInit(neg1)"); goto cleanup_keys; }
        EVP_DigestVerifyUpdate(vctx, bad, msglen + 1);
    }
    if (EVP_DigestVerifyFinal(vctx, sig, siglen) <= 0)
        printf("[6] Негативный тест: изменённое сообщение отвергнуто: OK\n");
    else { fprintf(stderr, "ПРОВАЛ: подпись прошла на изменённом сообщении!\n"); rc = 1; }
    EVP_MD_CTX_free(vctx);
    vctx = NULL;

    /* negative test 2: foreign key */
    vctx = EVP_MD_CTX_new();
    if (EVP_DigestVerifyInit(vctx, NULL, md512, NULL, b) <= 0)
        { rc = fail("DigestVerifyInit(neg2)"); goto cleanup_keys; }
    EVP_DigestVerifyUpdate(vctx, msg, msglen);
    if (EVP_DigestVerifyFinal(vctx, sig, siglen) <= 0)
        printf("[7] Негативный тест: чужой ключ отвергнут: OK\n");
    else { fprintf(stderr, "ПРОВАЛ: подпись прошла с чужим ключом!\n"); rc = 1; }
    EVP_MD_CTX_free(vctx);
    vctx = NULL;

    /* --- Kuznechik-CTR --- */
    {
        unsigned char key[32], iv[16];
        for (int i = 0; i < 32; i++) key[i] = (unsigned char)(i + 1);
        for (int i = 0; i < 16; i++) iv[i] = (unsigned char)(0x80 + i);
        unsigned char ct[64], pt[64], pt2[64];
        size_t ctlen = 0, ptlen = 0, pt2len = 0;
        const unsigned char *plain = (const unsigned char *)msg;

        if (!kuz_ctr(key, iv, plain, msglen, ct, &ctlen))
            { rc = fail("Кузнечик-CTR шифрование"); goto cleanup_keys; }
        if (ctlen != msglen)
            { fprintf(stderr, "ПРОВАЛ: CTR изменил длину (%zu != %zu)\n", ctlen, msglen); rc = 1; goto cleanup_keys; }
        if (!kuz_ctr(key, iv, ct, ctlen, pt, &ptlen))
            { rc = fail("Кузнечик-CTR расшифровка"); goto cleanup_keys; }
        if (ptlen != msglen || memcmp(pt, plain, msglen) != 0) {
            fprintf(stderr, "ПРОВАЛ: CTR roundtrip не совпал\n"); rc = 1; goto cleanup_keys;
        }
        /* flipping one bit in the ciphertext -> a different plaintext */
        ct[0] ^= 0x01;
        if (!kuz_ctr(key, iv, ct, ctlen, pt2, &pt2len) ||
            pt2len != msglen || memcmp(pt2, plain, msglen) == 0) {
            fprintf(stderr, "ПРОВАЛ: CTR не чувствителен к подмене бита\n"); rc = 1; goto cleanup_keys;
        }
        printf("[8] Кузнечик-CTR: roundtrip + чувствительность к подмене: OK\n");
    }

    /* --- Streebog --- */
    {
        unsigned char h512[64], h512b[64], h256[32];
        size_t hlen = 0;
        if (!streebog("md_gost12_512", (const unsigned char *)msg, msglen, h512, &hlen) || hlen != 64)
            { rc = fail("Стрибог-512"); goto cleanup_keys; }
        if (!streebog("md_gost12_512", (const unsigned char *)msg, msglen, h512b, &hlen) ||
            memcmp(h512, h512b, 64) != 0)
            { fprintf(stderr, "ПРОВАЛ: Стрибог-512 недетерминирован\n"); rc = 1; goto cleanup_keys; }
        if (!streebog("md_gost12_256", (const unsigned char *)msg, msglen, h256, &hlen) || hlen != 32)
            { rc = fail("Стрибог-256"); goto cleanup_keys; }
        printf("[9] Стрибог-512/256: детерминированность: OK\n");
    }

    /* --- PEM export --- */
    snprintf(path, sizeof(path), "%s/poc_a.key", pemdir);
    {
        BIO *bio = BIO_new_file(path, "w");
        if (bio) {
            PEM_write_bio_PrivateKey(bio, a, NULL, NULL, 0, NULL, NULL);
            BIO_free(bio);
            printf("[10] Ключ A экспортирован в %s\n", path);
        }
    }
    snprintf(path, sizeof(path), "%s/poc_a.pub", pemdir);
    {
        BIO *bio = BIO_new_file(path, "w");
        if (bio) {
            PEM_write_bio_PUBKEY(bio, a);
            BIO_free(bio);
            printf("[11] Публичный ключ A экспортирован в %s\n", path);
        }
    }

cleanup_vctx:
    if (vctx) { EVP_MD_CTX_free(vctx); vctx = NULL; }
cleanup_mdctx:
    if (mctx) { EVP_MD_CTX_free(mctx); mctx = NULL; }
cleanup_keys:
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
cleanup_md:
    EVP_MD_free(md512);
    EVP_MD_free(md256);
    OSSL_PROVIDER_unload(prov);
    OSSL_PROVIDER_unload(defprov);
    if (rc == 0) printf("\nВСЕ PoC-ТЕСТЫ ПРОЙДЕНЫ\n");
    return rc;
}