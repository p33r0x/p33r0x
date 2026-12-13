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

#include <stdio.h>
#include <string.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/core_names.h>

int main(void) {
    OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER_load(NULL, "gostprov");
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "gost2012_512", NULL);
    EVP_PKEY *g = NULL;
    EVP_PKEY_keygen_init(ctx); EVP_PKEY_CTX_set_group_name(ctx, "A"); EVP_PKEY_keygen(ctx, &g);

    unsigned char xy[128]; size_t xl = 0;
    EVP_PKEY_get_octet_string_param(g, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, xy, sizeof(xy), &xl);
    printf("raw x||y (keymgmt): %zu байт, первые 8: ", xl);
    for (int i = 0; i < 8; i++) printf("%02x", xy[i]);
    printf("\n");

    BIO *pbio = BIO_new(BIO_s_mem());
    PEM_write_bio_PUBKEY(pbio, g);
    BUF_MEM *bm; BIO_get_mem_ptr(pbio, &bm);
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO *mem = BIO_new_mem_buf(bm->data, (int)bm->length);
    mem = BIO_push(b64, mem);
    unsigned char der[512];
    int n = BIO_read(mem, der, sizeof(der));
    /* BIT STRING: offset 38 (hl=3), content offset 41: 00 04 81 80 <128> */
    unsigned char *oct = der + 45;
    int octlen = n - 45;
    printf("octet content: %d байт, первые 8: ", octlen);
    for (int i = 0; i < 8; i++) printf("%02x", oct[i]);
    printf("\n");
    if (octlen == 128) {
        printf("octet == raw x||y? %s\n", memcmp(oct, xy, 128) == 0 ? "ДА" : "НЕТ");
        printf("octet == swap(X,Y)? %s\n",
               (memcmp(oct, xy + 64, 64) == 0 && memcmp(oct + 64, xy, 64) == 0) ? "ДА" : "НЕТ");
        printf("octet == reverse(raw)? %s\n", memcmp(oct, xy, 0) == 0 ? "" : "");
        /* byte-wise: first octet byte vs first/last xy byte */
        printf("oct[0]=%02x xy[0]=%02x xy[127]=%02x\n", oct[0], xy[0], xy[127]);
    }
    return 0;
}