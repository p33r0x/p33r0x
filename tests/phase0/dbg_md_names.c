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

/* Debug: which names EVP_MD_fetch resolves in gostprov. */
#include <stdio.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/err.h>

static void try_fetch(const char *label, const char *name, const char *pq) {
    EVP_MD *md = EVP_MD_fetch(NULL, name, pq);
    if (md) {
        printf("  OK   %-40s pq=%s\n", label, pq ? pq : "(null)");
        EVP_MD_free(md);
    } else {
        printf("  FAIL %-40s pq=%s\n", label, pq ? pq : "(null)");
    }
}

int main(void) {
    OSSL_PROVIDER *def = OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER *prov = OSSL_PROVIDER_load(NULL, "gostprov");
    printf("default loaded: %s, gostprov loaded: %s\n",
           def ? "yes" : "no", prov ? "yes" : "no");

    const char *names[] = {
        "md_gost12_512", "md_gost12_256",
        "streebog512", "streebog256",
        "id-tc26-gost3411-12-512", "id-tc26-gost3411-12-256",
        "1.2.643.7.1.1.2.3", "1.2.643.7.1.1.2.2",
        "gost3411-12-512", "GOST R 34.11-2012 with 512 bit hash",
    };
    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); i++) {
        try_fetch(names[i], names[i], "provider=gostprov");
        try_fetch(names[i], names[i], NULL);
    }
    ERR_clear_error();
    OSSL_PROVIDER_unload(prov);
    if (def) OSSL_PROVIDER_unload(def);
    return 0;
}