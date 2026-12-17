# Phase 0 — the GOST stack verification results

> Русская версия: [PHASE0.ru.md](PHASE0.ru.md)

Date: 2026-12-09. Verified on the development machine (Gentoo, OpenSSL 4.1.1,
gost-engine 3.0.5 from the Gentoo tree, GCC 16.2.1).

## Result: gost-engine (the `gostprov` provider) works, everything needed is available

| Primitive | Status | How |
|---|---|---|
| 34.10-2012 key generation (256/512) | ✅ | `EVP_PKEY_CTX_new_from_name("gost2012_512")` + the **mandatory** paramset |
| 34.10-2012 + Streebog-512 signing/verification | ✅ | `EVP_DigestSign/Verify` (the signature is 128 bytes) |
| Streebog-256/512 | ✅ | `EVP_MD_fetch("md_gost12_512"/"md_gost12_256")` |
| Kuznechik-CTR/CBC/ECB/CFB/OFB | ✅ | `EVP_CIPHER_fetch("kuznyechik-ctr")` etc. |
| Magma-CBC/CTR | ✅ | the same |
| Secret derivation (ECDHE) | ✅* | `EVP_PKEY_derive` — but see the finding below |
| TLS-GOST (TLS 1.2/1.3) | ✅ (not used) | the provider supports it |

Tests (all green, 2026-12-09):
- `tests/phase0/poc_cli.sh` — Streebog, Kuznechik-CTR/CBC, Magma, the negative
  tests;
- `tests/phase0/poc_vko.c` — key generation, ECDHE symmetry/determinism,
  signing + the negative tests, the Kuznechik-CTR roundtrip + tamper
  sensitivity, Streebog determinism, the PEM export. Build:
  `gcc -O2 -Wall tests/phase0/poc_vko.c -lcrypto -o poc_vko`.
- `tests/phase0/dbg_md_names.c` — a debug program: which names `EVP_MD_fetch`
  resolves (the results below).

## The main finding: the provider's ECDHE is not a full VKO

`gost_prov_keyexch.c::ecdhe_derive` computes the ECDH with a fixed UKM={1}
and returns **only the X-coordinate** of the shared point (64 bytes for the
512-bit curve), without a KDF. The full VKO (the key-agreement procedure) per
Р 50.1.113 (`VKO_compute_key` = ECDH + the Streebog hash, the Р 50.1.113-2016
A.9/A.10 vectors — in `test_derive.c` of the engine sources) is an internal
function, **not exported** through the provider API (the ENGINE API was removed
in OpenSSL 4, the ebuild is built with the provider only).

**The decision for the protocol (taken):**
1. The secret = the ECDH X-coordinate (equivalent to a VKO with our KDF).
2. Our Streebog-based KDF, **bound to the handshake transcript** (protection
   against reusing the key in another context — stronger than a blind VKO).
3. The authentication — by an identity-key signature over the transcript (the
   SIGMA/Noise model: ECDH for secrecy, the signature for authentication).
4. The official VKO vectors from `test_derive.c` are kept in the repo — they
   come in handy for cross-checking if we decide to vendor `VKO_compute_key`.

## The provider API pitfalls (to record for core)

1. **The paramset is mandatory for the key generation.** Without
   `EVP_PKEY_CTX_set_group_name(ctx, "A"|"B"|"C")` (or the `paramset`
   parameter) `keymgmt_gen` silently returns NULL. The `genpkey` CLI does not
   pass the paramset (`-provparam "paramset=A"` did not work) — **generate the
   keys programmatically only**.
2. **The `provider=gostprov` property query does not match** — the provider is
   looked up by its display name ("OpenSSL GOST Provider"), not by the module
   name. The GOST algorithm names are unique system-wide — using `pq=NULL` is
   safe.
3. **Fetch the hashes by their canonical names** `md_gost12_512` /
   `md_gost12_256` (or the OIDs `1.2.643.7.1.1.2.3/.2`). The `streebog*`
   aliases are not resolved by either `EVP_MD_fetch` or `openssl dgst` (only
   `openssl list` shows them).
4. **Load the `default` provider explicitly** (or do not unload it): the
   provider's keygen internally pulls the CTR-DRBG from the default provider,
   otherwise `rng error: unable to fetch drbg`.
5. Kuznechik: the key is 32 bytes, the IV/nonce is 16 bytes; CTR is a stream
   (the length is preserved), the sensitivity to a bit tamper is confirmed.
6. A 34.10-2012 (512 bit) signature = 128 bytes; the raw public key (x||y) =
   128 bytes for the 512-bit curve; the DER/PEM add the algorithm tags.

## What's next (the Phase 0 checklist from RISKS.en.md — status)

- [x] Build gost-engine from the Gentoo tree — installed (`emerge`, the
      provider `/usr/lib64/ossl-modules/gostprov.so`).
- [x] The PoC of all primitives against the official vectors / the negative
      tests — `poc_cli.sh` + `poc_vko.c`, all green.
- [x] Assess the vendor path (A): the engine sources are in
      `/var/cache/distfiles/`, the primitives are separable from the
      OpenSSL wrapper (the provider is a wrapper over the engine code); the
      A/B decision — in Phase 1 (on Linux both work; Android leans toward A).
- [ ] The benchmark of Kuznechik and 34.10 on x86_64 and ARM64 — deferred to
      Phase 1 (not a blocker).
- [x] The choice is fixed: gost-engine; the integration — variant A (vendor)
      as the primary, B (the provider) as the desktop fallback.

## Key import/export (the Phase 1 result, started)

The provider's keymgmt **has no IMPORT function** (only gen/get_params/load) —
the key import is possible only through the decoders (PKCS#8 /
SubjectPublicKeyInfo). Established and implemented in `core/crypto/gost.cpp`:

- **The public key wire format**: raw x||y, 128 bytes (X_le||Y_le,
  little-endian) — what `OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY` returns. Compact
  and stable.
- **Importing a foreign public key**: the manual SPKI DER construction in the
  **provider's exact shape** (otherwise the decoder rejects with "No supported
  data to decode"): the AlgorithmIdentifier contains the key OID + the
  **parameters** (the paramset A OID + the Streebog-512 OID), the key is
  wrapped in an **OCTET STRING** (`04 81 80`) inside a BIT STRING (`00` +
  OCTET STRING + 128 bytes). 173 bytes total; verified against the output of
  the provider's own encoder. Implementation: `build_spki()`.
- **The private key**: PEM/PKCS#8 via `PEM_read_bio_PrivateKey` /
  `PEM_write_bio_PrivateKey`.
- **OSSL_ENCODER_to_bio does not work for the SPKI DER** (even for Ed25519) —
  not used; the export only through the keymgmt parameters and PEM.

## References in the engine sources (useful)

- `test_derive.c` — the official VKO vectors (Р 50.1.113-2016 A.9, A.10).
- `gost_ec_keyx.c::VKO_compute_key` — the VKO implementation (if we vendor).
- `etalon/` — the reference implementations / the primitive vectors.