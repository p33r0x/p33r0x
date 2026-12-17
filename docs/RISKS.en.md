# p33r0x — risk assessment

> Русская версия: [RISKS.ru.md](RISKS.ru.md)

Date: 2026-12-09; updated 2026-12-13 (added R25–R28: the quantum threat, the
crypto-suite downgrade, identity continuity during migration, the complexity of
the hybrids — see PLAN §3.7 and docs/VERSIONING.en.md). Based on the factual
verification of the development environment (§0) and the analysis of the chosen
stack (PLAN.en.md).
Likelihood scale: low / medium / high / confirmed; impact: low / medium /
high / critical.

---

## 0. Facts verified on the machine (2026-12-09)

| What | Result |
|---|---|
| libgcrypt 1.12.5 (installed) | Streebog-256/512 ✅, GOST 28147-89 ✅, HMAC-Streebog ✅; **no** GOST R 34.10-2012 (signatures), **no** Kuznechik/Magma (34.12-2015), **no** VKO |
| OpenSSL 4.1.1 (installed) | no GOST providers or ciphers (315 algorithms — not a single GOST) |
| Botan 3.14.1 (in the Gentoo tree) | no GOST suite (repository search: 0 hits for Streebog/GOST) |
| dev-libs/gost-engine 3.0.5 (in the Gentoo tree) | the CryptoPro reference implementation for OpenSSL; an OpenSSL 3.4+/4.x provider; the licenses are Apache-2.0/CC0; the ebuild is already adapted to OpenSSL 4 (ENGINE removed → provider only); covers 34.10-2012/2015, Streebog, Kuznechik, Magma, VKO, 28147, TLS-GOST |
| Tools | GCC 16.2.1, CMake 4.3.6; cross-building for Android via the NDK is possible |

**The main conclusion:** none of the installed or available libraries, except
gost-engine, covers the whole GOST suite the project needs. This determines the
crypto risks below and makes gost-engine the candidate №1.

---

## 1. Risk register

### A. Cryptography

| ID | Risk | Likelihood | Impact | Mitigation |
|----|------|----------|---------|-----------|
| R1 | gost-engine is tightly bound to the OpenSSL version (4.x removed the ENGINE API — the ebuild is already patched) | medium | medium | pin the version; prefer variant A (vendor the primitives, PLAN §3.2) — then we are independent of OpenSSL altogether |
| R2 | our own 34.10-2012 + VKO implementation (if we do not take gost-engine): errors in the elliptic operations, non-constant time, incorrect VKO | high (if writing it ourselves) | critical | last resort only; do not write from scratch — base it on the gost-engine code (Apache-2.0); the official test vectors (Р 50.1.110 etc.); review; fuzzing |
| R3 | Android: the system stack is BoringSSL, the OpenSSL provider does not work there | confirmed (a platform limitation) | high | variant A: a static build of the gost-engine primitives via the NDK — one code for all platforms; variant B: a static build of OpenSSL+gost via the NDK |
| R4 | ~~VKO is absent from every library~~ Clarified in Phase 0: gost-engine exports ECDHE but returns the raw X-coordinate without a KDF; the full VKO (Р 50.1.113) is an internal function, unavailable through the provider API | confirmed (an API fact) | medium (lowered) | accepted: ECDH + our Streebog KDF bound to the transcript (stronger than a blind VKO); authentication by a transcript signature; the official VKO vectors (test_derive.c in the engine sources) — for cross-checking when vendoring VKO_compute_key |
| R5 | Kuznechik-CTR + Streebog MAC — our own construction (there is no standard GOST AEAD) | medium | high | Encrypt-then-MAC — a proven paradigm; tests for tampering/corruption/replay; the nonce is strictly monotonic within a session, reuse is forbidden by the protocol; review before v1.0 |
| R6 | non-GOST elements sneak into the project (AES in SQLCipher, X25519 etc.) — the "GOST-only" requirement gets diluted | medium | medium | the policy in `docs/CRYPTO.md`: what is GOST, what is not, and why; a CI check of the dependency list. The PQ suites (R25) — the only documentable exception, the decision in Phase v2 |
| R7 | Kuznechik/34.10 performance on weak ARM devices | low | low | the benchmark in Phase 0 (x86_64 + ARM64 emulation); moderate file chunks; if needed — tables/intrinsics later |
| R25 | the quantum threat (Shor): a quantum computer breaks the 34.10 signatures and ECDH — the identity and the secret derivation become compromisable; "store-now-decrypt-later" for records with a long TTL | medium (a 5–15 year horizon, but the keys live long) | critical | the crypto suites and versioning are built in from v1 (PLAN §3.7, docs/VERSIONING.en.md): swapping the primitives without breaking the protocol; the migration — a hybrid GOST+PQ bridge (double signature, double KEM), then PQ-only; Streebog/Kuznechik are quantum-resistant (Grover: 512→256, 256→128 — acceptable); key rotation via cross-signed certificates |
| R26 | a downgrade attack on the crypto-suite negotiation: a MITM forces the peers to work on a weak/old suite | low (requires a MITM, and it is already limited by the fingerprint check) | high | the suite list and the choice are inside the signed handshake transcripts (a substitution is caught by the A/B signatures); no common suite — refuse (fail-closed), no implicit fallback; the downgrade-attack tests — in Phase 1 |
| R27 | identity continuity during migration: changing the key/suite changes the fingerprint — the contacts and DHT records "lose" the user | high (with any rotation) | high | the fingerprint is bound to the suite (distinguishability); rotation via a cross-signed RotationCert (signed by the old key the contact already trusts); a rotation chain; a transition period with two valid keys; a UI confirmation of the safety-number change |
| R28 | the complexity of the hybrid PQ suites: the double signatures/KEM grow the key and handshake sizes, two sets of test vectors, the risk of a composition error (joining the secrets) | medium (when we get to v2) | medium | the hybrid is a temporary bridge, not the end point; the secret composition only through a KDF (a proven paradigm, not a "byte-wise join"); the official ML-KEM/ML-DSA vectors (FIPS 203/204) + cross-checking; a composition audit before adding the suite to the register; the fixed onion-cell sizes by the largest suite |

### B. Protocol and network

| ID | Risk | Likelihood | Impact | Mitigation |
|----|------|----------|---------|-----------|
| R8 | NAT traversal < 70% on real networks (symmetric NAT, CGNAT, UDP blocks) | high | medium | the onion fallback is always available; UPnP/PCP optionally; statistics collection in Phase 2; the relays as a guaranteed path |
| R9 | a shortage of relays → centralization on a handful of nodes or non-delivery | medium | high | an opt-in "help the network" in the clients; several independent bootstrap nodes; mailbox quotas; load monitoring |
| R10 | traffic analysis: timing correlation of the circuit entries/exits (against a global observer) | high | medium | v1: fixed cell sizes + padding; v2: cover traffic; an honest "what we do NOT hide" section in the documentation |
| R11 | Sybil attacks: inflating the nodes in the DHT and in the circuit selection | medium | high | every record is signed by its owner; guard nodes (the circuit entry is held longer); a per-node record limit; reputation (v2) |
| R12 | mailbox flooding: a DoS of the relays through the TTL storage | medium | medium | per-user/per-address quotas; rate limits; PoW for the mailbox write (an option, §4.3/§6.3 PLAN) |
| R13 | protocol bugs: the complexity = DHT + onion + sync + TTL + groups all at once | high | critical | a simulation network with fault injection from Phase 1; fuzzing of all parsers (envelopes, cells, DHT records); a formal spec `docs/PROTOCOL.md`; an external audit of the crypto layer before v1.0 |
| R14 | races in the multi-device synchronization (parallel writes, deduplication, ordering) | medium | medium | logical time (sender_fp, seq); idempotent sync by msg_id; the test scenarios "3 devices, different online/offline combinations" |
| R15 | groups: the fan-out O(N·devices) as the groups grow → load on the sender and the relays | medium | medium | a limit of ~32 members in v1; fan-out batching; hierarchical keys as it grows (v2) |

### C. Clients and platforms

| ID | Risk | Likelihood | Impact | Mitigation |
|----|------|----------|---------|-----------|
| R16 | Android kills the background connection (Doze, OEM-aggressive killers, the Android 13+ requirements for the foreground service) | high | high | foreground service + a visible notification; a request for the battery-optimization exceptions; reconnect with exponential backoff; mailbox buffering on the sender side; tests on real devices (including the "killed" OEM firmware) |
| R17 | key storage: different trust models of the platforms (Secret Service / KeyStore / the file fallback) | medium | medium | a unified keyring interface in core; the fallback — a password wrapper (a Streebog KDF); document the limitations of each platform |
| R18 | iOS cannot hold a constant background connection without APNs (a central point!) | confirmed | medium | iOS is outside v1, honestly documented; when it returns — wake sessions or a compromise with an intermediary |
| R19 | building Qt for Android: Gradle + CMake + NDK, signing, different ABIs, different NDK versions | medium | medium | CI APK builds from Phase 1; minimize the native dependencies (variant A from §3.2 makes this simpler); pin the NDK |

### D. Project, law, organization

| ID | Risk | Likelihood | Impact | Mitigation |
|----|------|----------|---------|-----------|
| R20 | license compatibility with GPL-3.0 | confirmed: no conflicts | — | gost-engine Apache-2.0/CC0 ✅, libgcrypt LGPL-2.1 ✅ (linking), Qt LGPL ✅, Botan BSD ✅; record in NOTICE; a CI license check |
| R21 | the legal field of the Russian Federation: the FSB notification for cryptographic means upon public distribution | not assessed | high (for a public release) | a legal consultation before the public release; the GOST algorithms are open standards, no patent risks; a possible distribution restriction |
| R22 | bus factor: the project is effectively one person | high | high | documentation as part of the code (PLAN, PROTOCOL, THREAT_MODEL, RISKS, CRYPTO); a small auditable code; the tests — a living specification |
| R23 | scope creep: calls/voice "in mind" → the v1 spread | medium | medium | the reserve fields in the protocol now (call_signal etc.), the implementation — not; the v1 checklist in PLAN §1 as the single truth |
| R24 | testing without real multi-NAT conditions gives false confidence | high | medium | a network simulator with NAT/loss/delay emulation from Phase 2; later — beta testers with different providers and devices |

---

## 2. Crypto-stack summary (the recommendation after the assessment)

1. **The base — gost-engine**: the only one covering the whole suite (34.10,
   VKO, Kuznechik, Magma, Streebog, 28147). The licenses are compatible with
   GPL-3.
2. **Variant A (recommended): vendor the primitives.** Copy the clean C code
   of the primitives into `core/crypto/gost/`, wrap it in a single C++
   interface. Pros: no dependency on OpenSSL/BoringSSL at all, one code for
   Linux/Android/(later iOS), full control and auditability. Cons: we maintain
   a fork (but the primitives from the standards — stable code).
3. **Variant B: OpenSSL + the gost-engine provider** on desktop, a static
   build via the NDK on Android. Less of our own code, but two build systems
   and a binding to the OpenSSL versions (R1, R3).
4. libgcrypt — not needed as a base (the suite is incomplete); at most — a
   source of Streebog if something unexpectedly breaks, but gost-engine
   contains it.
5. **Writing 34.10/VKO from scratch is not recommended** (R2) — only a port
   from gost-engine if A and B both fail.

---

## 3. Phase 0 checklist — status (updated 2026-12-09)

- [x] Build gost-engine 3.0.5 from the Gentoo tree — installed, the provider
      `gostprov` works (see docs/PHASE0.en.md).
- [x] The PoC: 34.10-2012 key pair generation (paramset A),
      signing/verification + the negative tests, ECDHE symmetry/determinism,
      Kuznechik-CTR roundtrip + tamper sensitivity, Streebog — all tests green
      (`tests/phase0/poc_cli.sh`, `tests/phase0/poc_vko.c`).
- [x] Assess the vendor path (A): the sources are in /var/cache/distfiles, the
      primitives are separable from the OpenSSL wrapper; the A/B decision — in
      Phase 1 (Android leans toward A).
- [ ] The benchmark: Kuznechik and 34.10 on x86_64 and ARM64 — deferred to
      Phase 1 (not a blocker).
- [x] The choice is fixed in PLAN.en.md §3.2: gost-engine; A (vendor) primary,
      B (the provider) fallback for desktop.

**The Phase 0 finding (important for the protocol):** the provider's ECDHE
returns the raw X-coordinate (64 bytes for the 512-bit curve) without a KDF;
the full VKO is unavailable through the API. The decision: ECDH + our
Streebog KDF bound to the transcript, authentication by a transcript signature
— see PLAN §3.1/§3.4 and docs/PHASE0.en.md.

---

## 4. Summary: the top-5 risks requiring attention first

1. **R2/R4 — the correctness of the crypto layer** (our own or a port): test
   vectors only, two independent implementations for cross-checking, review.
   Mitigated in Phase 0.
2. **R16 — the background connections on Android**: the main reason for
   "the messenger does not deliver" in practice. Foreground service + tests on
   real devices.
3. **R8/R9 — reachability without a central server**: the NAT traversal
   statistics and the live relays from the very beginning (Phases 2–3),
   otherwise the project turns into "a messenger with one server".
4. **R13 — the bugs of a complex protocol**: simulation + fuzzing from
   Phase 1, do not postpone.
5. **R21 — the legal field**: decide before the public distribution, not
   after.