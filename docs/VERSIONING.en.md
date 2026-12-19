# p33r0x — protocol versioning and crypto agility

> Русская версия: [VERSIONING.ru.md](VERSIONING.ru.md)

Status: the design is fixed as of 2026-12-13 (PLAN §3.7). The infrastructure
implementation — in Phase 1 (before the first release tag, while the wire
format is not yet fixed by the outside world). It removes the need to break
compatibility in the future.

---

## 1. Purpose and principles

The protocol must allow **replacing any crypto primitives** (signatures,
KEM/secret derivation, hash, AEAD, KDF) without breaking the protocol, the
identity and the stored artifacts — first of all for the possible transition to
post-quantum cryptography (PQ), but the mechanism is universal: replacing
Kuznechik with another cipher, Streebog with another hash, etc.

Principles:

1. **Two independent version axes**: the protocol version (the wire-format
   semantics) and the crypto-suite version (which algorithms). They change
   independently.
2. **The suite agreement is inside the signed transcript.** The algorithm
   choice cannot be substituted on the way (protection against a downgrade of
   the crypto level).
3. **Fail-closed**: an unknown suite/version is an error, not "a silent
   fallback to something weaker by default".
4. **The artifacts are self-documenting**: everything that outlives the
   session (DHT records, mailbox, certificates, sync blobs, file manifests)
   carries its own `ver` and `suite_id` — the old artifacts stay verifiable
   after the migration.
5. **Readers support all past versions; writers — the new one.** Removing
   support is an explicit decision recorded in this document, not a "silent"
   choice.

---

## 2. Version axes

| Axis | Type | Where | What it changes |
|---|---|---|---|
| `protocol ver` | u8 | the envelope (AAD[0]), the handshake (`ver` in the transcript), the artifacts | the wire-format semantics: the field layout, the message-type sets |
| `suite id` | u16 | the handshake (negotiation), the artifacts (`suite_id`), the key container | the crypto suite: the algorithms and their parameters |

Versioning rules:

- **Additive changes** (new optional fields with an explicit length, new
  message types, new suites) do not require a `protocol ver` change.
- **Breaking changes** (reordering/redefining existing fields) — only with a
  `protocol ver` bump. Nodes that receive an envelope/message with an unknown
  **major** version reject it with an error (fail-closed); unknown
  **minor** additive sections with a length — are ignored.
- The protocol version in the handshake is passed explicitly (`ver`) and is
  part of the transcript — a version mismatch between the peers = an explicit
  error, without "negotiating down".

### 2.1 Wire versions of the bootstrap/relay protocols

For the session protocols (handshake, envelope) the rules of §2 above apply.
The bootstrap and relay protocols carry the version as the first byte of the
frame/packet (addr-echo — after the magic u32, which is the protocol
identifier):

| Protocol | Where the version lives | Mismatch behaviour |
|---|---|---|
| DHT-RPC | first byte of request/response | explicit error ErrorUnsupportedVersion + close |
| Rendezvous | first byte of every frame | explicit error ErrorUnsupportedVersion + close |
| addr-echo | the byte after the magic u32 | the request is ignored (+ a server-side log) |
| ARQ / punch | first byte of the datagram | the datagram is ignored |
| DNS-seed manifest | first byte | the manifest is rejected (empty list) |

Acceptance rule: `kMinSupportedProtocolVersion <= v <= kProtocolVersion`
(now 1..1). `v` above the current one — "too new" (the peers have not
upgraded yet); `v` below the minimum — "marked unsupported". The recipient
rejects both cases (fail-closed).

**A malformed packet is not a version.** A structurally broken frame (short
header, garbage) gets no answer at all: the server closes the connection or
ignores the datagram (DDoS / noise protection). The explicit
UnsupportedVersion error is sent only to a structurally correct frame whose
version is outside the acceptance window: the peer is not an attacker but a
node that simply must upgrade. Over UDP (addr-echo, ARQ, punch) there is no
error datagram: the answer format follows the request's version, and a node
on a retired version may not understand an error in ours — silence + a
server-side log is the honest signal.

Evolution discipline (stricter than §2 for these protocols — their parsers
are dispatched by the version byte):

- **Additive change** (a new message type, a field appended at the end) —
  bump `kProtocolVersion`; packets of the old version are still accepted
  (the minimum does not change). The "understands all lower" rule holds only
  for changes that append data at the end.
- **Breaking change** — bump `kProtocolVersion` and raise
  `kMinSupportedProtocolVersion` (the old versions are "marked
  unsupported"). Raising the minimum happens only after every node has
  upgraded — the network is closed (one ebuild), so the rollout is
  controlled.

---

## 3. Crypto-suite registry

A **crypto suite** (in the code — `suite`) = a named numbered set of algorithms
defining:

- the identity signature algorithm (and the parameters, the signature size);
- the shared-secret derivation algorithm (KEM/ECDH, the secret size);
- the hash (fingerprints, MAC keys, file/chunk hashes);
- the AEAD (cipher + mode + MAC, the nonce/tag sizes);
- the session KDF (the HKDF variant + the domain info string);
- the key-container KDF (the PBKDF variant, the container format);
- the rule of deriving the fingerprint from the public key.

The ID registry (u16):

| Range | Purpose |
|------|---|
| `0x0000` | reserved (an invalid value) |
| `0x0001..0x00FF` | the GOST family |
| `0x0100..0x01FF` | hybrid GOST+PQ (the migration bridge) |
| `0x0200..0x02FF` | PQ-only |
| `0xF000..0xFFFF` | experimental/private (tests only) |

The suite registry (filled in as the suites appear):

| ID | Name | Signature | KEM | Hash | AEAD | Session KDF | Status |
|---|---|---|---|---|---|---|---|
| `0x0001` | GOST-512-V1 | 34.10-2012, 512 bit, paramset A | ECDH 34.10 (X-coordinate) | Streebog-512/256 | Kuznechik-CTR + HMAC-Streebog-512 (EtM) | HKDF-Streebog-512 | **current (v1)** |
| `0x0002` | GOST-256-V1 (candidate) | 34.10-2012, 256 bit | ECDH 34.10-256 | Streebog-512/256 | Kuznechik-CTR + HMAC-Streebog-512 | HKDF-Streebog-512 | candidate (PLAN §13, question 2) |

**Future (hybrid/PQ) suites are not fixed in advance.** The concrete algorithm
set for `0x01xx`/`0x02xx` will be defined when the standards and libraries
mature (the open question PLAN §13.11): today there are no PQ-GOST variants —
they are in development; the international candidates (ML-KEM/ML-DSA,
FIPS 203/204) are listed only as examples. A suite enters the registry when it
is implemented and passes the test vectors; until then the ID ranges are
simply reserved.

The session-KDF info string is bound to the suite: `"p33r0x v1 session keys"` —
every future suite gets its own domain string (separation), so the keys of
different suites never intersect.

---

## 4. Handshake: the suite agreement

The handshake extension (introduced **before the first release**, i.e. inside
v1):

```
hs_init:  { ver, ikpub, epkpub, nonce,
            suites: [u16; N]   // the initiator's suite list, N <= 16, in decreasing priority
            sig_A }
transcript_1 = kHsInit || ver || ikpub_A || epkpub_A || nonce_A || suites

hs_resp:  { ver, ikpub, epkpub, nonce,
            suite: u16         // the responder's choice
            sig_B }
transcript_2 = transcript_1 || sig_A || kHsResp || ver ||
               ikpub_B || epkpub_B || nonce_B || suite
```

Guarantees:

- `sig_A` covers A's suite list → the list cannot be substituted/trimmed on
  the way;
- `sig_B` covers B's choice (and the whole transcript_1, including A's list) →
  the choice cannot be substituted;
- A checks: `suite ∈ suites_A`; B checks: `suite ∈ suites` from the signed
  transcript_1;
- no common suite → `ProtocolError`, the connection is rejected
  (**fail-closed**, no implicit fallback to a weaker suite);
- **the suite is fixed for the whole life of the session.** Changing the
  crypto suite — only through a new handshake (a new session); the ratchet
  (ratchet_epoch) does not change the suite.

Compatibility: a node knowing only `0x0001` and a node with an extended list
agree on `0x0001` — the old nodes work with the new ones unchanged (the suite
list is an additive field; until it is introduced in the v1 code, the "default
suite `0x0001`" rule applies, which is equivalent to a one-suite list).

---

## 5. Self-documenting artifacts

The live session envelopes do **not** carry the `suite_id` (the suite is known
from the session context; a byte saving, the relay does not care anyway). But
everything that outlives the session or is stored/forwarded as records carries
`ver: u8 || suite_id: u16` and is signed by the key of the corresponding
suite:

| Artifact | Format changes |
|---|---|
| the user descriptor / DHT records | the `ver`, `suite_id` fields; the signature by the key of this suite |
| the name-service records | the same |
| the device certificate | the canonical body: `ver(1)=2 || suite_id(2) || device_pub || identity_fp || issued_at` (the body-version bump — a demonstration of the §2 rule) |
| the device/key revocation | `ver`, `suite_id`, the signature by the old key |
| the mailbox messages | the sealed envelope + the metadata `{ver, suite_id, ttl}` |
| the sync blobs between devices | `{ver, suite_id, epoch}` per blob |
| the file manifests | `{ver, suite_id, chunk_size, chunks[], total}` — the chunk hashes are computed by the hash of **this suite** |
| the rotation certificates (§6) | a separate format, see below |

The rule: **the recipient always knows which key and which hash to verify the
record with** — from its own `suite_id`. This allows verifying both the old
records (with the old key) and the new ones (with the new key) simultaneously
after the migration.

---

## 6. Identity versioning and key rotation

The fingerprint is bound to the key; when the identity algorithm/key changes,
the fingerprint changes — this is unavoidable. The continuity mechanism:

1. **The fingerprint is bound to the suite** (a derivation change, introduced
   in Phase 1 before the release): `fp = Streebog-512(suite_id_le ||
   pub_encoded)[0:32]` instead of `Streebog-512(pub_raw)[0:32]`. The
   fingerprints of different suites are distinguishable and do not collide;
   the display format (base32 + checksum) does not change.
2. **Rotation via a cross-signed certificate** (the standard key-rollover
   trick):

```
RotationCert: { ver: u8,
                old_fp: 32, new_fp: 32,
                new_suite: u16, new_ikpub: <pub of the new suite's key>,
                ts: u64 (unix-ms),
                sig_old: the signature of the OLD identity key }
```

   Published in the DHT (with a TTL) and sent to the contacts/devices.
3. **The acceptance rule**: a contact accepts the rotation only if `sig_old`
   is valid by the key the contact already trusts; the rotation chain can be
   long (old key → intermediate → new), every transition is verified
   separately.
4. **The UI confirmation**: on the first acceptance of a rotation the client
   shows the safety-number change (the fingerprint changes — the user must
   notice it).
5. **The transition period**: the old key stays valid until an explicit
   revocation / TTL expiry; the contacts keep both records. The devices
   synchronize the rotation over their own sync line (§7.2 PLAN).

The same rule extends to the **device keys**: when the identity suite changes,
the device issues a new device certificate, signed by the new identity key
after the contacts have accepted the rotation.

---

## 7. The key container (keystore)

The current format is already versioned: `magic "P33R0XKEY" + version(1) +
kdf_id(1) + iterations + salt + nonce + AEAD(PEM)`. Rules for the future:

- `kdf_id` is extended by a container-KDF registry (1 =
  PBKDF2-HMAC-Streebog-512; future: 2 = PBKDF2-HMAC-SHA3-512 etc. — if the
  §9 policy allows them);
- `aead_suite_id` is added (which AEAD packed the PEM) — the reader
  dispatches on `kdf_id`/`aead_suite_id`;
- **the reader supports all past container versions** (a container created in
  v1 must open 10 years later); the writer uses the latest version;
- the container version is a u8, a bump only on breaking changes.

---

## 8. The onion layers and groups (placeholder sections for Phases 3/5)

- **Onion (Sphinx-like)**: the layer keys and the cells are bound to the suite
  of the circuit establishment; the cell format contains `ver`. The PQ-KEMs
  grow the public-key/ciphertext size of a layer (e.g. ML-KEM-1024: ~1.5 KB +
  ~3 KB) — the fixed cell sizes and padding must cover **the largest** suite;
  the decision — in Phase 3 with benchmarks. Open question: whether to use a
  separate fixed suite for the onion (independent of the session one) — it
  would simplify the cells.
- **Groups (basic in v1)**: the group descriptor carries the `suite_id` (the
  suite of the group creation); the group-key rotation (v2) goes through the
  same cross-signed-certificate mechanism as §6.

---

## 9. The migration path to post-quantum cryptography

The quantum threat (Shor) breaks the **34.10 signatures and ECDH**; the hash
(Streebog) and the block cipher (Kuznechik-256) degrade only quadratically
(Grover: 512→256 and 256→128 bits of quantum security — acceptable). So the
PQ migration touches first of all the signature and the secret derivation.

Step by step:

1. **Now (Phase 1)**: the suite infrastructure in the code — the registry, the
   `suites` field in the handshake, the `suite_id` in the artifacts, the
   rotation certificates, the fingerprint bound to the suite. The wire format
   is fixed already with this machinery.
2. **v2 — the hybrid bridge** (the suites `0x01xx`): the signatures — double
   (GOST + the chosen PQ signature, BOTH are verified), the KEM — double
   (ECDH-GOST + the chosen PQ-KEM, the secrets are combined by a KDF). The
   concrete PQ algorithms are not pre-decided — they will be chosen at the
   moment of migration (§13.11 PLAN); the PQ-GOST variants are also in
   development. The hybrid is safe while **at least one** of the families is
   not broken — it is a bridge for the period of the PQ standards and
   libraries maturing.
3. **PQ-only** (`0x02xx`) — after the ecosystem matures and is audited; the
   GOST suites remain an option for deployments with a GOST-purity
   requirement.
4. **The GOST-purity policy (RISKS R6)**: the PQ suites — a documentable
   exception from "GOST-only", the decision is made in Phase v2 by a separate
   `docs/CRYPTO.md` section; the hybrids keep the GOST leg, which softens the
   conflict.

The choice of the concrete PQ algorithms — the open question PLAN §13.11 (the
international candidates ML-KEM/ML-DSA are listed only as examples; the
PQ-GOST variants are currently in development); the suite mechanism does not
depend on the choice: a new suite = a new registry row + implementation +
test vectors.

---

## 10. Code state: what exists and what to add (Phase 1)

Already reserved/implemented:

- `ver` in the envelope (AAD) and in the handshake transcript;
  `kProtocolVersion = 1`;
- the `ratchet_epoch` field in the payload (v1 = 0);
- the key container: version + `kdf_id` + iterations;
- the session-KDF domain info string.

Implemented in Phase 1 (before the release tag — compatibility is not broken):

- [x] `core/protocol/suite.h` (+ `.cpp`): `SuiteId` (u16), the constant
      `kSuiteGost512V1 = 0x0001` (the numeric value — in `crypto`, so the
      fingerprint can bind it; in protocol — an alias for the registry),
      `SuiteDescriptor` (the algorithms, the field sizes), the registry
      `find_suite`/`supported_suites`;
- [x] handshake: the `suites` field in `HandshakeInitMsg`, `suite` in
      `HandshakeRespMsg`, their inclusion into transcript_1/transcript_2, the
      agreement and the §4 checks (fail-closed when there is no common suite;
      a substitution of the list/choice is caught by the signatures);
- [x] session: the KDF info string is taken from the suite descriptor
      (`derive_keys`); `suite_id()` on Session (from `SessionKeys::suite`);
- [x] fingerprint: `Streebog-512(suite_id_le || pub)[0:32]` (§6.1) in
      `KeyPair::fingerprint(suite_id = kSuiteGost512V1)` + the display
      unchanged;
- [x] device_cert: `suite_id` in the canonical body (the body version 2),
      the `ver` bump;
- [x] RotationCert: `core/identity/rotation_cert.{h,cpp}` — the structure,
      creation, verification (sig_old + the new_fp self-consistency under the
      new_suite), serialization (§6.2);
- [x] tests: the suite agreement, the refusal when there is no common suite,
      the substitution of the list/choice (caught by the signatures), the
      empty suite list, the rotation certificate (valid/forged/old key/
      mismatched new_fp).

After the v1 release any wire-format changes — only by the §2/§2.1 rules