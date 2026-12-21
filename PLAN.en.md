# p33r0x — detailed development plan

> Русская версия: [PLAN.ru.md](PLAN.ru.md)

A P2P messenger with end-to-end encryption on GOST cryptography and onion routing.
Nodes are either clients or relays. A client can have several devices,
they synchronize messages automatically. Undelivered messages have a TTL.

Document status: plan v0.3 (2026-12-13: protocol versioning and crypto agility
added — §3.7, docs/VERSIONING.en.md; 2026-12-09: decisions fixed —
groups in v1, GPL-3.0 license, TTL 7 days by default, the direction of the
crypto library).
Everything marked **[decide]** requires a choice before implementation starts.
The full risk register is in `docs/RISKS.en.md`.

---

## 1. Goals and non-goals

### Goals (v1)
- Fully P2P: no central server, no single point of failure, no central user database.
- E2E encryption on GOST algorithms only (signatures, hash, block cipher, key agreement).
- Protocol versioning and crypto agility: replacing crypto primitives (including a
  migration to PQ) without breaking the protocol or identity — the mechanism is
  built in from v1 (§3.7, docs/VERSIONING.en.md).
- Hiding network addresses: routing through relay chains (a variation of onion routing).
- Relays: any user can run a relay node.
- Multi-device: several devices of one user, automatic
  synchronization of message history between them.
- Name service: human-readable name -> user key (without a central registry).
- TTL for undelivered messages (and for records in the network).
- Group chats (basic: invite, fan-out to every device, group key rotation).
- Clients: Linux (Qt), Android (Qt). iOS — optional, later.
- v1 data: text and files. Calls/voice — reserved in the protocol (message types,
  channels) but not implemented.

### Non-goals (v1)
- Calls, voice/video messages (implementation later; the protocol — with headroom).
- Groups > N participants with optimization (basic groups — yes, "forums" — no).
- Anonymous mode "everything through onion, always" as the only one — it will be
  an option, not mandatory.
- Legal/commercial issues (licenses, FSB notifications) — recorded as a risk, §12.

---

## 2. Architecture overview

```mermaid
graph TD
    subgraph Пользователь A
        A1[Клиент Linux / Android]
        A2[Другое устройство A]
    end
    subgraph Сеть
        D[DHT-оверлей: поиск пиров и записей]
        R1[Ретранслятор 1]
        R2[Ретранслятор 2]
        R3[Ретранслятор 3]
    end
    A1 -->|прямое UDP-соединение или circuit| R1
    R1 --> R2 --> R3
    R3 --> B1[Клиент B]
    A1 -.->|записи: дескрипторы, имена| D
    B1 -.-> D
```

Components:

| Component | What it is | Language |
|---|---|---|
| `core` | library: crypto, i18n, protocol, DHT, onion, sync, storage | C++20 |
| `daemon` | background process (network stack + DB); GUI and utilities connect to it | C++20 |
| `qt-client` | Linux/Android/iOS GUI on Qt 6 | C++/QML |
| `relayd` | relay daemon (headless) | C++20 (same core) |
| `p33r0x-ctl` | CLI for debugging and automated tests | C++20 |

Key principle: **the whole protocol and crypto live in `core`, with no Qt dependencies.**
The Qt client and relayd are thin shells. This gives portability (Android/iOS) and
lets the protocol be tested without a GUI.

---

## 3. Cryptographic stack (GOST)

### 3.1 Algorithms

| Task | Algorithm | Parameters |
|---|---|---|
| Signature (identity, DHT records, device certificates) | GOST R 34.10-2012/2015 | 512-bit curve **[decide: 256 or 512]** |
| Hash (ID, fingerprints, MAC keys, file hashes) | GOST R 34.11-2012 (Streebog) | 512 bits; fingerprint — truncated to 256 |
| Symmetric cipher (message data, tunnels) | GOST R 34.12-2015 "Kuznechik" | 256-bit key, CTR mode |
| MAC | Streebog based on the HMAC construction (Encrypt-then-MAC) | 256-bit tag |
| Shared-secret derivation (sessions, onion layers) | ECDH on the 34.10-2012 curve (provider ECDHE) + our KDF on Streebog | 512-bit X-coordinate → KDF → 256-bit keys |

Rationale:
- "Kuznechik" (128-bit block) instead of "Magma" (64-bit block) — more modern,
  faster on 64-bit platforms, fewer birthday-bound risks at large volumes.
- There is no standard GOST AEAD mode, so we apply the proven
  **Encrypt-then-MAC** scheme: `Kuznechik-CTR(key, nonce) || MAC-Streebog(key2, nonce||ct)`.
  Nonce = (session_id, counter), strictly monotonic, nonce reuse forbidden.
  **[decide]**: also consider hand-rolled/stdlib AEAD candidates ("Maestro" etc.),
  but the EtM construction is the base plan.
- Secret derivation (result of Phase 0, see docs/PHASE0.en.md): the gost-engine
  provider exports ECDHE, which returns the **raw X-coordinate** of the ECDH point
  (64 bytes for the 512-bit curve) without a KDF; the full VKO (key-agreement
  procedure) per Р 50.1.113 is an internal function of the
  engine and is not exported through the provider API. Therefore: ECDH + **our
  KDF on Streebog, bound to the transcript** (an auditable layer, equivalent to the
  VKO with our KDF and protection against reuse in another context), authentication —
  by signing the transcript with the identity key (SIGMA/Noise model). The official
  VKO test vectors (Р 50.1.113-2016 A.9/A.10) are in the engine's sources
  (test_derive.c) — we keep them for cross-checking.

### 3.2 Implementation library — review results (2026-12-09)

Checked on the development machine (Gentoo, GCC 16.2, OpenSSL 4.1.1):

| Library | 34.10-2012 | Streebog | Kuznechik/Magma | VKO | Verdict |
|---|---|---|---|---|---|
| libgcrypt 1.12.5 (installed) | ❌ | ✅ 256/512 | ❌ | ❌ | incomplete: hash and 28147 only |
| OpenSSL 4.1.1 (installed) | ❌ | ❌ | ❌ | ❌ | no GOST at all |
| Botan 3.14.1 (in the Gentoo tree) | ❌ | ❌ | ❌ | ❌ | no GOST (checked by repo search) |
| **gost-engine 3.0.5** (in the Gentoo tree, CryptoPro) | ✅ | ✅ | ✅ | ✅ | **candidate No. 1** |

Conclusion: neither libgcrypt nor Botan covers the full GOST suite. The only
candidate covering everything is **gost-engine** (CryptoPro's reference implementation,
Apache-2.0/CC0 licenses — GPL-3 compatible): an OpenSSL 3.4+/4.x provider,
containing 34.10-2012/2015, Streebog, Kuznechik, Magma, VKO, 28147 and TLS-GOST.

**Phase 0 is done (2026-12-09): the provider is verified, all primitives work,
tests are green — details and API pitfalls in `docs/PHASE0.en.md`.**

Two integration options (recommendation: A as the main one, B as a desktop fallback):
- **Option A (recommended)**: vendor gost-engine's clean C primitive code
  into `core/crypto/gost/` and wrap it in a C++ interface. One codebase for
  Linux/Android/iOS, zero dependencies on the system OpenSSL/BoringSSL. Downside:
  we maintain a fork (the code is stable — the standards do not change).
- **Option B**: OpenSSL + gost-engine as a provider on desktop; on Android —
  a static OpenSSL+gost build via NDK. Downside: two build systems, coupling
  to OpenSSL versions.
- Our own 34.10+VKO implementation from scratch — only if A and B fail (high risk,
  see `docs/RISKS.en.md` R2).

Selection requirements (Phase 0 acceptance criteria):
1. All 5 primitives from §3.1 are available (or can be completed with a thin layer of < 2k lines).
2. The official test vectors (Р 50.1.110, Р 50.1.108 etc.) pass.
3. The license is compatible with the project plan (GPL/AGPL — **[decide]**).
4. It works on both x86_64 Linux and ARM64 Android (cross-build).

If the VKO is not available out of the box anywhere — implementing VKO on top of
the 34.10 primitives ("magic" chassis: the VKO C++ layer) is a small, auditable piece of code.

### 3.3 Key hierarchy

```
Идентичность пользователя (IKpub/IKpriv)  — ГОСТ 34.10-2012, 1 пара на пользователя
 ├─ Отпечаток = Str-512(IKpub), публичный ID пользователя
 ├─ Устройства: DK_d (ключ устройства), сертификат {DK_d,IKpub-подпись,ttl}
 ├─ onion-ключи: в цепочках — эфемерные (на сессию/пакет)
 └─ сессионные ключи: эфемерные, per-session (handshake §3.4)
```

- **Fingerprint**: 32 bytes = Streebog-512 of IKpub, truncated.
  Text encoding: z-base-32 with a checksum (as in Tor) — for
  convenience of dictation and "human-eye" verification.
- **User ID** = fingerprint. The name in the name service is a separate entity (§4.3).
- **Device keys**: a device has its own 34.10 pair; the device certificate is
  signed with the identity key (like Signal multi-device / Matrix device model).
  Losing a device — revoking its certificate, signed with the identity key and
  replicated in the DHT and to the devices.

### 3.4 Session establishment (handshake) — IMPLEMENTED (core/protocol)

v1 (static exchange + ephemeral, **mutual signatures** — improved relative to
the initial sketch, otherwise B could not authenticate A):

1. A -> B `hs_init`: `{A.IKpub, A.epkA (ephemeral 34.10), nonce_A, sig_A}`,
   where `sig_A = sign_A(transcript_1)`, `transcript_1 = ver‖IKpub_A‖epkpub_A‖nonce_A`.
2. B -> A `hs_resp`: `{B.IKpub, B.epkB, nonce_B, sig_B}`,
   `sig_B = sign_B(transcript_2)`, `transcript_2 = transcript_1‖sig_A‖ver‖IKpub_B‖epkpub_B‖nonce_B`
   (binding to sig_A — tighter binding).
3. Secret: `X1 = ECDH(A.epkA, B.IKpriv)`, `X2 = ECDH(A.IKpriv, B.epkB)` (X-coordinates,
   provider ECDHE) -> `secret = X1‖X2` (128 B) -> KDF HKDF/HMAC-Streebog
   (salt = transcript_2, info = "p33r0x v1 session keys", 144 B)
   -> **per-direction keys**: AB (`K_enc‖K_mac‖nonce_base`, okm[0:72)) and BA (okm[72:144)).
   Initiator: send=AB, recv=BA; responder: send=BA, recv=AB. Different keys per
   direction — no nonce collisions between directions.
4. **Fingerprint check** (MITM protection): `initiator_finish`/`responder_finish`
   take an optional `expected_peer_fp`; on mismatch — ProtocolError.
   IMPORTANT: without this check the MITM's signature is valid for ITS key — the handshake would pass.
   For unknown contacts (TOFU) the node checks the fingerprint in the UI (QR/safety number, §8.6).

Implementation: `core/protocol/handshake.{h,cpp}`; tests `tests/protocol/test_protocol.cpp`
(key agreement, rejection of a substituted signature, MITM fingerprint check).

Extension (Phase 1, before release): `hs_init`/`hs_resp` carry the list of supported
crypto suites and the choice, included in the signed transcripts — protection against downgrade
and groundwork for PQ migration (§3.7, docs/VERSIONING.en.md §4).

v2 (Phase 7): **double ratchet** (Signal-style) on top of the 34.10 primitives —
forward secrecy and post-compromise security. The v1 envelope reserves the
`ratchet_epoch` field (payload, v1=0) so as not to break compatibility.

### 3.5 Encrypted message format

```
Envelope (открытая часть):
  version, type, ttl_deadline, sender_fp, recipient_fp|group_id, msg_id (16B),
  [onion: hop-handling метка]
Payload (AEAD, см. ниже):
  ratchet_epoch, seq, plaintext | attachment_manifest, ...
```

**AEAD construction (implemented in `core/crypto`, tests green):**
`sealed = Kuznechik-CTR(K_enc, nonce, pt) || HMAC-Streebog-512(K_mac, input)[0:32]`,
MAC input = `K_enc || nonce(16) || len(aad,8 LE) || aad || len(ct,8 LE) || ct`.
K_enc is deliberately bound into the MAC input: a wrong encryption key yields a
tag error, not silent garbage on output (a test caught this). Nonce = session base,
monotonic counter; nonce reuse is forbidden by the protocol.

- `msg_id` = 16 random bytes (deduplication during sync).
- `ttl_deadline` = absolute time (UTC, ms) — relays' clocks cannot be trusted,
  so TTL in delivery sequences and in DHT records is relative, the envelope is absolute.
- Attachments: manifest `{chunk_size, chunks:[{idx, str512_hash}], total}` — each
  chunk is encrypted separately (CTR+MAC), chunk hashes in the manifest.

### 3.6 Key storage

- Private keys are **never** stored in plaintext in the DB.
- Linux: Secret Service (libsecret/KWallet) or a key file wrapped with the
  user's password. **Decision (2026-12-12): PBKDF2-HMAC-Streebog-512**
  (GOST-pure, implemented in `core/crypto`: `pbkdf2_streebog`). The iteration count
  (default 200k ≈ 2.3 s on the development machine; raised from 100k — audit
  L8) is stored in the container — it can be raised without breaking old containers. The key container
  (`core/identity/keystore`): magic+version+kdf_id+iterations+salt+nonce (aad),
  then AEAD (Kuznechik-CTR + HMAC-Streebog) over the PEM; file with permissions 0600.
  The container is versioned and will survive a KDF/AEAD change — rules in §3.7 and
  docs/VERSIONING.en.md §7.
- Android: Android KeyStore (master-key wrapper) + the same wrapped container.
- Local message DB: encrypt field by field (Kuznechik-CTR with a key from the
  container), not the whole file — so as not to keep the whole DB in memory.
  **[decide]**: SQLCipher (AES) + a GOST master-key wrapper — an acceptable compromise?

### 3.7 Protocol versioning and crypto agility (details — docs/VERSIONING.en.md)

The protocol is designed so that **any crypto primitives (signature, KEM, hash,
AEAD, KDF) can be replaced** — primarily for the migration to
post-quantum cryptography (PQ), but the mechanism is universal.

Two independent version axes:

1. **Protocol version (u8)** — wire-format semantics. Already built in: `ver` in
   the envelope (AAD) and in the handshake transcript, `kProtocolVersion = 1`, the
   `ratchet_epoch` field in the payload. Rules: additive changes (new fields with a length,
   new message types, new suites) do not change the version; breaking ones — only with a
   bump; an unknown major version — refusal (fail-closed).
2. **Crypto suite ID (u16)** — a named set of algorithms (registry in
   docs/VERSIONING.en.md §3): `0x0001` = the current GOST-512-V1 (34.10-512 +
   Streebog + Kuznechik-CTR/HMAC EtM + HKDF-Streebog); the `0x01xx` ranges are
   GOST+PQ hybrids (migration bridge), `0x02xx` — PQ-only.

Mechanisms (in detail — docs/VERSIONING.en.md):

- **Handshake**: `hs_init` carries the list of supported suites (u16[N], in
  priority order), `hs_resp` — the choice; the list and the choice are included in the signed
  transcripts → protection against downgrade; no common suite — refusal. The suite is fixed
  for the lifetime of the session; a change — only a new handshake.
- **Artifacts are self-documenting**: DHT records, mailbox, device certificates,
  sync blobs, file manifests carry `{ver, suite_id}` and are signed with the key of their
  suite — old records remain verifiable after migration.
- **Identity**: fingerprint = Streebog-512(suite_id || pub)[0:32] (bound to the
  suite); a key/suite change — via a cross-signed RotationCert (signed with the old
  key), a rotation chain, UI confirmation of a safety number change.
- **The key container** is already versioned (magic+version+kdf_id); the reader supports
  all past versions.
- **PQ migration** (v2): the quantum threat breaks 34.10/ECDH (Shor); Streebog and
  Kuznechik degrade only quadratically (Grover) — they remain in the hybrids. First
  hybrid suites (double GOST+PQ signature, double KEM, secrets combined
  with a KDF), then PQ-only. Concrete PQ algorithms are not fixed in advance —
  the choice is made at migration time (§13.11; PQ-GOST variants in development); PQ —
  a documented exception to the GOST-purity policy (RISKS R6), decided
  in docs/CRYPTO.md.
- **Onion/groups**: the circuit's layer keys and the group descriptor are bound to the suite;
  fixed cell sizes cover the largest suite (PQ-KEM is larger) — benchmarks in Phase 3.

Implementation of the infrastructure — in Phase 1, before the first release tag (checklist —
docs/VERSIONING.en.md §10): `core/protocol/suite.h`, handshake fields, fingerprint binding
to the suite, RotationCert, tests (agreement, refusal, downgrade,
rotation).

---

## 4. Identity, addressing, name service

> **Terminology.** A user's **account** is defined by its cryptographic
> **identity** — a GOST R 34.10-2012 key pair
> (IKpub/IKpriv) and its fingerprint (§4.2). In the technical text below
> "identity" is the cryptographic core of the account; in the user-facing
> context (CLI, messages, README) the same entity is called an "account".
> Code identifiers (`Identity`, `core/identity`, `--identity`)
> stay English.

### 4.1 DHT foundation

- A Kademlia-like distributed hash table: node and record IDs — Streebog-256
  (instead of SHA-1/SHA-256, as in classic Kademlia).
- Records: `{key, value, sig_by_owner, ttl}`; the value is signed with the owner's
  key — the DHT is merely storage, trust is in the signature.
- Replication: a record is stored on the `k` nodes closest to the key; updates —
  only by the owner (signature), reads — by anyone.
- Bootstrap (entering the overlay): the client takes its initial list of contacts from
  sources in a chain — **config (YAML) → DNS-seed → IRC announcements → mDNS
  (LAN)**. Implemented are the config (`core/bootstrap`, yaml-cpp), DNS-seed
  (`res_query` + TXT manifest, unsigned) and `DhtNode::join`; IRC/mDNS —
  as separate steps (§5.8). Bootstrap delivers only
  *candidates*, not a trust anchor: trust in a node is established by checking
  the fingerprint in the handshake (§3.4/§5.8).

### 4.2 User descriptor

`{user_fp, [device descriptors: {device_fp, transport_addrs, onion_addr, ttl}], sig, seq}`

- Published by all devices (last-writer-wins by `seq` + signature).
- `onion_addr` — the address of the rendezvous point (see §5.6), changing; short TTL (hours),
  refresh on network change.
- The descriptor is the only "business card" the DHT knows about a user.

### 4.3 Name service (username service)

- Name = a string (URL-safe set, 3–32 characters). Record:
  `{name, user_fp, sig_user, registered_at, ttl, renew_seq}` — published in the DHT
  under the key `Str-256(name)`.
- Resolution: the client looks up the record by name, verifies the `user_fp` signature.
- Conflicts: first-come-first-served + mandatory renewal by TTL
  (whoever holds the key owns the name; name theft is impossible without the key,
  but possible squatting — see below).
- Anti-squatting **[decide]**: (a) nothing (simple), (b) proof-of-work
  (Streebog-PoW) at first registration, (c) whitelist-bootstrap. Plan: (b) as an
  option in Phase 4.
- The "name -> contact" mapping is cached by the client; a revoked name (revocation
  signed with the identity key) is removed from the cache.

---

## 5. Network layer

### 5.1 Transport

- Primary: **UDP** with a simple custom protocol on top:
  framing, numbering, ack, retransmission (reliability at the node level, like UTP/RAW),
  encryption — at the session level (§3), not the transport.
- Fallback: TCP (for environments where UDP is blocked; relays listen on both).
- keepalive intervals are jittered (protection against timing analysis — partial).

### 5.2 NAT traversal

1. The client keeps a persistent connection with 1+ "intro" relays
   (intro points) — like Tor intro points / Tox bootstrap.
2. Hole punching: via the intro relay we exchange observed addresses
   (`observed addr` from the relay), we send UDP packets synchronously —
   the success statistics for direct connections target ≥ 70% **[verify in Phase 2]**.
3. UPnP/IGD/PCP — optionally, if available (not a mandatory requirement).
4. Failed — everything through the onion chain (§5.5). For the user there is no difference.

**v1 implementation (decisions of 2026-12-16).** Steps A and B are done; packet
forwarding through the relay (symmetric NATs) — Phase 3 (onion §5.4).

- Two channels for exchanging observed addresses:
  - **A: DHT.** The node learns its external address via an addr-echo service
    (STUN-like: request-magic -> response with the sender's observed address;
    runs on a seed node) and publishes a record in the DHT: key =
    `node_id_from_public_key` = Streebog-256 of `"p33r0x/nodeid/v1" || pub_xy`
    (identity -> DHT key binding, with domain separation), value
    `{family u8, addr[16], port u16, ts u64}`, the owner's signature (Record already
    signs key||value — poisoning is rejected by the consumer's signature
    check). TTL 600 s, refresh 300 s (TTL/2).
  - **B: rendezvous relay** (`core/net/rendezvous`, daemon `p33r0x-relayd`,
    default port 4202). Point 1 above: the peer keeps a persistent TCP
    connection with an intro point: REGISTER (fingerprint + optional
    observed UDP address) -> REGISTER_OK (observed TCP address); on
    a RENDEZVOUS_REQ request (target's fingerprint) -> RENDEZVOUS_RSP with the target's
    address or found=false; heartbeat PING/PONG (30 s) keeps the NAT-mapping.
    A peer disconnecting — its registration is removed. Limit on simultaneous
    connections (policy, §5.3). The relay does not authenticate peers and
    does not forward packets: the address from the response is only a hint for punching,
    authenticity is provided by the handshake (§3).
- **Hole punching is built into `ReliableUdpConnection`** (same socket, same
  NAT-mapping): a punch datagram `{Punch, fp[32], nonce u64}` is sent within a
  time window (default 3 s, interval 150 ms, and after success — the holes
  stay fresh until traffic takes over ARQ/handshake). The source
  of an accepted punch becomes the peer's authoritative address (key for
  symmetric NATs: the mapping created by its NAT for us). Fingerprint filter
  (pending-set: we answer only "our" peer) + rate-limit on answer
  punches. Punch packets are **not authenticated** (there are no keys before the session) —
  real authentication stays in the handshake (§3).
- **NAT type probe** (`nat_probe`): one socket, two addr-echo ends; the same
  observed port -> cone (punching makes sense), different -> symmetric
  (we plan the relay/onion). Binary verdict; exact classification
  full/restricted/port-restricted is not needed for v1.
- **Deduplication** of simultaneous connections (both sides build one): the
  rule "the smaller fingerprint closes its outbound, keeps the inbound" —
  at the connection manager level (later, when it appears).
- **Success statistics ≥70%** (point 2): `PunchStats` counters (sent /
  received / answered / dropped / foreign fingerprint) + a run on real
  networks on a VPS; in the sandbox — only loopback logic.

### 5.3 Relays (relayd)

Roles (a node can perform several):

| Role | Function |
|---|---|
| intro/rendezvous | accepts incoming connection attempts, stores descriptors |
| mailbox | stores encrypted messages for an offline recipient until TTL (§6.2) |
| onion-hop | decrypt-one-layer and forwarding (stateless, as in Tor) |
| DHT-node | record storage (§4.1) |

- The relay's policy is configurable: max circuit length, max mailbox volume,
  rate limits, which roles it performs.
- The relay **does not see** the plaintext and does not know the "sender-recipient" pair
  as a whole (it only knows its own stretch of the chain) — this is a key property, verified
  by tests (§10).
- Reputation/contribution accounting — Phase 7+ (not v1).
- Infrastructure idea: a list of active nodes on the seed subdomain
  (seed.p33r0x.io) — a human-readable snapshot of the seed/relay nodes that
  are actually running.

### 5.4 Onion routing — a GOST variant (Sphinx-like)

A chain of 3 hops (configurable 2–7). Fixed-size packets (like Sphinx:
protection against traffic-size analysis), e.g. 1024 bytes + padding.

Chain establishment:
1. A builds a chain: picks 3 nodes from the DHT sample (different /24 subnets where possible).
2. For each hop: an ephemeral 34.10 key, `VKO(eph_A, pub_hop)` -> `K_i`,
   `MAC-key_i`, `shift-key_i`.
3. Packet: a layered structure `layer_i = {K_i-material, relay_data_i, payload_i}`,
   each hop removes its own layer (decrypt-one-layer), as in Tor/Sphinx.
4. Data inside the layer: `{next-hop info, cell type, payload}` — the payload is encrypted
   with the remaining keys (cumulatively, as in Sphinx: `payload_i = E_{K_i}(payload_{i-1} || mac)`).

Cells: 512-byte cells, assembled/disassembled into packets; types:
`create/created/extend/extended/destroy`, `data`, `relay-request`, `relay-response`, `ping/pong`.

- Chains are rebuilt on TTL (e.g. every 10 minutes) or on failures; the guard node
  (entry) is kept longer, to avoid sybil attacks on entry selection **[decide]**.
- The chain's exit node = the recipient's rendezvous point (it is the "exit" in our scheme —
  there is no separate "internet exit", the network is a closed P2P).

### 5.5 Rendezvous and delivery

- The recipient publishes a descriptor with its `onion_addr` in the DHT
  (the address of its intro point) with a TTL.
- Sender: resolves the address (by fp or name), builds a chain to the recipient's intro point
  (or to a mailbox relay), hands over the envelope.
- If the recipient is offline: the intro point puts the envelope into a **mailbox**
  (encrypted, with TTL) and will try to notify (push over its current connection
  or polling at the next login).

### 5.6 Hybrid mode (recommendation)

- By default: **direct connection if possible** (lower latency, less
  load on relays), otherwise onion.
- Per chat/contact — a "maximum anonymity" option: always onion,
  even if a direct connection is possible.
- The metadata risk of the direct mode is honest: with a direct connection the p2p peers see IP addresses.
  The UI must show this (an indicator "direct / via N relays").

### 5.7 Traffic-analysis protection (by phases)

- v1: fixed cell/packet sizes, padding to a fixed length,
  keepalive jitter.
- v2 (Phase 7): cover traffic (dummy load on chains), random delays.
- Document honestly: against a global observer v1 gives protection against
  *content* analysis, but not against timing correlation of entries/exits.

### 5.8 Peer discovery

**Goal**: from "I want to talk to user X" — to a candidate `{fp, endpoint}`,
after which a handshake (§3.4) is performed with a fingerprint check and a session
is established.

**Principle**: discovery is **not** a trust anchor. Any mechanism merely delivers
a candidate `{fp, endpoint}`; trust is established only by checking the fingerprint
out of band (QR, manual comparison, TOFU — §3.4). A compromised discovery mechanism
(DHT/IRC) can lie about addresses, but cannot substitute a key
(the owner's signature in the descriptor, §4.2; the fingerprint check in the handshake).

**Pipeline**: `discovery → candidate {fp, endpoint} → handshake(expected_peer_fp) → session`.

| Mechanism | Phase | Role |
|---|---|---|
| Manual (fp + address, QR) | 1 ✅ (p33r0x-ctl) | Fallback and first contact; maximum trust |
| LAN multicast/mDNS beacons | 2 (opt.) | Convenience on a local network: the node announces itself, peers reply |
| **DHT Kademlia** (§4.1) | 2 (**primary**) | Descriptor/name lookup by fp or name; global scale |
| **IRC-like rendezvous** | 2 (opt., auxiliary) | Bootstrap when the DHT is unavailable/partitioned; low-infrastructure directory |
| Relay/mailbox (§5.5) | 2–4 | Guaranteed delivery path when a direct connection is impossible |

#### IRC-like rendezvous (auxiliary mechanism)

Precedents: Napster (peer lists via an IRC channel), Bitcoin (node announcements in
#bitcoin). Idea: a public IRC channel as a low-infrastructure "directory" with
node self-announcements.

- Channel `#p33r0x` (or a set of channels); at startup/JOIN the node publishes a
  **signed** announcement `{name|user_fp, endpoints[], ts}` with its identity key.
- Re-announcement with TTL (e.g. once every 30 minutes); stale records are cut off by `ts`.
- Lookup: by nickname/direct message or via a service bot (request — response —
  signed announcement).
- **Privacy** (honestly, in increasing strength):
  (a) only `user_fp` is announced, endpoints — in the reply direct message —
  the channel sees the fact of the inquiry;
  (b) the announcement is encrypted with the recipient's key (ECDH material from the handshake);
  (c) an onion-protected variant (§5.4, v2+).
- **Honest limitation**: channel operators see the composition and times of announcements
  (metadata). Therefore IRC is an *auxiliary* mechanism, not the primary one; by
  default it is **off** (opt-in), the user chooses the channel.
- **Role**: bootstrap nodes for the DHT when the hardcoded list is unavailable,
  and a first-contact directory when the DHT is partitioned.

#### Recommendation

1. **DHT — the primary** discovery mechanism (§4.1): global, decentralized,
   descriptor with the owner's signature.
2. **IRC rendezvous — optional auxiliary**: bootstrap +
   low-infrastructure directory; opt-in; the privacy variants above.
3. **LAN multicast/mDNS** — local-network convenience (optional).
4. **Manual/QR** — fallback and maximum trust (already in p33r0x-ctl).

Discovery results are **cached** with a TTL and re-verified by fingerprint at
handshake; a cache hit does not skip the fingerprint check.

---

## 6. Message layer

### 6.1 Message types (envelope, §3.5)

`text`, `file_chunk`, `file_manifest`, `receipt` (delivered/read — optional,
off by default, since it is metadata), `sync_request/sync_response`, `device_cert`,
`revoke`, `group_invite`, `group_add/remove`, `call_signal` (reserved, v2).

### 6.2 Delivery semantics

1. The sender sends an envelope (direct or onion->intro/mailbox).
2. The recipient confirms with a `receipt` (option) or the sender relies on
   sync deduplication.
3. Undelivered: the mailbox stores until `ttl_deadline`; after expiry — deleted.
   The sender is notified "not delivered in time" (if the receipt mechanism is enabled)
   or silent expiry (by default — fewer metadata).
4. Relays **do not** store messages longer than TTL and do not log content.

### 6.3 TTL

- Default values: message 7 days (decision, 2026-12-09), DHT records — their own TTLs
  (descriptors 1–24 h, names 30 days with renewal).
- TTL for a message is configurable by the user (presets: 1 h / 1 day / 3 days / 7 days / no expiry* —
  "no expiry" only for direct-delivered messages, since the mailbox is limited).
- The sender can revoke a message before expiry (`revoke` envelope).

### 6.4 Files

- Chunk 256 KB–1 MB **[decide]**, each chunk = a separate crypto block (CTR+MAC),
  manifest with Streebog hashes.
- Limits on attachments: the recipient's and relays' policy (mailbox quotas).
- Transfer: direct where possible (the connection already exists), otherwise via mailbox
  in chains (slow, for small files); large files — only direct/P2P stream
  via hole-punching, the mailbox is not for gigabytes.

### 6.5 Groups (v1 — basic)

- Group = `group_id` (random), a list of participants with device keys
  (from the descriptors). Invite — a `group_invite` envelope to each participant.
- Sending: fan-out to every device of every participant (simple, reliable;
  O(N) — acceptable for N up to ~32).
- Group key: symmetric, distributed in the invite, rotated on add/remove.
  Decision (2026-12-09): groups are included in v1 — basic fan-out, up to ~32 participants.

---

## 7. Multi-device synchronization

Model: **identity (user) + device keys (devices)**, like Signal/Matrix.

### 7.1 Device model

- A device has its own 34.10 pair + a certificate signed with the identity key.
- The user descriptor (§4.2) contains all active devices.
- Each device is an independent participant of the network: its own connections, its own mailbox.

### 7.2 History synchronization

1. A new device receives from an existing one: an encrypted "passport"
   (identity key, device list, container key — via a VKO tunnel
   between devices, QR code with a session).
2. `sync_request{since_msg_id, cutoff}` -> `sync_response{chunks}` — history
   is handed over in chunks (100 messages / 1 MB each), resumable, encrypted
   with the "device-to-device" session key (the same primitives as for messages).
3. "At the moment of sending" delivery: the device that was online at sending time
   replicates the message to the other devices (via their descriptors: direct/onion).
   Deduplication by `msg_id`.
4. Offline devices at sending time: the sender (or its client) puts the
   envelope into each recipient device's mailbox with a TTL; the device picks it up
   at login. TTL here — protection against infinite accumulation.

### 7.3 Ordering and consistency

- Logical time per message: `(sender_fp, seq)` + a local receive log.
- Order in a chat: sorting by (wall-clock sender, seq) with an acceptable
  "approximately" (as in Signal); there is no strict global order and none is needed.
- Edit conflicts (rare for chat): last-writer-wins by logical time.

### 7.4 Device revocation

- Device lost -> a `revoke` certificate is issued from another device,
  signed with the identity key, replicated in the DHT and to all devices.
- Devices with a revoked certificate refuse to accept its messages
  (certificate chain check at every sync/handshake).

---

## 8. Clients

### 8.1 core library (C++20, without Qt)

Modules: `crypto/` (wrapper around the GOST library), `protocol/` (envelopes, handshake),
`net/` (UDP/TCP, hole punching), `dht/`, `onion/`, `mailbox/`, `sync/`,
`storage/` (SQLite + encryption), `identity/`.
Public C API (`p2p.h`) — for bindings and tests.

### 8.2 Linux client (Qt 6)

- GUI: **[decide: QML or Widgets]**. Recommendation: QML + Kirigami-like
  minimalism (faster pace, more modern look; Widgets — if maximum
  predictability and fewer dependencies are needed).
- System tray, autostart, notifications (libnotify/D-Bus), indicator
  "direct/onion/relays".
- Keys: Secret Service (KWallet/GNOME Keyring) + password wrapper (§3.6).
- Build: CMake, packages: AppImage + deb (Flatpak — later).

### 8.3 Android client (Qt 6 for Android)

- Single codebase with Linux (Qt) — the main argument for choosing Qt.
- Foreground service for the persistent connection (Android 13+ requirement:
  a "p33r0x is running" notification), a request for exemption from battery optimization.
- KeyStore for the master key; DB encryption as on Linux.
- Minimum Android version: 8.0 (API 26) **[decide]**.
- Build: Gradle + CMake (Qt standard), signing, F-Droid compatibility
  (no Google dependencies — we do not use push, everything over the persistent connection).

### 8.4 iOS (optional, later)

- The same Qt code; limitations: iOS background execution does not allow keeping
  a persistent connection — it would require an APNs intermediary (a central dependency!)
  or periodic wake sessions. Therefore iOS — honestly "later and with limitations".

### 8.5 relayd

- Headless daemon: config (roles, limits, bootstrap), statistics (connections,
  missed, mailbox), systemd-unit, log without message content.
- Can be run "out of the box" in the client (a "help the network" option) —
  then the client becomes a relay.

### 8.6 UI/UX (minimal set of screens)

1. Chat list (last message, unread, secure/direct indicator).
2. Chat: bubbles, attachments, delivery status (sent/delivered/TTL expired).
3. Contacts: adding by name/fp/QR; verification (fingerprint comparison,
   QR safety-number) — the mandatory "trust" step.
4. Devices: list, revocation, "transfer to a new device" (QR passport).
5. Settings: default TTL, chat onion mode, running relayd, bootstrap nodes.

---

## 9. Security analysis (brief)

| Threat | Measures |
|---|---|
| Relay compromise | it sees only its own layer; content is E2E; DoS drop -> retries, alternative hops |
| Traffic confirmation | fixed cell sizes, padding (v1); cover traffic (v2); honest docs section "what we do NOT hide" |
| Sybil in DHT/chain selection | guard nodes, reputation (v2), limits on the number of records per node |
| Device compromise | certificate revocation (§7.4); the ratchet (v2) limits the damage |
| Name theft | impossible without the key (signature); squatting -> PoW option (§4.3) |
| DHT record poisoning | everything is signed; TTL; cache with signature verification |
| Replay | seq + msg_id deduplication; MAC on every layer |
| Metadata from sync | synchronization only between one's own devices, E2E |

A separate document `docs/THREAT_MODEL.md` — in Phase 1 (detailed, with diagrams).

---

## 10. Testing and quality

- **Crypto unit tests**: official GOST test vectors (Р 50.1.110 — 34.10,
  Р 50.1.108/51 — Streebog, Р 50.1.107 — Kuznechik/Magma); VKO vectors.
- **Protocol tests**: handshake, onion chain (each hop sees only its own
  layer — an assert in the tests), mailbox TTL, sync deduplication, device revocation.
- **Network simulation**: a script brings up N nodes (clients+relays) in one process,
  checks delivery under losses/delays (fault injection).
- **Fuzzing**: envelope/cell parsers (libFuzzer), long chains, garbage DHT records.
- **CI**: Linux+Android build (cross), tests, static analysis (clang-tidy,
  cppcheck), reproducible builds.
- **Audit**: the crypto layer and protocol — external/internal review before v1.0
  (the code is small, auditable — that is an architectural plus).

---

## 11. Phases and milestones

| Phase | Content | Acceptance artifacts |
|---|---|---|
| **0. Crypto PoC** | library selection (§3.2), all primitives + VKO, test vectors, benchmark | ✅ done: docs/PHASE0.en.md, tests/phase0/ — all green |
| **1. Identity + direct** | keys, fingerprints, handshake, envelopes, 2 nodes over LAN, ctl CLI; **crypto suite and versioning infrastructure (§3.7)** | ✅ done: `core/crypto` + `core/identity` (keystore/PBKDF2-HMAC-Streebog, Identity, device certs, **RotationCert**, contacts) + `core/protocol` (handshake with mutual signatures, fingerprint checks and **crypto suite agreement** (§3.7, VERSIONING §4), session: envelopes/replay/TTL, **suite registry** `suite.h`) + `core/net` (TCP frames) + `core/i18n` (gettext/NLS, `po/ru.po` — 92 msgid, docs/I18N.en.md) + **`cli/ctl`** (listen/connect, TOFU fingerprint check `--expect-fp`/`--yes`/tty prompt, encrypted and plaintext identity, RU localization) — **84 tests green** (dev/asan/tsan/release, clang-tidy 0, docs EN+RU 0 warnings). Fingerprint bound to the suite (VERSIONING §6.1); the phase checklist (docs/VERSIONING.en.md §10) is closed. Integration test: two nodes over loopback TCP exchanged encrypted messages; CLI demo: direct connection both ways, identity reuse, loading an encrypted container, rejecting a wrong password, enforcement `--expect-fp`, RU UI. The core is a shared library `libp33r0x_core.so` installed per FHS (lib/include/pkgconfig/locale). Next — Phase 2: DHT and peer discovery (§5.8) |
| **2. DHT + NAT traversal** | Kademlia on Streebog, bootstrap, hole punching, direct connections; peer discovery (§5.8: DHT primary, IRC-rendezvous auxiliary, LAN multicast). **Done (2026-12-16)**: DHT (`core/dht`: NodeId = Streebog-256 of the identity, routing table, owner-signed records, store/lookup with replication), bootstrap (config -> DNS -> IRC -> mDNS, each method disableable), reliable UDP with hole punching (steps A–B §5.2: addr-echo, NAT type probe, address records in the DHT, rendezvous relay + daemon `p33r0x-relayd`), 222 tests green. **Acceptance (2026-12-19)**: ✅ verification on real NATs through the seed node (VPS): `p33r0x-ctl punch` — 2 nodes (home router + cellular CGNAT), 43/50 (86 %) on both sides against the ≥ 70 % threshold; messages exchanged over the punched UDP channel. The tool: retry rounds with a fresh socket and registration + jitter against phase lockstep | ✅ 2 nodes behind different NATs exchanged messages — 86 % success (43/50 on both sides) |
| **3. Onion routing** | chains, Sphinx cells, intro points, guard nodes. **Done (2026-12-21)**: PoP node authentication (step 1), the onion crypto layer (step 2), 1232 B Sphinx framing (step 3), chain building (step 4), the onion hop in relayd (step 5), intro points — signed onion descriptors in the DHT (step 6), guard nodes — GuardStore + ensure_guards (step 7), the session envelope over onion (8a), the reply relay / return path (8b), the bidirectional e2e session (8c), the reliable ARQ channel over UDP (8d), the name service name -> account (8e-1), the onion session with dynamic return-path discovery + `p33r0x-ctl onion` — chat by name through the seed relay (8e-2), TA v1: fixed sizes/padding/shuffle + the idle keepalive with jitter (step 9). Deferred to 8e-3 (ONION section 16): the hybrid (direct, else onion) + `--always-onion` + the indicator, guard sampling, the reply relay through NAT | ✅ the e2e "1-1 chat only through relays" + "the relay does not see the plaintext" (test_onion_e2e, test_onion_relay); the `ctl onion` loopback smoke — the message delivered through the seed relay; 344 tests green (dev/asan/tsan/release, clang-tidy 0, docs 0 warnings) |
| **4. Name service + TTL/mailbox** | name records, renewal, mailbox with TTL, offline delivery | sending to an offline recipient, delivery within TTL, expiry |
| **5. Multi-device + files** | device certificates, sync protocol, revocation, file chunks, groups (basic) | 3 devices synchronized; a 50 MB file transferred; groups 1-1..N |
| **6. Qt Linux client** | GUI §8.6, tray, keyring, packaging | a working messenger on Linux, all §8.6 scenarios |
| **7. Android + hardening** | Qt Android, foreground service, fuzzing, ratchet (opt.), cover traffic (opt.), audit | APK in F-Droid format; audit report; v1.0 |

In parallel: `docs/` (THREAT_MODEL, PROTOCOL spec, RELAY operation guide) —
queued; CI is up: GitHub Actions for core and the bot (preset matrix, tests,
docs), pkgcheck for the overlay.

Approximate duration — **[decide]** after the team's estimate; the order of phases
is mandatory (each builds on the previous one), within a phase — it parallelizes.

---

## 12. Risks

The full register with likelihood/impact estimates and environment check facts —
in `docs/RISKS.en.md`. Below — a brief summary.

| Risk | Likelihood | Mitigation |
|---|---|---|
| GOST library without VKO/Kuznechik | medium | Phase 0 right away; fallback — our own VKO layer over 34.10 |
| Hole punching < 70% on real networks | medium | onion fallback always; UPnP/PCP optionally |
| Load on relays (volunteers) | high | quotas, limits, "help the network" opt-in, monitoring |
| Qt on Android: background restrictions | medium | foreground service, test devices in advance |
| iOS without APNs — degradation | high | documented honestly; iOS outside v1 |
| Legal: FSB notification about cryptography (Russia) | — | record as an open question; legal consultation before public release |
| Hidden protocol bugs | medium | fuzzing + simulation + audit (crypto is small — auditable) |
| Quantum threat to 34.10/ECDH signatures (long-term) | medium | versioning and crypto suites from v1 (§3.7, docs/VERSIONING.en.md); hybrid GOST+PQ bridge in v2 |
| Crypto suite downgrade during agreement | low | the suite list and the choice — in the signed handshake transcripts; fail-closed; attack tests |

---

## 13. Open questions (decisions needed)

1. ~~**GOST library**~~ — decided by the review results: only gost-engine covers the full suite; integration option A/B — finalized in Phase 0 (see §3.2, RISKS.en.md).
2. ~~**34.10 curve**~~ — decided: **512 bits** (implemented; the fingerprint
   is bound to the crypto suite, VERSIONING §6.1).
3. ~~**Project license**~~ — decided: **GPL-3.0**.
4. ~~**Groups in v1**~~ — decided: **groups in v1** (basic, up to ~32 participants).
5. ~~**Default TTL**~~ — decided: **7 days**.
6. ~~**KDF for wrapping the key with a password**~~ — decided: **PBKDF2-HMAC-Streebog-512**
   (implemented, see §3.6).
7. **GUI**: QML vs Widgets.
8. **Name anti-squatting**: PoW / whitelist / nothing.
9. **Relays**: only "help the network from the client" or a separate popular daemon for enthusiasts (rec. both).
10. ~~**Repository/brand name**~~ — decided: **p33r0x**; the domains are live:
    p33r0x.io (site), p33r0x.dev (docs), seed.p33r0x.io (seed node).
11. **PQ algorithms for v2** (when the time comes; not fixed in advance —
    docs/VERSIONING.en.md §3): which KEM/signatures to choose — international candidates
    (ML-KEM, ML-DSA, FIPS 203/204) are listed only as examples; PQ-GOST variants
    are in development now; admissibility of a non-GOST hash/AEAD in PQ suites (exception
    from policy R6). The mechanism (§3.7) does not depend on the choice — decided in Phase v2,
    recorded in docs/CRYPTO.md.

---

## 14. Proposed repository structure

```
p33r0x/
  PLAN.ru.md               <- этот документ
  README.en.md
  docs/                 <- PROTOCOL.md, THREAT_MODEL.md, RELAY.md, CRYPTO.md,
                           VERSIONING.en.md, I18N.en.md
  cmake/                <- Doxyfile.in, p33r0x-core.pc.in
  po/                   <- gettext-переводы (p33r0x.pot, ru.po)
  core/                 <- C++20 библиотека (crypto, i18n, net, dht, onion,
                           sync, storage) — shared libp33r0x_core.so
  daemon/               <- сетевой демон + БД
  cli/                  <- p33r0x-ctl, p33r0x-seedgen
  relay/                <- relayd
  clients/
    qt-linux/
    qt-android/
    qt-ios/             (позже)
  tests/                <- unit, protocol, i18n, sim, fuzz
  ci/                   <- сборочные пайплайны
```