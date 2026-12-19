# p33r0x — protocol specification

> Русская версия: [PROTOCOL.ru.md](PROTOCOL.ru.md)

Status: v0.2 (phase 2). All formats are written out from the implementation
(`core/protocol`, `core/net`, `core/dht`); in a discrepancy the code wins.
Versioning and crypto suites — VERSIONING.md and PLAN §3.7. Companions:
SEED_NODE (deployment), THREAT_MODEL (security).

## 1. Conventions

- All multi-byte integers are **little-endian** (u8/u16/u32/u64) unless
  stated otherwise.
- Sizes: fingerprint **32 B**, node_id **32 B**, identity public key
  **128 B** (raw X_le||Y_le), signature **128 B**, msg_id **16 B**, nonce
  **16 B** (base 8 + seq 8), AEAD tag **32 B**.
- Protocol version: `kProtocolVersion` = **2** (u8). In the handshake and
  the envelope — a dedicated field; in the bootstrap/relay protocols
  (DHT-RPC, rendezvous, ARQ, punch) — the first byte of the frame/packet,
  in addr-echo — the byte after the magic u32, in the DNS-seed manifest —
  the first byte. The acceptance rule and the evolution discipline — §10.
- TCP framing: `[len u32 LE][payload]`, payload ≤ 4 MiB (kMaxFrameSize);
  recv_frame grows its buffer in chunks, not by the declared length
  (audit M2).
- Notation: `[field size]`, conditional parts in square brackets with the
  condition.

## 2. Identifiers

### 2.1 Identity and fingerprint

- The identity key pair: 34.10-2012 (512 bits); the public key — raw
  128 B (X_le||Y_le).
- The fingerprint (32 B): Streebog-256 of the public key + 4 B checksum
  (the first 4 B of the Streebog-256 over the fingerprint) → 36 B.
- Display format: base32 lowercase, no padding (58 characters), groups of
  4 characters separated by '-', the last group — 2 characters:
  `xxxx-xxxx-...-xx`. The fingerprint is bound to the crypto suite
  (VERSIONING §6.1).

### 2.2 node_id (DHT)

node_id = Streebog-256 of the public key (32 B); hex — 64 characters.
Used in the DHT: the distance — XOR over the hashes, the table —
k-buckets, k = 20 (kDefaultK).

### 2.3 Crypto suites

The registry (`core/protocol/suite.h`): SuiteId (u16); the current one —
kSuiteGost512V1 (34.10-2012/512 signature, Streebog-512, Kuznechik-CTR).
SuiteDescriptor: name, signature size, etc. The negotiation — in the
handshake (§3): the suite list in the signed transcript, the choice — in
the Resp, fail-closed on disagreement.

## 3. Handshake (TCP, before the session)

The mutual-authentication model SIGMA/Noise: ECDH — confidentiality, the
identity signatures — authenticity. The KDF is bound to the transcript
(protection against reusing the secret in another context).

### 3.1 HandshakeInit

```
[type = 1 u8][version = 1 u8]
[ikpub 128]                        the identity public key (initiator)
[epkpub 128]                       the ephemeral public key (initiator)
[nonce 16]                         the ephemeral nonce
[suite_count u8]                   1..kMaxSuites
[suite_ids u16 LE × suite_count]   the supported suites
[sig 128]                          the identity signature over transcript_1
```

transcript_1 = all the Init bytes from `[type]` to the end of the suite
list.

### 3.2 HandshakeResp

```
[type = 2 u8][version = 1 u8]
[ikpub 128]                        the identity public key (responder)
[epkpub 128]                       the ephemeral public key (responder)
[nonce 16]                         the ephemeral nonce
[suite u16 LE]                     the chosen suite
[sig 128]                          the identity signature over transcript_2
```

transcript_2 = transcript_1 + the Resp fields (including the chosen suite).
The checks: the initiator's signature — over transcript_1, the responder's
— over transcript_2 (mutual authentication).

### 3.3 Session keys

- The secret: the X-coordinate of the ECDH point over the ephemeral pairs
  (the VKO finding — PHASE0: the secret = the X-coordinate + our KDF bound
  to the transcript — a context binding stronger than a blind VKO).
- The KDF: HKDF-style (RFC 5869) over HMAC-Streebog-512,
  info = `p33r0x v1 session keys`; the keys are direction-separated:
  (k_enc, k_mac, nonce_base) per direction.
- The fingerprint check: TOFU / `--expect-fp` / out-of-band (QR); a
  mismatch — ProtocolError (fail-closed).

## 4. Session: the envelope

### 4.1 Format

The open part (AAD, 98 bytes = kEnvelopePlainSize):

```
[version u8 = 1]
[type u8]                MessageType: 1 — text, 2 — file manifest,
                         3 — file chunk, 4 — receipt (v2: call signals)
[ttl_deadline u64 LE]    absolute time, UTC ms
[sender_fp 32]
[recipient_fp 32]
[msg_id 16]              random (deduplication at sync)
[seq u64 LE]             the monotonic counter of the direction
```

The sealed payload (the plaintext before the AEAD):
`[ratchet_epoch u32 LE (= 0 — a placeholder until the v2 ratchet)][body]`.

The envelope on the wire: `AAD(98) || [ct_len u32 LE] || ciphertext || [tag 32]`.

### 4.2 AEAD

```
sealed = Kuznechik-CTR(K_enc, nonce, pt) || HMAC-Streebog-512(K_mac, input)[0:32]
input  = K_enc || nonce(16) || len(aad) u64 LE || aad || len(ct) u64 LE || ct
```

K_enc deliberately enters the MAC input: a wrong encryption key gives a
tag error, not silent garbage on the output (a test pins this).
nonce = `nonce_base(8) || seq u64 LE` (16 B); nonce reuse is forbidden by
the protocol.

### 4.3 Replay and deduplication

The recipient: the seq check + deduplication by msg_id. The sender:
seq_send is monotonic per direction.

### 4.4 Attachments

The manifest: `{chunk_size, chunks:[{idx, str512_hash}], total}`; every
chunk — a separate envelope (type 3); the chunk hashes in the manifest —
Streebog-512.

## 5. Reliable UDP and hole punching

### 5.1 Packet

The 10-byte header: `[ver u8][type u8][seq u32 LE][ack u32 LE]` + payload.
Types: Data = 1, Ack = 2, Keepalive = 3, Punch = 4.
Payload ≤ MTU 1500 − IP(20) − UDP(8).
A datagram with an unsupported version (§10) is ignored.

### 5.2 ARQ

Retransmissions by timer (RTO), ack accumulation, the connection cap and
the I/O timeouts — the details in `core/net/udp_reliable.cpp`.

### 5.3 Punch packet (42 bytes, NOT ARQ)

```
[ver u8][type = 4 u8][fp 32][nonce u64 LE]
```

A datagram with an unsupported version (§10) is ignored.

fp — the sender's fingerprint; the recipient filters by its PunchOptions
pair (own_fp, peer_fp). The window (default 3 s), the interval (150 ms),
the responses-per-second cap (20) — the flood protection (audit M1).
Punch packets are **not authenticated** (there are no keys before the
session): the threat — wasted resources and DoS, not impersonating a peer
inside a session (THREAT_MODEL §4).

## 6. DHT

### 6.1 Node and distance

NodeId = Streebog-256(public key); the distance — XOR over the hashes;
the table — k-buckets, k = 20.

### 6.2 Record

```
[key 32]
[pub 128]                    the owner's public key (raw x||y)
[value_len u32 LE][value]
[sig_len u32 LE][sig]        the owner signature (identity key)
[expires_at u64 LE]          the expiry, UTC ms
```

The signature covers the signing_payload = `key || pub || value`
(expires_at is not in the signature — the consumer checks the expiry
separately). The owner's public key travels inside the record: both the
store and the consumer verify the signature without outside knowledge.
**Ownership:** the store allows overwriting a key only with the same
`pub` (first-writer-wins) — a foreign record with a valid self-signature
is rejected. The addr record: value = PeerAddrValue (the observed
address), and additionally `key == node_id(pub)` — this binds the record
to its owner (spoofing someone else's node_id requires their private
key).

### 6.3 RPC over TCP (framing §1)

Request: `[ver u8][rpc u8][sender_node_id 32][payload]` — the sender's
node_id lets the server learn the peer from incoming traffic.
Response: `[ver u8][resp u8][payload]`.
Types: FindNodeReq = 1 / Resp = 2, StoreReq = 3 / Resp = 4,
GetReq = 5 / Resp = 6, ErrorUnsupportedVersion = 8 (odd — requests,
even — responses/errors).

A version outside the acceptance window (§10): to a structurally correct
request the server answers `[ver u8][type = 8 u8][min u8][max u8]` — the
window of supported versions — and then closes the connection. A malformed
request (short header) gets no answer at all (DDoS / noise protection).

- **FIND_NODE**: payload `[target 32][k u16 LE]` → Resp
  `[count u16 LE][contacts × count]`, contact =
  `[node_id 32][host_len u8][host][port u16 LE]`.
- **STORE**: payload = record (§6.2) → Resp `[accepted u8]`.
- **GET**: payload `[key 32]` → Resp `[found u8]` + `[record]` if found.

The server: a thread per connection (cap kMaxConnections = 64; beyond the
cap — the connection is accepted and closed immediately), the I/O timeout
30 s.

## 7. Rendezvous relay (TCP, framing §1)

Every frame starts with the version byte: `[ver u8][type u8][body]`.
Request types 1–3, responses 128–130; ErrorUnsupportedVersion = 131
(payload `[min u8][max u8]` — the relay's window).

A version outside the acceptance window (§10): to a structurally correct
frame the relay answers with the error and closes the connection; a
malformed frame gets no answer.

### 7.1 Register (1) → RegisterOk (128)

```
Register:   [ver u8][type = 1 u8][fp 32][has_udp u8]
            [if has_udp: family u8][addr 16][port u16 LE]
RegisterOk: [ver u8][type = 128 u8][host_len u32 LE][host][port u16 LE]
```

RegisterOk carries the address as seen by the relay (the TCP peer of the
connection). The registration is erased on disconnect (owner-guard: a
newer registration overwrites, someone else's is left alone). The cap of
distinct fingerprints per connection — the memory-exhaustion protection.

### 7.2 RendezvousReq (2) → RendezvousRsp (129)

```
Req:  [ver u8][type = 2 u8][target_fp 32]
Rsp:  [ver u8][type = 129 u8][found u8][target_fp 32]
      [if found: has_udp u8]
      [if has_udp: family u8][addr 16][port u16 LE]
      [host_len u32 LE][host][port u16 LE]      the target TCP address
```

### 7.3 Ping (3) → Pong (130)

Empty payloads.

### 7.4 Caps

max_connections (default 64), io_timeout (5 s), the 4 MiB TCP frame limit,
the per-connection registration cap, the poll window. The relay is an
**unauthenticated candidate catalog** by design (SEED_NODE §10,
THREAT_MODEL §4).

## 8. addr-echo (UDP)

The STUN-like observed-address service.

```
Request  (13 B):  [magic u32 LE = 0x50335245][ver u8][txid 8]
Response (27 B):  [txid 8][family u8][addr 16][port u16 LE]
```

The magic comes first as the protocol identifier; the version is the next
byte. The response carries the source address as seen by the server; the
txid echo — the off-path forgery protection (audit M1). The response has
no version byte of its own: its format follows the request's version. A
request with an unsupported version (§10) is ignored by the server.

## 9. DNS seed (the TXT manifest)

The binary manifest (in detail — SEED_NODE §7):

```
[ver u8][ts u64 LE][ttl u64 LE][count u16 LE]
[contacts × count: node_id 32 | host_len u8 | host | port u16 LE]
```

Hex → TXT strings (≤ 255 characters, concatenated). **No signature** —
bootstrap candidates only; trust — the fingerprint check in the handshake.

## 10. Versioning and extensions

### 10.1 Wire versions

Every protocol carries a version byte (u8, `kProtocolVersion` = 2):

| Protocol | Where the version lives | Mismatch behaviour |
|---|---|---|
| Handshake | `ver` in the transcript (§3) | explicit error |
| Session envelope | AAD[0] (§4) | explicit error |
| DHT-RPC | first byte of request/response (§6.3) | ErrorUnsupportedVersion error (§6.3) + close |
| Rendezvous | first byte of every frame (§7) | ErrorUnsupportedVersion error (§7) + close |
| addr-echo | the byte after the magic u32 (§8) | the request is ignored (+ a server-side log) |
| ARQ | first byte of the datagram (§5.1) | the datagram is ignored |
| Punch | first byte of the datagram (§5.3) | the datagram is ignored |
| DNS-seed manifest | first byte (§9) | the manifest is rejected (empty list) |

Acceptance rule: `kMinSupportedProtocolVersion <= v <= kProtocolVersion`
(now 2..2). `v` above the current one — "too new" (the peers have not
upgraded yet); `v` below the minimum — "marked unsupported". The recipient
rejects both cases (fail-closed).

**History:** v1 is retired (the minimum was raised from 1 to 2) — the DHT
record gained the owner's `pub` (`key||pub||value||sig` format); the old
format is not parsed. This demonstrates the "breaking change → bump +
raise the minimum" rule (VERSIONING §2.1). The network was empty at
retirement time — the cheapest moment for such a break.

**A malformed packet is not a version.** A structurally broken frame (short
header, garbage) gets no answer at all: the server closes the connection or
ignores the datagram (DDoS / noise protection — never answer garbage). The
explicit UnsupportedVersion error is sent only to a structurally correct
frame whose version is outside the acceptance window: the peer is not an
attacker but a node that simply must upgrade. Over UDP (addr-echo, ARQ,
punch) there is no error datagram: the answer format follows the request's
version, and a node on a retired version may not understand an error in
ours — silence + a server-side log is the honest signal.

Evolution discipline (in detail — VERSIONING §2.1):

- **Additive change** (a new message type, a field appended at the end) —
  bump `kProtocolVersion`; packets of the old version are still accepted
  (the minimum does not change). The "understands all lower" rule holds
  only for changes that append data at the end.
- **Breaking change** — bump `kProtocolVersion` and raise
  `kMinSupportedProtocolVersion` (the old versions are "marked
  unsupported").
- The network is closed: the nodes are upgraded as a whole (one ebuild), so
  rejecting "too new" packets during the rollout is normal behaviour.

### 10.2 Extensions

- Suites: the registry + signed transcripts + fail-closed (PLAN §3.7);
  introducing a suite does not break existing sessions.
- Reserved: MessageTypes for v2 (calls), the ratchet_epoch field
  (the v2 ratchet), onion labels in the envelope (phase 3 —
  hop-handling).