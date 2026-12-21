# p33r0x — Onion routing: design (phase 3)

> Русская версия: [ONION.ru.md](ONION.ru.md)

Status: design approved (2026-12-20); implementation — phase 3, incremental
(the step order is §16). Basis — PLAN §5.3–5.7, §11 (phase 3),
VERSIONING §2.1, THREAT_MODEL. This document fixes the phase-3 decisions
before the code; byte layouts marked "fixed by test vectors" are verified in
the crypto-core step. Companions: PROTOCOL (wire formats of the existing
protocols), SEED_NODE (deployment), THREAT_MODEL (security).

## 1. Purpose and scope

Onion routing is the phase-3 network layer: 1-1 chat **only through relays**,
without a direct connection, while relays see neither the plaintext nor the
whole path.

**Acceptance criteria (PLAN §11):**
1. 1-1 chat goes only through relays (not a single direct packet).
2. The "a relay does not see the plaintext" test: a relay sees only its own
   layer (next-hop + the encrypted inner), not the payload and not the
   end-to-end path.

**Out of phase-3 scope** (PLAN §11 boundaries): mailbox/TTL offline delivery
— phase 4; cover-traffic and advanced traffic-analysis — phase 7; name
service, multi-device, files — phases 4–5.

**Threat model (reminder):** network input is fully untrusted; relays are
candidates (authentication — PoP, §3, and the handshake); local configs are
trusted. Onion does **not** hide metadata from a global active adversary that
controls the chain's entries/exits (§14 — honest).

## 2. Architecture

**Onion is transport under the session.** The session AEAD envelope
(end-to-end, §12) is the payload of the innermost onion layer. Relays peel
layers (they see only their own layer's onion headers); the session envelope
is visible only to the recipient. Two separate layers: the onion chain
(hop-to-hop) + the session (end-to-end).

**Model A — per-packet Sphinx, stateless relays** (decision 2026-12-20):
each onion packet is self-contained — it carries all N chain layers (each
with its own ephemeral pub material). Relays keep **no chain state**: on
receiving a packet they peel the outermost layer (recognising it by their own
key), read the next-hop from `relay_data`, and forward the inner onward.
There is no chain as an entity — A itself knows the chain (from the DHT) and
builds every packet for it.

Consequences of model A (forced, not choices):
- **512 B cells and the `create/extend/extended/destroy` types do not apply**
  — they are established-circuit (Tor) concepts. There is no chain-setup
  phase; the unit is the fixed packet (§6), messages are split across packets
  and reassembled.
- **Stateless relays** ⟺ the key material rides in every packet (eph_pub
  128 B per hop) ⟺ overhead ~192 B/hop ⟺ chains are limited to **2–3 hops**
  (configurable 2–5 — 7 hops do not fit, §6; the overhead dictates a small N).
- Less anonymous than a long chain: 2–3 hops between A and the recipient.

**relayd roles** (PLAN §5.3): intro/rendezvous (exists), onion-hop (new,
§9), DHT-node (exists), mailbox (phase 4). A node runs several roles; the
policy is configurable (max hops, rate limits).

**Closed P2P network:** there is no separate "internet exit" — the chain's
"exit" is the recipient's intro point (its reachable onion address, §10).

## 3. Node authentication (PoP) — the foundation

**Problem (audit, eclipse):** a DHT request self-declares `sender_node_id`;
`add_neighbor` believes it. An attacker claiming the victim's node_id
substitutes their endpoint in other nodes' tables (eclipse / lookup black
hole). For onion this is critical: A must be sure of the hops' identities,
otherwise it builds a chain through the attacker's relays.

**Decision (branch 1-A, hard gating):** proof-of-possession — a node proves
it holds the private key of its node_id (= Streebog-256 of the domain tag ||
pub, see node_id_from_public_key).

**Mechanism (DHT-RPC, version 3; a one-time nonce per connection):**
1. On accepting a connection the server generates a random nonce (16 B, DRBG)
   and sends it as the first frame. There is no separate RPC type for the
   nonce.
2. The client signs `sig = sign(identity_priv, nonce(16) || pub(128))` and
   sends the request `[ver=3][rpc][sender_node_id 32][pub 128][sig 128][payload]`.
   The server checks: `node_id == node_id_from_public_key(pub)`, the
   signature is valid under `pub` over `nonce || pub`.
3. **Hard gating:** an entry in the routing table is accepted/updated **only
   after a successful PoP**. A failed PoP closes the connection silently (no
   answer, no oracle: a bad signature is indistinguishable from a malformed
   request).

**There is no secret** (a simplification over the original HMAC variant): the
nonce is random and fresh per connection, so a captured request (signed over
someone else's nonce) cannot be replayed on a new connection — the server
verifies the signature over its own nonce. This is simpler and needs neither
a stateless HMAC, nor an ephemeral secret, nor a freshness window.

**Version: DHT-RPC → v3, `kMinSupportedProtocolVersion` → 3.** PoP gating
rejects v2 peers (without PoP) — a hard break (decision: "hard, the network
does not exist yet", consistent with the v1→v2 precedent). The breaking part
(the new request header + gating) → bump + raise the minimum (VERSIONING
§2.1). The wire format of the PoP fields is mirrored in PROTOCOL §6 at
implementation.

**Link to onion:** a hop's pub comes from its signed addr record (DHT), its
node_id possession is PoP-verified → A builds a chain of authenticated hops.
PoP is **code step 1** (before the onion core), as decided.

## 4. Keys and derivation

**Hierarchy (PLAN §3.3):** identity (long-term 34.10-512, exists); onion
ephemeral (per packet, new); session keys (exist, §12).

**For each hop i of the chain** A generates an ephemeral pair `eph_i`
(34.10-512):
- `X_i = KeyPair::ecdh(eph_i, pub_hop_i)` — the raw X-coordinate (64 B for
  512 bits; the provider ECDHE, the full VKO P 50.1.13 is not exported — our
  KDF on top of the secret, as in the handshake).
- Layer key derivation (branch 3-A, mirrors the session's `derive_keys`):
  `kdf(ikm=X_i, salt=circuit_salt, info="p33r0x onion v1 hop {i} {hop_node_id_hex} {eph_pub_hex}", outlen=96)`
  → split `K_i(32) || MAC_i(32) || shift_i(32)`.
  - `circuit_salt` — 32 B random per chain (domain separation between chains;
    fixed in the crypto-core doc).
  - HKDF-Streebog (`crypto::kdf`), domain-separated `info` (hop index +
    node_id + eph_pub) — the hops' keys do not correlate.

**The layer AEAD** — the existing `crypto::aead_seal/aead_open` (branch 3,
ready primitives): Kuznechik-CTR (`K_i`, 32 B) + HMAC-Streebog-512 (`MAC_i`,
32 B), encrypt-then-MAC, 32 B tag; the layer nonce is 16 B (the Kuznechik
IV). The MAC covers `key_enc || nonce || len(aad) || aad || len(ct) || ct` —
a wrong key ⇒ a tag error (not silent garbage).

**Wiping:** the ephemeral private keys + the derived `K_i/MAC_i/shift_i` are
wiped after use (`secure_zeroize`, the `SessionKeys` pattern).

## 5. Layer structure (Sphinx, cumulative)

The packet is built **inside out** for the chain H1..HN:

```
layer_i = eph_pub_i(128) || sealed_i
sealed_i = AEAD_{K_i, MAC_i}(nonce_i(16), aad=hdr_i, ct = relay_data_i || layer_{i+1} || padding_i)
```
- `hdr_i` — the open authenticated layer header (layer version, length) — in
  the AAD, authenticates but does not encrypt.
- `relay_data_i` — **inside the ct** (encrypted): `{next_hop_addr,
  cell/packet type, sequence, ...}` — read only by hop i (peeling the layer).
- `layer_{i+1}` — the inner (the next layer), `padding_i` — alignment to the
  fixed size (§7).
- The innermost `sealed_N` carries the payload (a session-envelope fragment,
  §12).

**Peeling a layer (each relay, stateless):**
1. Read the outer `eph_pub` (open).
2. `X = ecdh(my_priv, eph_pub)` → `kdf` → `K/MAC/shift`.
3. `aead_open(K, MAC, nonce, hdr, ct)` → `relay_data || inner || padding`.
   - **Self-identification:** the AEAD opens **only** for the layer's
     addressee (only their priv yields the correct `K`). Not their layer → a
     tag error → drop. A relay peels the **outermost** layer of what it
     received; the previous hops already peeled theirs, so the outermost =
     its own.
4. Read `relay_data` (next-hop), unshuffle the padding (`shift`),
   **re-pad the inner to the fixed size** (§7) and forward to the next-hop.

**Property:** hop i sees only `eph_pub_i`, `relay_data_i` (next-hop) and the
encrypted inner; it does not see the payload, nor the path beyond hop i+1.

> **Layout (fixed at step 3, `core/onion/onion_packet`, frozen by test
> vectors):** `hdr_i = eph_pub(128) || ver(1) || hop(1) || block_len(u16 LE)
> || nonce(16)` = 148 B (also the AAD); `block_i = relay_data_i || inner_i ||
> padding_i`; `relay_data_i` is the `Endpoint` wire format (the next hop).
> `block_len` lets a relay find its ct in a repadded packet. The
> shift/unshuffle + re-pad algorithm (fixed size) — §7, Fisher-Yates on a
> keystream.

## 6. Packet and size

**Fixed size 1232 B** (decision 2026-12-20):
- MTU-safe: it fits the IPv6 min link MTU 1280 over UDP (1280 − 40 IPv6 − 8
  UDP = 1232) → **it does not fragment on any conforming path**; over
  Ethernet (1500) too, with headroom. IP fragmentation leaks + is often
  dropped — we avoid it.
- Model A overhead: a 148 B header (eph_pub 128 + ver 1 + hop 1 + block_len
  2 + nonce 16) + a 32 B tag = 180 B/hop + relay_data (~11 B). Payload by hop
  count: ~850 B (2), ~660 B (3), ~470 B (4), ~280 B (5), ~90 B (6),
  **7 hops — do not fit** (the payload would be negative). So chains are
  effectively **2–5** (in practice 2–3).

**The unit is the packet** (there are no 512 B cells — model A, §2). An
onion packet carries an **opaque payload** (a session-envelope fragment).
**Fragmentation / sequencing / reassembly live at the session layer** (step-3
decision; §13: reliability above onion) — onion only provides the payload
capacity. The session splits a message larger than the payload across several
onion packets and reassembles it at the recipient.

**Size constancy:** the packet is 1232 B **along the whole path**
(A → ... → recipient). Relays **re-pad** the inner to 1232 B after peeling a
layer (§5, §7) — otherwise the size would fall along the chain, revealing the
hop position (traffic-size analysis).

## 7. Padding shuffle (GOST) — branch 3-i

**Purpose:** shift_i drives an **invertible** keyed permutation of the
padding so that (a) the packet holds the fixed 1232 B size when a layer is
peeled (re-pad), (b) the payload's position inside the block changes per
layer — protection against padding-oracle and size/shape analysis.

**Approach (implemented in `core/onion`, frozen by test vectors):**
Fisher-Yates on a domain-separated keystream
`kdf(ikm=shift_i, salt=K_i, info="p33r0x onion v1 shuffle v1", 4*n)` —
a simplified keyed per-layer permutation (see "Simplification" below).
Index i takes keystream u32 #(n-1-i), `j = u32 mod (i+1)`,
swap(block[i], block[j]); the reverse pass applies the same swaps in
reverse order (the same keystream). Test requirements (met in
`test_onion_crypto`):
- **invertibility:** unshuffle(shuffle(x)) == x for arbitrary x;
- **fixed size:** the output is always 1232 B (the re-pad is correct);
- **distribution:** the permutation is uniformly distributed (a bench/stat
  test for deviations);
- **key dependence:** different shift_i → different permutations.

**Simplification (decision taken):** the **simplified keyed per-layer
permutation** (Fisher-Yates on a keystream) is implemented, not the full
Sphinx-faithful shuffle: it gives fixed-size + position obfuscation and
invertibility (test vectors frozen), at the price of a modular shift
(~uniform) instead of 1:1 Sphinx. Full Sphinx-faithful / cycle-joining —
an upgrade if a bias is ever found.

> Honestly: this is the most capricious element of the phase-3 crypto core
> (bijectivity + distribution + invertibility). Separate test vectors are
> mandatory.

## 8. Chain construction (client)

**Model A — there is no interactive setup.** A itself knows the chain and
builds every packet for it:
1. **Hop selection:** A samples relays from the DHT (signed addr records
   `{node_id, pub, onion_addr, advertised_ip}` — §10), filters a common /24
   (where possible, `advertised_ip`), takes N (2–3, configurable 2–5 —
   7 hops do not fit the fixed size, §6).
2. **Authentication:** a hop's pub — from its signed record; node_id
   possession is PoP-verified (§3). A does not build a chain through hops
   without PoP.
3. **Packet building:** for i = N..1: `eph_i` (a new pair), `X_i =
   ecdh(eph_i, pub_hop_i)`, `kdf` → `K_i/MAC_i/shift_i`; wrap the payload
   into `sealed_i` (cumulatively, §5). **Ephemeral keys are per packet**
   (decision 2026-12-20): a fresh `eph_i` for every hop of every packet;
   `eph_pub` is not reused between packets — every packet is independent,
   correlation via `eph_pub` is excluded. The cost — ECDHE per hop per packet
   (accepted as the price for packet independence).
4. **Sending:** the packet → H1 (the next-hop from `relay_data_1` leads
   onward).

**Guards (§11):** the entry hop (H1) = a guard from A's set (long-term, file
+ TTL), not a random relay — entry protection from sybil.

**The next-hop in `relay_data`:** the address of Hop_{i+1} (host:port of the
onion port). Relay i reads it (peeling the layer) and sends the inner there.
So the chain is "stitched into" the packets; the relays do not know the whole
path.

## 9. Onion-hop in relayd

A new relayd role (PLAN §5.3): **decrypt-one-layer + forward, stateless**.
- An onion port (UDP, + TCP fallback §13). On an incoming onion packet: peel
  the outer layer (§5); if the AEAD does not open — **not your packet/drop**
  (silently, no answer — we do not answer garbage, as in DHT-RPC).
- Read `relay_data` (next-hop), re-pad (§7), forward the inner to the
  next-hop.
- **Policy:** a max hop count in `relay_data` (protection from looping /
  bloating), per-packet rate limits, a cap on concurrent processing.
- **Does not see:** the payload (encrypted end-to-end), the path beyond the
  next-hop. It sees only its own layer. This is what the acceptance test "a
  relay does not see the plaintext" checks.
- Telemetry (plain English, not gettext): receive/forward (hash prefixes,
  counters) — following relayd's existing logs.

## 10. Intro points and recipient reachability

**The recipient** publishes an **onion descriptor** in the DHT:
`{key, pub, value={onion_addr, advertised_ip}, sig, expires_at}`, signed by
the identity key (like an addr record, §3 PoP validates possession).
`onion_addr` — the recipient intro point's reachable onion address (the
address through which one can reach the recipient via a chain). **The record
key is derived**: `onion_descriptor_key(node_id) = streebog("p33r0x/onion/v1"
|| node_id)` — a separate key namespace, because the DHT stores one value per
key and a relay's `node_id` key is taken by its addr record (a descriptor
under the same key would overwrite it). The consumer computes the key from the
owner's known node_id; the signature binds the key to the pub, and
`node_id(pub)` is checked against the expected one — a self-contained
resolution (`resolve_onion_descriptor`, no contact-book key: this is how guard
relays are looked up).

**A relay** (when the DHT role and `advertise_host` are on) also publishes
**its own** descriptor in the DHT by the same mechanism
(`{onion_addr = advertise_host:onion_port, advertised_ip}`), refreshed once per
TTL/2 — clients sample relays from the DHT as guard candidates (§11).

**The sender** A:
1. Resolves the recipient's address (by fp/name — the existing lookup, §10
   peer_addr / the phase-4 name service).
2. Builds a chain to the recipient's intro point (or to a mailbox relay —
   phase 4): H1..HN, where HN forwards to the recipient's intro point.
3. Hands the session envelope through the chain.

**The intro point** (at the recipient or a trusted relay): accepts the inner
from the last hop, delivers the session envelope to the recipient (via their
current connection or polling at the next login). Offline accumulation
(mailbox) — phase 4.

**The return path (branch A, implemented — `core/onion/onion_reply`).** A sits
behind NAT and has no onion address of its own, and the recipient sees only the
last relay's IP — a direct reply would reveal A's IP. So A picks a **reply
relay** and registers on it (a signed registration
`{fingerprint, pub, host, port, sig}`; the relay checks the signature and that
`pub` yields the fingerprint), and points its own onion descriptor at the reply
relay's address. The recipient resolves A's descriptor, builds a chain to the
reply relay (as final_dest) and sends the reply envelope; the reply relay reads
`recipient_fp` from the envelope's plaintext AAD (without decrypting), finds A's
address by the registration and forwards the envelope there. A's IP is hidden
from the recipient (only the reply relay sees it); the session keys are
end-to-end. The reply relay is stateful ({fingerprint -> address} + TTL) —
unlike the stateless onion-hop.

## 11. Guard nodes (branch 2-A, file state)

**Purpose:** the entry hop is stable over time (protection from sybil/eclipse
on the entry: an attacker cannot "flood" relays hoping to become A's entry on
each launch).

**Mechanism (Tor-style, simplified for v1):**
- A keeps a **small set of guards** (3 by default — `kDefaultGuardCount`),
  chosen from PoP-authenticated relays, /24-diverse.
- **File state** (decision Q3, implemented — `core/onion/guard_store`): the
  guard set persists in a local file (the contacts pattern), each guard in
  full: `{node_id, pub, onion_addr, advertised_ip, selected_ms}`
  (tab-separated fields; the chain is built without re-lookup). The guard TTL
  is 7 days by default (`kDefaultGuardTtlMs`, configurable, days–weeks).
  `ensure_guards`: drops the expired (the TTL counts from `selected_ms`) and,
  if there are < N guards, tops up: for each known `node_id` (bootstrap/DNS
  seed) it self-containedly resolves the relay's descriptor from the DHT
  (`resolve_onion_descriptor`: signature + `node_id(pub)` + expiry) and picks
  from the resolved ones /24-diversely (`select_onion_hops`). The candidate
  list (which relays to try) is on the caller's side (the full ctl integration
  is step 8).
- **The entry of every new chain = a guard from the set** (not a random
  relay).
- The inner hops (H2..HN) — from the DHT sampling (not guards).

**Extension (later, "expand afterwards"):** guard scoring/reputation, path
bias, persistent rotation. In v1 — a fixed small set + TTL.

**Note:** in a new small network the guard set ≈ all relays — guard choice
becomes more important as the network grows; do not overcomplicate v1.

## 12. Session integration (branch 5-A)

**Onion = transport under the existing session envelope:**
- The session AEAD envelope (`Session::seal`, end-to-end, PROTOCOL §3.5) is
  the payload of the innermost onion layer (`sealed_N` in §5).
- **The session handshake** (mutual signatures, suite negotiation, ECDH) runs
  **over the onion chain** as payload: A and the recipient do the handshake
  through the chain; the session keys are end-to-end (the relays do not see
  them).
- The onion chain (hop-to-hop) and the session (end-to-end) — separate
  layers. The ready `core/protocol` (session/handshake) is reused; onion is a
  new transport under it.
- e2e encryption is preserved: the relays see only the onion layers, not the
  envelope.

**Mapping:** the onion packet payload (innermost) = a session-envelope
fragment (+ a sequence for reassembly, §6). The session does not know about
onion (the transport is transparent to it) — the onion transport is
substituted for TCP/UDP in `ctl connect`.

## 13. Transport (UDP primary + TCP fallback)

**UDP primary** (model A stateless ⟺ a datagram per onion packet):
- Every onion packet = a UDP datagram to the relay's onion port; the relay
  forwards the inner as a new datagram to the next-hop. Stateless.
- The size 1232 B ≤ MTU-safe (§6) → without IP fragmentation.

**Reliability at the session level:** UDP is unreliable (loss/order/dups) →
the onion transport **does not guarantee delivery**. Reliability (sequencing,
ack/retransmission, deduplication) is **at the session level over onion**
(implemented, step 8d — `core/onion/onion_connection`): the ready-made
`net::ReliableArq` machine (seq/ack/selective-repeat/dedup/reordering — pure
logic without sockets) is reused, driven by `OnionConnection` from the onion
transport. Layers: the message is the ARQ-packet payload, the ARQ packet is the
onion-packet payload; onion delivers a fixed-size padded packet and the onion/
ARQ formats carry no payload length, so the ARQ packet is prefixed with a
2-byte length-prefix (u16 LE) — the receiver recovers the boundary from it.
Sending: the ARQ packet is wrapped in onion layers (the chain) and sent to the
first hop; receiving: the background thread gets the raw ARQ packets (via the
peer's reply relay), feeds the ARQ, answers with acks and retransmits what was
lost after the RTO. A lost message fragment → the ARQ retransmits
(selective-repeat).

**TCP fallback — a forced measure** (decision 2026-12-20): enabled **only if
UDP does not work / is blocked** in the network; the main path is always UDP
(stateless).
- Onion packets are carried over TCP connections between adjacent hops.
- **Caveat:** TCP is connection-oriented; the fallback path may introduce
  connection state at the relays (a concession to strict statelessness) —
  acceptable, since this is exactly a fallback, not the main mode.
- The fallback mechanism (when to switch, who holds the connections) — fixed
  in the transport-integration step.

## 14. Hybrid mode + ctl (PLAN §5.6)

- **By default:** a direct connection if possible (less latency/load), else
  onion — the existing punch/DHT logic (§5.2) + the onion fallback.
- **A "maximum anonymity" option** per chat/contact: always onion, even if a
  direct connection is possible.
- **A UI indicator:** "direct / via N relays" — honest metadata (on a direct
  connection the p2p peers see the IPs).
- ctl: onion-mode options (`--onion`, `--always-onion`, chain-length choice);
  a mode indicator in the session.
- **Implemented (8e-2b):** the `p33r0x-ctl onion [--listen] NAME` mode — chat
  by name through the onion chain via the seed relay (the `--dht`,
  `--dht-node`, `--advertise` options); the MVP chain = a single hop via the
  seed relay. The hybrid, `--always-onion` and the indicator — step 8e-3
  (§16, item 8).

## 15. Traffic-analysis v1 + honest limits (PLAN §5.7)

**v1 (phase 3):** fixed cell/packet sizes (1232 B, §6), padding to fixed
length + shuffle (§7), keepalive jitter.

**Keepalive (step 9, implemented):** an idle onion session
(`OnionConnection`) sends an ARQ keepalive through the chain every
interval — it holds the NAT mapping and the peer's liveness. The base
interval is 25 s + a uniform jitter in [0, 15 s]
(`keepalive_interval_ms` / `keepalive_jitter_ms` in
`OnionConnectionOptions`): a fixed-period packet would be a recognisable
TA pattern. Any traffic pushes the send back (idle-based); the packet is
the existing ARQ `Keepalive` (one-way, no reply), the wire format does
not change (no protocol version bump).

Documented honestly:
- Against a **global active adversary** controlling the chain's entries
  (A's guards) AND exits (the recipient's intro point), v1 gives **no**
  protection from time/volume correlation (traffic confirmation) — as Tor v1
  does not.
- Fixed size + padding + shuffle hide the message **size/shape**, not the
  timings.
- Cover-traffic + random delays — phase 7 (§5.7).

## 16. Open items and phase boundaries

**Fixed in the code steps (test vectors / integration):**
- The byte layout of `hdr_i`/`relay_data_i`/`padding_i` + the
  shift/unshuffle/re-pad algorithm (§5, §7) — the crypto core,
  invertibility/distribution/fixed-size tests.
- `circuit_salt` + the exact kdf `info` format (§4) — the crypto core.
- The session-reliability mechanism over UDP (§13) + the TCP fallback (§13).
- The recipient onion-descriptor format (§10, the derived record key) + its
  place in the DHT.

**Phase boundaries (PLAN §11):**
- Phase 3: onion chains, stateless relays, intro points, guards, PoP, 1-1
  chat through relays (online).
- Phase 4: name service, mailbox/TTL, offline delivery.
- Phase 7: cover-traffic, random delays, advanced traffic-analysis, the
  ratchet (opt.), audit.

**Code order (incremental, each step verifiable):**
1. **PoP (v3)** — implemented: a one-time nonce per connection + a
   nonce||pub signature + hard gating (silent close on failure);
   "PoP required / not required" tests (bad signature / foreign node_id /
   replay), bump v3.
2. **The onion crypto core** — ✅ implemented (`core/onion`): layers +
   HKDF/hop + AEAD + **shuffle** (test vectors for invertibility/
   distribution/fixed size frozen). The "a hop peels only its own layer"
   test is in place.
3. **Packet framing** — ✅ implemented (`core/onion/onion_packet`): the layer
   wire layout (a header with block_len+hop), peel (relay) and wrap_layer
   (builder), the re-pad to 1232 B, the fixed salt. Fragmentation/reassembly —
   the session layer (step 8). 7 hops do not fit — effectively 2–5 (§6).
4. **Chain construction** — ✅ implemented (`core/onion/onion_chain`): the
   cumulative wrap of a fixed packet from hops (build_onion_packet, a fresh
   eph per layer), the /24 hop selection from a candidate list
   (select_onion_hops); the in-memory "a hop sees only the next-hop" test is
   in place. Sampling the guards from the DHT — step 7 (ensure_guards); the
   inner-hop selection from the DHT — step 8.
5. **Onion-hop in relayd** — ✅ implemented (`core/onion/onion_relay` + relayd
   wiring, onion port 4205/udp): decrypt-one-layer + forward, stateless;
   policy (rate limit + single-threaded); the "a relay does not see the
   plaintext" test and end-to-end forwarding through 2 relays. TCP fallback —
   step 8 (§13).
6. **Intro points** — ✅ implemented (step 6): the recipient's onion descriptor
   (`core/onion/onion_descriptor` — a signed DHT record, the addr-record
   pattern; make/lookup with signature + pub + expiry checks) + the end-to-end
   "1-1 chat only through relays" test (acceptance criterion #1, §1): the
   recipient receives the message FROM the last relay, not from A. The session
   envelope (e2e payload) and the production intro endpoint — step 8; here the
   payload is a placeholder.
7. **Guards** — ✅ implemented (`core/onion/guard_store`): GuardStore (file,
   the full record `{node_id, pub, onion_addr, advertised_ip, selected_ms}`,
   the contacts pattern) + `ensure_guards` (drop the expired by TTL, top up
   /24-diversely from the DHT-descriptor resolution); relayd publishes its own
   onion descriptor in the DHT (the derived key — no collision with the addr
   record), re-published once per TTL/2. Tests: file round-trip/corruption/TTL,
   diversity/top-up/spoofing/expiry. The ctl integration + the chain
   TTL/re-creation — step 8.
8. **Hybrid + ctl + session reliability** (step 8 split into 8a-8e):
   ✅ 8a — the session envelope over onion (the e2e test: a real envelope, not
   a placeholder); ✅ 8b — the reply relay, the return path (branch A,
   `core/onion/onion_reply`); ✅ 8c — the bidirectional session e2e (the e2e
   test: chat in both directions through their own chains; the handshake is
   transport-agnostic); ✅ 8d — session reliability over UDP
   (`core/onion/onion_connection` — the `net::ReliableArq` machine is reused);
   ✅ 8e-1 — the name service (`core/identity/name_service`: name -> account,
   domain tag `p33r0x/username/v1`, first-come-first-served);
   ✅ 8e-2a — the onion session with dynamic return-path discovery (symmetric
   p2p nodes: a passive `OnionConnection` + `PeerRouteResolver` — B discovers
   the route to A from A's handshake init, ikpub -> node_id -> A's descriptor);
   ✅ 8e-2b — ctl onion: chat by name (`p33r0x-ctl onion [--listen] NAME`):
   B registers the name and waits for a connection, A resolves the name ->
   the onion descriptor -> handshake -> chat via the seed relay's onion hop;
   the return path is discovered via the PeerRouteResolver (8e-2a); a
   loopback smoke test on the binaries. The MVP chain is a single hop via the
   seed relay; deferred to 8e-3: the hybrid (direct, else onion) +
   `--always-onion` + the indicator (§14), the guard sampling
   (`ensure_guards`), and the reply relay through NAT.
9. ✅ **Traffic-analysis v1** (fixed sizes/padding — steps 6-7; the
   keepalive jitter — `OnionConnection`, §15) + honest limitation
   documentation (§15 above).

PoP (step 1) — before the onion core, as decided. Steps 2–9 build on each
other.