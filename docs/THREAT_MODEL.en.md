# p33r0x — threat model

> Русская версия: [THREAT_MODEL.ru.md](THREAT_MODEL.ru.md)

Status: v0.1 (phase 2). Mitigations marked "phase N" are planned for the
later PLAN phases; the document is living and updates as phases close.
Companion documents: PLAN (§3, §5, §9), RISKS, VERSIONING, SEED_NODE.

## 1. Scope and method

In scope: the protocol (handshake, sessions, envelopes), the clients, the
seed-node infrastructure (rendezvous relay, DHT, addr-echo, DNS seed), the
multi-device synchronization. Out of scope: OS and hardware security, side
channels, physical access to an unlocked device, social engineering, the
supply chain of the GOST stack itself (RISKS §A covers it).

Method: assets (§2) → adversaries (§3) → trust boundaries (§4) → threats and
mitigations (§5) → the honest "what we do NOT hide" section (§6) → the current
state versus the plan (§7).

## 2. Assets

| Asset | Description |
|---|---|
| Message plaintext | The content of the messages between users (end-to-end). |
| Identity private keys | The long-term keys of an account (34.10-2012, 512 bits). |
| Session keys | The ephemeral keys of a handshake (ECDH + a KDF bound to the transcript). |
| Device keys and certificates | The certificates of the user's devices (rotation, revocation). |
| User metadata | Who talks to whom, when and how often — protected partially (onion routing, phase 3). |
| DHT record integrity | The owner-signed records and the name service. |
| Availability | The relay and the DHT keep working. |

## 3. Adversary model

Adversaries by capability (each next one includes the previous ones where it
makes sense):

| # | Adversary | Capabilities |
|---|---|---|
| A1 | Passive network observer | Sees the traffic on the path (ISP, Wi-Fi operator, backbone links). |
| A2 | Active network attacker | MITM on the path: injection, modification, drops, substitution. |
| A3 | Relay / seed operator | Sees the connections to their relay: IPs, times, volumes; a DHT node operator sees the queries to their node. |
| A4 | Malicious peer | Contacts the victim, sends crafted data, tries to exploit the client. |
| A5 | Sybil attacker | Many DHT nodes: eclipsing routing tables or controlling the chain selection. |
| A6 | Global passive adversary | Long-term traffic analysis of both endpoints (state-level capability). |
| A7 | Device compromiser | Access to one of the user's devices (malware, physical access). |

## 4. Trust boundaries and assumptions

- **Client ↔ client.** An E2E channel: a handshake with mutual identity
  signatures, ECDH and a KDF bound to the transcript (PLAN §3.4), an AEAD
  envelope (PLAN §3.5). Everything in between is untrusted.
- **Client ↔ relay.** The relay is an unauthenticated candidate catalog by
  design (SEED_NODE §10): it delivers addresses but does not authenticate
  peers; it never sees the plaintext. Trust is established only by the
  fingerprint check in the handshake.
- **DHT.** The records are signed by their owners; consumers verify the
  signatures. A node operator can lie about addresses (candidates only) but
  cannot forge a record.
- **DNS seed.** The TXT manifest carries no signature (SEED_NODE §7): it
  delivers bootstrap candidates only; trust — the fingerprint check in the
  handshake.
- **Discovery (DHT / IRC / mDNS).** Not a trust anchor (PLAN §5.8): any
  mechanism delivers a candidate {fp, endpoint}; trust — the fingerprint check
  only.
- **Punch packets.** Unauthenticated (there are no keys before a session): a
  fingerprint filter; an outsider can only waste resources and attempt DoS,
  not impersonate a peer inside a session.
- **Clocks.** The TTL in delivery sequences is relative (we do not trust
  relay clocks); the envelope deadlines are absolute (UTC).

## 5. Threats and mitigations

Statuses: ✅ — implemented and tested; "phase N" — planned; "honest" — a
limitation we acknowledge and document.

### 5.1 Content: confidentiality and integrity

| Threat | Adversary | Mitigation | Status |
|---|---|---|---|
| Eavesdropping on message content | A1–A3 | E2E: handshake (mutual signatures + ECDH), envelope AEAD (Kuznechik-CTR + HMAC-Streebog-512), K_enc bound into the MAC input | ✅ |
| Message modification on the path | A2 | The AEAD tag; a wrong key gives a tag error, not silent garbage (a test pins this) | ✅ |
| Replay | A2, A4 | The envelope seq + msg_id (deduplication), nonce = session base + monotonic counter, nonce reuse forbidden by the protocol | ✅ |
| Key substitution (MITM) | A2 | The fingerprint check (TOFU / --expect-fp / QR); the fingerprint is bound to the crypto suite (VERSIONING §6.1) | ✅ |
| Crypto suite downgrade | A2 | The suite list lives in the signed handshake transcripts; fail-closed; the suite registry (PLAN §3.7) | ✅ |
| First-contact trust | A2 | TOFU protects against substitution after the first contact; the first contact requires an out-of-band check (QR / manual) | ✅ (by design) |
| Long-term key compromise — future messages | A6, A7 | A ratchet mechanism would give forward secrecy — planned (v2). Today: ephemeral session keys per handshake | v2 |

### 5.2 Network and infrastructure

| Threat | Adversary | Mitigation | Status |
|---|---|---|---|
| Relay compromise | A3 | It sees no plaintext (E2E); onion layers will hide the path — phase 3; a DoS drop meets retries and alternative hops | partial |
| DHT record poisoning | A5 | Owner signatures; TTL; the cache verifies the signature before use | ✅ |
| Eclipse of a table / chain selection control | A5 | k-buckets; guard nodes — phase 3; per-node record limits | phase 3 |
| Address lying (relay / DHT) | A3, A5 | Candidates only; the fingerprint check in the handshake | ✅ (by design) |
| Name squatting / hijacking | A5 | Name records are signed with the identity key; hijacking without the key is impossible; anti-squatting (PoW) — a phase 4 option | phase 4 |

### 5.3 Traffic analysis

| Threat | Adversary | Mitigation | Status |
|---|---|---|---|
| Endpoint observation (who is connected to whom) | A1, A3, A6 | Onion routing hides the path and the endpoints from the relays — phase 3 | phase 3 |
| Correlation by time and volume | A6 | Fixed cell sizes and padding (v1, phase 3); cover traffic (v2) | phase 3 |
| DHT query visibility | A3 | The operator of a queried node sees FIND_NODE/STORE/GET and the sender's node_id; several independent seed nodes reduce the exposure | honest |
| DNS / IRC / mDNS visibility | A1, A3 | DNS seed: the resolver sees the lookup; the TXT is public. IRC (opt-in): the channel operator sees the announcements (PLAN §5.8). mDNS: LAN only | honest |

### 5.4 Availability

| Threat | Adversary | Mitigation | Status |
|---|---|---|---|
| Relay / DHT DoS | A4, A5 | Caps: max_connections, I/O timeouts, the TCP frame limit, the per-connection registration cap (audits M1–M3) | ✅ |
| Mailbox flooding | A4 | The TTL deadlines and the mailbox volume cap (the relay policy) | phase 4 |

### 5.5 Devices and synchronization

| Threat | Adversary | Mitigation | Status |
|---|---|---|---|
| Device compromise | A7 | Device certificates with revocation (PLAN §7.4: a revoke certificate signed with the identity key, replicated in the DHT); the mechanisms in core/identity (device certs, rotation, revocation) are implemented and tested; the client scenarios — phase 5 | partial |
| Sync into a foreign device | A7 | Sync only between the user's own devices, E2E; the certificate-chain check at every sync/handshake | ✅ |
| Limiting the damage after a compromise | A7 | The ratchet (v2) limits the damage window | v2 |

## 6. What we do NOT hide

PLAN §9 demands honesty. Today (phases 0–2) the following is visible:

- The endpoints of a direct connection know each other's IP addresses (after
  hole punching or a manual exchange).
- A relay sees the fact of a connection, the IPs, the times and the volumes —
  but never the content.
- A DHT node operator sees the queries to their node (FIND_NODE/STORE/GET and
  the sender's node_id in the wire format).
- The DNS seed: the resolver sees the lookup; the TXT record is public.
- The IRC rendezvous (opt-in): the channel operator sees the announcements
  and the queries — the metadata PLAN §5.8 speaks honestly about.
- The user's ISP sees that the user connects to their seed node and to the
  peers.

Onion routing (phase 3) hides the path and the endpoints from the relays; it
does not hide the fact of the connection from the user's own entry point /
ISP. Protection against A6 is a future goal, not a current claim.

## 7. Current state versus the plan

| Mechanism | Status |
|---|---|
| E2E handshake, sessions, envelopes, replay protection | ✅ phase 1 |
| The crypto suite registry, downgrade protection | ✅ (PLAN §3.7) |
| The DHT with owner signatures | ✅ phase 2 |
| The rendezvous relay with caps | ✅ phase 2 |
| Hole punching, reliable UDP | ✅ phase 2 (real-NAT acceptance: 86 %) |
| Onion routing (Sphinx-like cells, guard nodes) | phase 3 |
| The mailbox with TTL, the name service | phase 4 |
| Device revocation in the client scenarios | phase 5 (the mechanisms in core/identity) |
| The ratchet (forward secrecy) | v2 |
| Fuzzing, the external audit | phase 7 |

## 8. Crypto agility and the long term

- The suite registry and the signed transcripts (PLAN §3.7, VERSIONING) allow
  introducing new suites without breaking existing sessions, and make a
  downgrade visible.
- The quantum threat to the 34.10/ECDH signatures (long-term): versioning from
  v1 (RISKS); the PQ hybrid bridge — v2.
- The GOST stack: gost-engine 3.0.5 (the provider); the VKO finding (PHASE0):
  the secret is the ECDH X-coordinate plus our KDF bound to the handshake
  transcript — a context binding stronger than a blind VKO.

## 9. Review and audit

- Internal: 252 tests (unit and loopback integration), ASAN/TSAN builds,
  clang-tidy, CI (GitHub Actions).
- This document: living, updated as the phases close; §5 references the
  implementing mechanisms.
- The external audit: planned for phase 7 (PLAN §11); the site carries a slot
  for the audit report (the optional SECURITY.md page).