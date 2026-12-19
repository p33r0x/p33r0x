# p33r0x — relay operation guide

> Русская версия: [RELAY_GUIDE.ru.md](RELAY_GUIDE.ru.md)

Status: v0.1 (phase 2). The initial deployment is in SEED_NODE (not
duplicated here); this is the day-to-day operation of a running relay.
Companions: PROTOCOL (wire formats), THREAT_MODEL (security),
PLAN §5.2–5.3.

## 1. What the relay does

Roles (one process, each optional in the `relayd.yaml` config):

- **rendezvous relay** (always on, TCP 4202): the candidate registry —
  fingerprint + addresses; it sees no content and does not forward
  messages (phase 2);
- **DHT node** (optional, TCP 4203): FIND_NODE/STORE/GET, the routing
  table, the own addr record;
- **addr-echo** (optional, UDP 4204): the observed address for hole
  punching.

The relay is an **unauthenticated candidate catalog** by design: trust is
established by the fingerprint check in the handshake (THREAT_MODEL §4).
A relay compromise does not reveal the message content.

## 2. Federation: why more than one relay

A single seed node is:

- a **single point of failure** of the bootstrap (DNS-seed → TXT
  manifest);
- an **eclipse target**: an attacker controlling most DHT nodes can
  substitute routes and addr records.

Recommendations:

- Several independent relays in different networks/hosting (not just
  different IPs of one VPS provider).
- A manifest with **several contacts** (`p33r0x-seedgen` takes a list):
  clients get several candidates and spread the queries.
- Geographic distribution: lower latency and a lower single-region
  failure risk.
- Independence: different operators, not one volunteer's infrastructure.

## 3. Capacity

The profile at the current stage (phase 2, a small network):

- Memory: a few MB (the relayd peak ~2–3 MB; the DHT table — k=20 per
  node).
- CPU: negligible (rendezvous — an event loop; DHT — a background refresh
  once a minute).
- Caps (the policy in `relayd.yaml`): max_connections (64), I/O timeouts
  (5 s; DHT — 30 s), the 4 MiB TCP frame limit, the per-connection
  registration cap.
- The load grows with the number of peers and DHT queries; at the "help
  the network from the client" stage (opt-in, PLAN §13 #9) — revisit the
  quotas.

## 4. Monitoring

Logs (spdlog, the `logging:` section in `relayd.yaml`): console (stdout →
the journal under systemd), syslog (`sink: syslog|both`), optionally a
rotating file.

Telemetry (levels): incoming connections and registrations (INFO), the
table refresh "+N neighbours" (INFO), replication (INFO when > 0), DHT
RPCs with the sender node_id (DEBUG), the own addr-record publication
(DEBUG), maintenance-cycle errors (DEBUG).

What to watch:

```sh
journalctl -fu p33r0x-relayd     # live
ss -tlnp | grep -E '4202|4203'   # TCP listening
ss -ulnp | grep 4204             # UDP listening
```

- Connection spikes / registration errors — possible abuse or a
  misconfiguration.
- Repeated maintenance-cycle errors (DEBUG) — DHT connectivity problems.
- Service restarts (`Restart=on-failure`) — the cause is in the journal.

## 5. Manifest lifecycle (DNS-seed)

- The TXT record of the seed domain: the hex manifest (format —
  SEED_NODE §7, PROTOCOL §9).
- The manifest TTL: the default 7 days — **plan the regeneration** (a
  calendar reminder) or consciously set a larger TTL.
- Regeneration: `p33r0x-seedgen` with a fresh contact list (new relays,
  changed addresses); after a relay IP change — regenerate right away.
- Check: `dig +short TXT seed.p33r0x.io` — the manifest is fresh (the ts
  field) and contains all the contacts.

## 6. Hardening

- The `p33r0x` user (unprivileged, ports > 1024); systemd hardening:
  NoNewPrivileges, ProtectHome, PrivateTmp.
- Firewall: only the needed ports (4202/tcp, 4203/tcp, 4204/udp).
- Identity: `600 p33r0x:p33r0x`; the password — in
  `/etc/p33r0x/relayd.env` (root, `600`), not in the config.
- Timely updates (`emerge`); before the network launch — watch for
  wire-format changes (old and new nodes are incompatible).
- Do not place other services on the relay host: the DHT node is an
  eclipse target, it is worth isolating.

## 7. Updates

- `emerge -1 net-p2p/p33r0x` → restart the service; the journal shows
  the startup lines (version + node_id).
- Config: portage does not overwrite `/etc/p33r0x/relayd.yaml` — merge
  the edits manually.
- A wire-format change on a DHT node — before the network launch,
  coordinate with the other nodes (incompatible); after the launch — the
  rule: do not break the format without a version bump.

## 8. Troubleshooting

| Symptom | Diagnosis |
|---|---|
| The port does not listen | `relayd.yaml` (the enabled flags); `systemctl status`, journal |
| The port listens, unreachable outside | firewall (ufw/firewalld); cloud security groups |
| "identity is encrypted but no password" | `/etc/p33r0x/relayd.env` (P33R0X_IDENTITY_PASSWORD), root, `600` |
| Clients cannot enter the DHT | the manifest: `dig +short TXT`; freshness (ts), contacts (node_id, port 4203) |
| The punch does not go through | addr-echo enabled + the UDP port; the client has a symmetric NAT (THREAT_MODEL §5.3) |
| TTL errors / a "stale" manifest | the clock: NTP (`timedatectl`); a clock skew breaks the absolute TTL |

## 9. Future: opt-in relays from clients

PLAN §13 #9: "help the network from the client" — an opt-in relay on the
user's machine (a separate role/mode); quotas, privacy ("do not expose my
IP"), host security. Not implemented — the section will be completed.