# p33r0x — P2P messenger with end-to-end GOST encryption

> Русская версия: [README.ru.md](README.ru.md)

Build status: [![CI](https://github.com/p33r0x/p33r0x/actions/workflows/ci.yml/badge.svg)](https://github.com/p33r0x/p33r0x/actions/workflows/ci.yml)

A P2P messenger with end-to-end encryption on GOST cryptography and onion
routing. No central server: nodes are either clients or relays. A client can
have several devices — they synchronize messages automatically. Undelivered
messages carry a TTL (7 days by default).

## Features

- fully P2P: no central server, no single point of failure
- E2E encryption on GOST algorithms (signature, hash, block cipher, key agreement)
- onion routing over relay chains (relay nodes: any user can run one)
- direct connections where possible: reliable UDP with hole punching (observed-address
  exchange via the DHT and a rendezvous relay), onion as the fallback
- multi-device: automatic message history sync between devices
- user name service (human-readable name -> user key, without a central registry)
- TTL for undelivered messages (and for network records)
- basic group chats (invite, fan-out, group key rotation)
- crypto agility: versioned protocol + numbered crypto suites, designed for a
  future migration to post-quantum algorithms (docs/VERSIONING.en.md)
- localization (gettext): English msgids in the code, Russian catalog (po/ru.po),
  graceful English fallback when the locale/catalog is missing (docs/I18N.en.md)
- clients: Linux (Qt 6), Android (Qt 6); iOS — optional, later
- v1 data: text and files; calls/voice are reserved in the protocol, not implemented
- license: GPL-3.0-or-later

## Encryption

- GOST R 34.10-2012 (512-bit, paramset A) — identity signatures, device certs
- Streebog-512/256 — fingerprints, MAC keys, file hashes
- Kuznechik-CTR + HMAC-Streebog-512 (Encrypt-then-MAC) — message AEAD
- ECDH (34.10) + HKDF-Streebog bound to the handshake transcript — session keys
- PBKDF2-HMAC-Streebog-512 — password-wrapped key containers
- Provider: gost-engine 3.x as an OpenSSL 3.4+/4.x provider (details: docs/PHASE0.en.md)

Versioning and crypto agility (PLAN §3.7, docs/VERSIONING.en.md): the protocol carries
a version byte and negotiates a numbered crypto suite (u16) inside the signed
handshake transcript — algorithms can be replaced (including a post-quantum
migration via hybrid GOST+PQ suites) without breaking the protocol, identities
or stored artifacts.

## Building

Requirements: CMake >= 3.28, a C++20-capable compiler, OpenSSL >= 3.4 with the
GOST provider (`gostprov`, package `dev-libs/gost-engine`), GoogleTest, doxygen
(optional, for the `doc` target), clang-tidy (optional, for the `clang-tidy`
preset), GNU gettext — msgfmt/xgettext/msgmerge (optional, for localization/NLS;
without them the build works and gettext is the identity replacement).

Presets (configure + build + test in one):

```sh
cmake --preset dev         && cmake --build --preset dev         && ctest --preset dev
cmake --preset release     && cmake --build --preset release     && ctest --preset release
cmake --preset asan        && cmake --build --preset asan        && ctest --preset asan
cmake --preset tsan        && cmake --build --preset tsan        && ctest --preset tsan
cmake --preset clang-tidy  && cmake --build --preset clang-tidy
```

Build types: `Debug`, `Release`, `MinSizeRel`, `RelWithDebInfo`, `ASAN`, `TSAN`
(the last two are custom, gromacs-style: sanitizer flags via
`CMAKE_CXX_FLAGS_<CONFIG>`). clang-tidy is enabled with the option
`P33R0X_ENABLE_CLANG_TIDY=ON` (config — `.clang-tidy` in the root).

Tests use GoogleTest; each `TEST` is registered in ctest separately
(`gtest_discover_tests`).

Note: in ASAN builds of the test binaries, leak detection is off by default
(`__asan_default_options` in `tests/common/test_util.h`) — LeakSanitizer needs
ptrace, which is usually restricted in containers/sandboxes; without this the
binary fails at startup, which would also break discovery at build time. To
enable leak checking on the host:
`ASAN_OPTIONS=detect_leaks=1 ./build/asan/tests/test_crypto` (the environment
variable takes priority over the default).

## Localization (gettext)

NLS is enabled via the `P33R0X_ENABLE_NLS` option (auto-detect:
msgfmt/xgettext/msgmerge + libintl.h). Strings in the code are English msgids:
`gettext("session: replay (old seq)")`; translations live in `po/ru.po` (domain
`p33r0x`). With NLS disabled, `gettext`/`N_` are identity macros: the code does
not depend on libintl and returns the English msgids. Messages with arguments —
`i18n::format(gettext("...: {0}"), x)` (the `{N}` placeholders must be preserved
in translations).

Workflow: add a string -> `cmake --build build/dev --target pot` ->
`--target po-merge` -> translate the new entries in `po/ru.po` -> build.
Applications call `p33r0x::i18n::init()` once at startup. Details: `docs/I18N.en.md`.

## Installation

The core builds as a versioned shared library: the file is
`libp33r0x_core.so.0.1.0`, the soname `libp33r0x_core.so.0` (SOVERSION = the
project major = the ABI boundary; bump the major on an ABI break). FHS
installation (`GNUInstallDirs`; on 64-bit systems the libdir is detected
automatically — lib/lib64):

```sh
cmake --build build/release
cmake --install build/release                      # defaults to /usr/local
DESTDIR=$PWD/stage cmake --install build/release   # staging for packagers
```

What is installed:

- `<libdir>/libp33r0x_core.so*` — the library
- `<includedir>/p33r0x/...` — headers (consumer: `-I<includedir>/p33r0x`, then
  `#include <crypto/gost.h>` — the same style as inside the project)
- `<libdir>/cmake/p33r0x-core/...` — the CMake package:
  `find_package(p33r0x-core REQUIRED)` provides the `p33r0x::core` target
  (public interface + a version check, `SameMajorVersion`)
- `<libdir>/pkgconfig/p33r0x-core.pc` — pkg-config (non-CMake consumers)
- `<localedir>/ru/LC_MESSAGES/p33r0x.mo` — translation catalogs
- `<bindir>/p33r0x-ctl` — the console client (below)
- `<bindir>/p33r0x-seedgen` — the DNS-seed manifest generator
- `<bindir>/p33r0x-relayd` — the seed node daemon (rendezvous relay, DHT, addr-echo)
- `<systemd-unit-dir>/p33r0x-relayd.service` — the systemd unit for relayd
  (default `lib/systemd/system`, override with `-DP33R0X_SYSTEMD_UNIT_DIR=`)
- `<sysconfdir>/p33r0x/relayd.yaml` — the default relayd configuration

## CLI: p33r0x-ctl

The phase-1 console client (`p33r0x-ctl`): a direct connection between two nodes
over TCP with a v1 handshake and end-to-end encryption. Installed to `<bindir>`.

```sh
p33r0x-ctl listen  [--identity FILE] [--port N] [--bind HOST] [--password PW]
                      [--plaintext] [--expect-fp FP] [--yes] [--catalog-dir DIR]
p33r0x-ctl connect [--identity FILE] [--password PW] [--plaintext]
                      [--expect-fp FP] [--yes] [--catalog-dir DIR] HOST PORT
p33r0x-ctl punch   [--identity FILE] [--password PW] [--plaintext]
                      [--relay HOST:PORT] [--addr-echo HOST:PORT]
                      [--attempts N] [--window MS] [--wait SEC]
                      [--catalog-dir DIR] PEER_FINGERPRINT
p33r0x-ctl onion [--listen] NAME [--identity FILE] [--password PW]
                      [--plaintext] [--dht HOST:PORT] [--dht-node NODE_ID]
                      [--advertise HOST] [--expect-fp FP] [--yes]
                      [--catalog-dir DIR]
```

Identity: an encrypted container (password via `--password` or a terminal prompt)
or a plaintext PEM (`--plaintext`, development only); created on first run.
Peer fingerprint verification (MITM protection): `--expect-fp FP` (display format
or hex), `--yes` (accept any with a warning), an interactive prompt on a tty;
without a trust decision in non-tty mode — refusal.

Demo (two terminals):

```sh
# terminal 1 — listen
p33r0x-ctl listen --port 5555 --yes
# terminal 2 — connect and write
p33r0x-ctl connect --yes localhost 5555
```

Punch (hole punching through a seed node, PLAN §5.2): both sides run the same
command with each other's fingerprint — every attempt registers the observed
UDP address (queried through the very socket that punches), looks the peer up
in the rendezvous relay, punches, and exchanges a message over the reliable
UDP channel. Each attempt retries up to three rounds (a fresh socket and
registration per round), so a peer registration that lags the lookup does not
fail the attempt. `--attempts N` repeats the cycle and prints the success rate
(the phase-2 acceptance statistic); the exit status is 0 when at least one
attempt succeeded. The relay and the addr-echo server are required (`--relay`,
`--addr-echo` — no seed is hard-coded); the fingerprint pair filters the
punches, so there is no trust prompt. The positional argument is the peer's
fingerprint — the `local identity:` line of `p33r0x-ctl nodeid` (not the
`node_id:` line). `--nat-probe HOST:PORT` classifies the NAT through a
second addr-echo endpoint (e.g. a second `p33r0x-relayd` instance with
`addr_echo.enabled: true` on another port of the seed host; the first
endpoint is `--addr-echo`) and prints the verdict (`cone`/`symmetric`/
`unknown`) after a failed attempt — `symmetric` means a direct punch was
never going to work (relay fallback, PLAN §5.6). Demo (both terminals; the
seed node runs `p33r0x-relayd` with `addr_echo.enabled: true`):

```sh
# terminal 1 — identity A (p33r0x-ctl nodeid --identity a.pem prints its fingerprint)
p33r0x-ctl punch --identity a.pem --attempts 5 --relay seed.example.org:4202 \
    --addr-echo seed.example.org:4204 PEER_FINGERPRINT_B
# terminal 2 — identity B
p33r0x-ctl punch --identity b.pem --attempts 5 --relay seed.example.org:4202 \
    --addr-echo seed.example.org:4204 PEER_FINGERPRINT_A
```

Onion (phase 3, `docs/ONION.en.md`): chat with a peer by name through the onion
chain via the seed relay — no direct connection; the peers do not see each
other's IP addresses. Side B runs `p33r0x-ctl onion --listen NAME ...`
(registers the name in the DHT and waits for a connection); side A runs
`p33r0x-ctl onion NAME ...` (resolves the name to the peer's onion descriptor,
runs the handshake and chats). `--dht HOST:PORT` and `--dht-node NODE_ID` (the
seed relay's DHT address and node_id) are required; `--advertise HOST` is the
host to advertise in the onion descriptor (default `127.0.0.1` — loopback
demos only; use the public address in real use). On the seed node
`p33r0x-relayd` must have the DHT and onion roles enabled (`onion.enabled`,
`dht.advertise_host`). Demo (both terminals):

```sh
# terminal 1 — side B (the name "bob")
p33r0x-ctl onion --listen bob --dht seed.example.org:4203 --dht-node NODE_ID --yes
# terminal 2 — side A (writes; B prints "peer: ...")
p33r0x-ctl onion bob --dht seed.example.org:4203 --dht-node NODE_ID --yes
```

Russian UI: `LANG=ru_RU.UTF-8 p33r0x-ctl ...` (catalogs from the installation or
`--catalog-dir build/dev/po` for runs from the build tree).

Other binaries: `p33r0x-seedgen` generates the DNS-seed manifest (hex for the
seed domain's TXT record; `--help`); `p33r0x-relayd` is the seed node daemon
(the rendezvous relay is always on; the DHT node and addr-echo roles are
optional, in the config) — YAML configuration (`/etc/p33r0x/relayd.yaml`; the
built-in defaults are used when the file is missing; `--config PATH`
overrides), a systemd unit, graceful SIGINT/SIGTERM shutdown. Details:
`docs/SEED_NODE.en.md`.

## Documentation

API documentation (Doxygen) is built in both languages at once:

```sh
cmake --build build/dev --target doc     # EN + RU
cmake --build build/dev --target doc-en  # English only
cmake --build build/dev --target doc-ru  # Russian only
```

Result: `build/dev/docs/en/html` and `build/dev/docs/ru/html`.

Project documents (bilingual — .ru.md / .en.md pairs):

- `PLAN.ru.md` / `PLAN.en.md` — detailed development plan (architecture, crypto, protocol, phases)
- `docs/VERSIONING.ru.md` / `docs/VERSIONING.en.md` — protocol versioning and crypto agility (suites, PQ migration)
- `docs/PROTOCOL.ru.md` / `docs/PROTOCOL.en.md` — wire-protocol specification (handshake, envelope, DHT, relay, addr-echo)
- `docs/I18N.ru.md` / `docs/I18N.en.md` — gettext localization: design, workflow, integration
- `docs/RISKS.ru.md` / `docs/RISKS.en.md` — risk register
- `docs/PHASE0.ru.md` / `docs/PHASE0.en.md` — GOST stack verification results (gost-engine)
- `docs/SEED_NODE.ru.md` / `docs/SEED_NODE.en.md` — deploying the seed node (VPS): relayd, firewall, DNS seed
- `docs/THREAT_MODEL.ru.md` / `docs/THREAT_MODEL.en.md` — threat model (assets, adversaries, threats, mitigations)
- `docs/RELAY_GUIDE.ru.md` / `docs/RELAY_GUIDE.en.md` — relay operation guide (operations, federation, monitoring)
- `docs/ONION.ru.md` / `docs/ONION.en.md` — onion routing design (phase 3: chains, Sphinx layers, PoP, guards)
- `tests/phase0/` — primitive PoC tests (CLI + EVP API)

## Status

**Phases 1–3 and NAT traversal (steps A–B): done.**

What is ready:

- **Core** — the shared library `libp33r0x_core.so` with FHS installation
  (library, headers, pkg-config, translation catalogs):
  - `core/crypto` — GOST primitives: 34.10-2012 signature, Streebog, Kuznechik,
    ECDH, HKDF/PBKDF2;
  - `core/identity` — password-protected key store, identity, device
    certificate, rotation certificate, contacts, the name service
    (name -> account);
  - `core/protocol` — handshake (mutual signatures, fingerprint verification,
    crypto-suite negotiation), session (envelopes, replay protection, TTL),
    suite registry `suite.h`;
  - `core/net` — TCP framing; UDP datagrams + reliable UDP (ARQ) with hole
    punching built in; addr-echo (STUN-like observed address); NAT-type probe;
    rendezvous relay (server + client);
  - `core/dht` — Kademlia node: NodeId, k-bucket routing table, owner-signed
    records, store/lookup with replication;
  - `core/onion` — onion routing: Sphinx layers (GOST), PoP node
    authentication, chains, intro points (signed onion descriptors in the
    DHT), the guard store, a reliable message channel (ARQ over onion) with
    an idle keepalive + jitter (TA v1);
  - `core/bootstrap` — the discovery chain config -> DNS (seed manifest) ->
    IRC -> mDNS (each method can be disabled in the config);
  - `core/i18n` — gettext localization (`po/ru.po`, 154 strings).
- **CLI** — `p33r0x-ctl` (`listen`/`connect`/`punch`/`onion`/`nodeid`, TOFU
  fingerprint check, encrypted and plaintext identity, Russian
  localization), `p33r0x-seedgen` (DNS-seed manifest generator),
  `p33r0x-relayd` (seed node daemon: rendezvous relay, DHT, addr-echo,
  onion-hop roles); installed to `<bindir>`.
- **Quality** — 344 tests green (dev/asan/tsan/release); clang-tidy: 0
  warnings; documentation EN+RU: 0 warnings.

NAT traversal (PLAN §5.2): reliable UDP with hole punching; observed-address
exchange via the DHT (step A: addr-echo, NAT probe, signed peer-address
records) and via the rendezvous relay (step B). The >= 70% direct-connection
success rate is measured on real networks (VPS); symmetric NATs fall back to
relays. Phase 3 adds onion routing: chat through relay chains
(`p33r0x-ctl onion`, the seed relay as the chain hop) — details:
`docs/ONION.en.md`.

The fingerprint is bound to the crypto suite (docs/VERSIONING.en.md §6.1); the
phase checklist (VERSIONING.en.md §10) is closed: the versioning and crypto
agility infrastructure is in place — suite negotiation in signed handshake
transcripts and a rotation certificate for key rotation.

**Next**: phase 4 — the name service + TTL/mailbox with offline delivery
(PLAN §11); the deferred onion items (8e-3: hybrid direct/onion, guard
sampling, reply relay through NAT — docs/ONION.en.md §16). Details —
PLAN.en.md §11.

## Community

Discuss the project, report issues and hang out in the IRC channel
**#p33r0x** on the **irc.libera.chat** network:

- any IRC client: server `irc.libera.chat`, port 6667 (plain TCP) or
  6697 (TLS), channel `#p33r0x`;
- webchat (no client needed): <https://web.libera.chat/#p33r0x>.

The rendezvous bot (`p33r0x-irc-bot`) lives in the same channel and
answers the `!p33r0x-list` peer-catalogue queries.
