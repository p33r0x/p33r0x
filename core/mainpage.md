\if RUSSIAN
# p33r0x — ядро

P2P-мессенджер со сквозным шифрованием на ГОСТ-криптографии и onion-
маршрутизацией. Ядро (`libp33r0x_core`) — библиотека на C++20; помимо
стандартной библиотеки использует OpenSSL (провайдер gost-engine),
yaml-cpp и sqlite.

## Модули

- **crypto** — ГОСТ-криптография: Стрибог и Кузнечик, ключевые пары,
  отпечатки, KDF пароля.
- **identity** — аккаунты (идентичность): хранилище ключей под паролем,
  контакты, сертификаты устройств.
- **protocol** — рукопожатие, сессии, конверты, согласование
  криптографических наборов.
- **net** — транспорт TCP/UDP, надёжный UDP с hole punching,
  rendezvous-реле, addr-echo.
- **dht** — таблица маршрутизации Kademlia на Стрибог, подписанные
  владельцем записи, store/lookup с репликацией.
- **bootstrap** — цепочка обнаружения: конфиг, DNS-seed, IRC, mDNS.
- **i18n** — локализация gettext.
- **log** — фасад операционной телеметрии: уровни, обработчик, порог
  (ядро молчит без обработчика; стоки ставит приложение).

Начало — [список классов](annotated.html) или [список файлов](files.html).
\else
# p33r0x core

A peer-to-peer messenger with end-to-end GOST encryption and onion
routing. The core (`libp33r0x_core`) is a C++20 library; beyond the
standard library it uses OpenSSL (the gost-engine provider), yaml-cpp
and sqlite.

## Modules

- **crypto** — GOST cryptography: Streebog and Kuznechik, key pairs,
  fingerprints, the password KDF.
- **identity** — accounts (identity): the password-protected key store,
  contacts, device certificates.
- **protocol** — handshake, sessions, envelopes, crypto suite agreement.
- **net** — TCP/UDP transport, reliable UDP with hole punching, the
  rendezvous relay, addr-echo.
- **dht** — a Kademlia routing table over Streebog, owner-signed records,
  store/lookup with replication.
- **bootstrap** — the discovery chain: config, DNS seed, IRC, mDNS.
- **i18n** — gettext localization.
- **log** — the operational-telemetry facade: levels, handler, threshold
  (the core stays silent without a handler; the application installs the
  sinks).

Start from the [class list](annotated.html) or the [file list](files.html).
\endif