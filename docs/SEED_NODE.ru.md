# p33r0x — развёртывание seed-узла (VPS)

> English version: [SEED_NODE.en.md](SEED_NODE.en.md)

Seed-узел — это демон `p33r0x-relayd` (rendezvous-реле, PLAN §5.3/§5.5):
реестр, связывающий пиров за NAT (регистрация по отпечатку, обмен
адресами). Домен seed-узла может служить ещё и **DNS-seed**: TXT-запись
с hex-манифестом бутстрап-контактов (генерирует `p33r0x-seedgen`).

Демон работает от непривилегированного пользователя `p33r0x`
(`acct-user/p33r0x`, `acct-group/p33r0x`); юнит systemd уже содержит
`User=`/`Group=` и hardening (`NoNewPrivileges`, `ProtectHome`,
`PrivateTmp`, `Restart=on-failure`).

## 1. Установка на VPS

```sh
emerge net-p2p/p33r0x
```

Пакет ставит: `p33r0x-relayd`, `p33r0x-ctl`, `p33r0x-seedgen`,
systemd-юнит, `/etc/p33r0x/relayd.yaml` и тянет `acct-user/p33r0x` +
`acct-group/p33r0x` (RDEPEND).

## 2. Конфигурация relayd

`/etc/p33r0x/relayd.yaml` — все ключи опциональны (значения ниже —
дефолты; без файла демон стартует на встроенных дефолтах):

```yaml
listen:
  host: "0.0.0.0"        # адрес (пусто = все интерфейсы)
  port: 4202             # порт (0 = эфемерный)

policy:
  max_connections: 64    # кап одновременных соединений (PLAN §5.3)
  io_timeout_ms: 5000    # I/O-таймаут на соединение, мс
```

## 3. Автозапуск

```sh
systemctl enable --now p33r0x-relayd
systemctl status p33r0x-relayd
```

## 4. Фаервол

Открыть **TCP 4202** (rendezvous-порт):

```sh
# ufw
ufw allow 4202/tcp
# или firewalld
firewall-cmd --permanent --add-port=4202/tcp && firewall-cmd --reload
```

## 5. DNS

- **A/AAAA**: `seed.p33r0x.io` → IP VPS (клиенты подключаются к реле по
  имени).
- **TXT** (DNS-seed, опционально): манифест — см. §6.

## 6. DNS-seed (TXT-манифест)

Манифест — бинарный: `{ver u8, ts u64, ttl u64, count u16,
[node_id(32) | host_len u8 | host | port u16]…}`, отдаётся hex-строками
в TXT-записях домена (строки склеиваются, затем hex-декод). **Подписи
нет**: бутстрап доставляет лишь кандидатов, доверие — сверка отпечатка
в рукопожатии (PLAN §3.4/§5.8).

Генерация (`p33r0x-seedgen`):

`node_id` — 256-битный идентификатор узла DHT (Стрибог-256 от
`"p33r0x/nodeid/v1" || x||y` открытого ключа аккаунта; PLAN §5.2).
**Файл аккаунта на VPS не нужен**: реле не читает его (пиры
сопоставляются по отпечаткам из REGISTER), в манифест попадает
только производный hex64. Аккаунт — это идентичность оператора
seed-узла: сгенерировать где удобно, `.pem` держать в безопасности
(он понадобится, если на этом же VPS поднимут полный узел — тогда
`/var/lib/p33r0x/identity.pem`, владелец `p33r0x:p33r0x`, права
`600`, запуск с `--identity`). Если файла ещё нет, аккаунт
создаётся при первом запуске (пароль запрашивается интерактивно).
Получить `node_id` из аккаунта seed-узла:

```sh
p33r0x-ctl nodeid --identity /path/to/p33r0x-identity.pem
# local identity: <отпечаток>
# node_id: <hex64>
```

```sh
cat > /tmp/seed-peers.yaml << 'YAML'
bootstrap:
  - {node_id: "<hex64 из nodeid>", host: seed.p33r0x.io, port: 4202}
YAML
p33r0x-seedgen --ttl 604800 /tmp/seed-peers.yaml
```

Вывод (hex) разбить на строки ≤ 255 символов и поместить в TXT-запись
домена seed'а. `--ttl` — срок годности манифеста (дефолт 604800 = 7
дней; 0 = никогда) — следите за обновлением или ставьте больший TTL
осознанно. Манифест перечисляет бутстрап-контакты (узлы, к которым
клиенты стучатся за обнаружением); адрес самого реле клиент настраивает
отдельно.

## 7. Проверка

На VPS:

```sh
systemctl status p33r0x-relayd     # active (running)
ss -tlnp | grep 4202               # слушает
journalctl -u p33r0x-relayd -n 20
```

Снаружи:

```sh
dig +short A seed.p33r0x.io
dig +short TXT seed.p33r0x.io      # если манифест опубликован
nc -vz seed.p33r0x.io 4202         # TCP-доступность реле
```

## 8. Конфигурация клиента (пример)

Клиентский bootstrap-YAML (цепочка обнаружения: конфиг → DNS-seed →
IRC → mDNS; каждый способ отключается):

```yaml
bootstrap: []
discovery:
  dns:
    enabled: true
    domain: seed.p33r0x.io
  irc:
    enabled: true
    server: irc.libera.chat
    channel: "#p33r0x"
  mdns:
    enabled: false
```

## 9. Замечания безопасности

- Реле — **неаутентифицированный каталог кандидатов** по замыслу
  (PLAN §5.8): доверие узлу устанавливается сверкой отпечатка в
  рукопожатии, реле не видит открытый текст трафика.
- Защиты из аудита: кап соединений и I/O-таймауты (`policy:` в
  конфиге), кап регистраций на соединение, лимит кадра TCP.
- Демон работает от непривилегированного пользователя `p33r0x`
  (порт 4202 > 1024, конфиг только на чтение).