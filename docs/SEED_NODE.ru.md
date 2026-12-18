# p33r0x — развёртывание seed-узла (VPS)

> English version: [SEED_NODE.en.md](SEED_NODE.en.md)

Seed-узел — демон `p33r0x-relayd`, который может одновременно исполнять
несколько ролей (PLAN §5.2–5.3):

- **rendezvous-реле** (включено всегда) — реестр, связывающий пиров за NAT
  (регистрация по отпечатку, обмен адресами);
- **DHT-узел** (`dht.enabled`) — стабильный якорь распределённой хеш-таблицы
  с публичным IP: отвечает на `FIND_NODE`/`STORE`/`GET` и активно участвует в
  сети — фоновый поток поддерживает таблицу маршрутизации (обнаруживает и
  вытесняет узлы), ре-реплицирует хранимые записи и, если задан
  `advertise_host`, публикует свою подписанную addr-запись (узел можно найти
  в DHT по node_id); узнаёт пиров из входящих запросов;
- **addr-echo** (`addr_echo.enabled`) — STUN-подобный UDP-сервис
  определения наблюдаемого адреса (PLAN §5.2, шаг A).

Домен seed-узла служит ещё и **DNS-seed**: TXT-запись с hex-манифестом
бутстрап-контактов (генерирует `p33r0x-seedgen`). Манифест перечисляет
**DHT-контакты** — через них клиенты входят в DHT.

Демон работает от непривилегированного пользователя `p33r0x`
(`acct-user/p33r0x`, `acct-group/p33r0x`); юнит systemd содержит `User=`/
`Group=`, hardening (`NoNewPrivileges`, `ProtectHome`, `PrivateTmp`,
`Restart=on-failure`) и `EnvironmentFile=-/etc/p33r0x/relayd.env` для пароля
аккаунта. Каталог `/var/lib/p33r0x` создаёт acct-user.

## 1. Установка на VPS

```sh
emerge net-p2p/p33r0x
```

Пакет ставит: `p33r0x-relayd`, `p33r0x-ctl`, `p33r0x-seedgen`, systemd-юнит,
`/etc/p33r0x/relayd.yaml` и тянет `acct-user/p33r0x` + `acct-group/p33r0x`
(RDEPEND).

## 2. Аккаунт узла (идентичность)

Для роли DHT нужен аккаунт узла — зашифрованный контейнер с парой ключей.
Демон его не создаёт (под systemd нет tty), поэтому сделайте заранее:

```sh
sudo -u p33r0x p33r0x-ctl nodeid --identity /var/lib/p33r0x/identity.pem
# пароль: <введите надёжный пароль>
# локальный аккаунт: <отпечаток>
# node_id: <hex64>
```

Сохраните `node_id` (hex64) — он идёт в манифест DNS-seed и дублируется
реле в строке запуска. Файл аккаунта должен быть с правами `600` и
владеть `p33r0x`; это идентичность seed-узла, берегите её.

Если аккаунт зашифрован, демону нужен пароль при старте (неинтерактивно).
Создайте `/etc/p33r0x/relayd.env` (владелец root, режим `600`):

```sh
# /etc/p33r0x/relayd.env
P33R0X_IDENTITY_PASSWORD=<пароль>
```

Юнит systemd подхватывает его через `EnvironmentFile=-/etc/p33r0x/relayd.env`
(дефис = файла нет — не ошибка). Открытый PEM (`--plaintext`) паролем не
требует — его защищает только режим файла.

## 3. Конфигурация relayd

`/etc/p33r0x/relayd.yaml` — все ключи опциональны (значения ниже — дефолты;
без файла демон стартует на встроенных дефолтах). Включите роли DHT и
addr-echo:

```yaml
listen:
  host: "0.0.0.0"
  port: 4202             # rendezvous-реле

policy:
  max_connections: 64    # кап одновременных соединений (PLAN §5.3)
  io_timeout_ms: 5000    # I/O-таймаут на соединение, мс

identity:
  path: /var/lib/p33r0x/identity.pem
  # password_env: P33R0X_IDENTITY_PASSWORD    # имя переменной (дефолт)
  # password_file: /etc/p33r0x/identity.pass  # или файл с паролем (1-я строка)

dht:
  enabled: true          # роль DHT-узла
  host: "0.0.0.0"
  port: 4203             # DHT-RPC (TCP)
  k: 20                  # размер bucket таблицы маршрутизации
  refresh_interval_ms: 60000   # интервал фонового обновления таблицы
  advertise_host: ""     # публичный IP для публикации своей addr-записи
                         # (IP-литерал; "" — активный стор выключен)
  advertise_port: 0      # порт в публикуемой записи (0 — порт DHT)
  bootstrap: []          # опционально: прочие DHT-контакты {node_id, host, port}

addr_echo:
  enabled: true          # роль addr-echo
  host: "0.0.0.0"
  port: 4204             # UDP

logging:
  level: info            # trace|debug|info|warn|error|critical|off
  sink: console          # console (stdout; под systemd — журнал) | syslog
                         # (с меткой p33r0x-relayd) | both
  # file: ""             # опционально: ротируемый файл логов
  # file_size_mb: 10     # размер файла до ротации, МБ
  # file_count: 5        # число хранимых ротаций
```

При обновлении существующего `/etc/p33r0x/relayd.yaml` (от предыдущей
установки) добавьте секции `identity:`, `dht:`, `addr_echo:` — portage не
перезаписывает конфиг сам.

**Журналирование.** Демон пишет операционную телеметрию (входящие
соединения, обслуживание DHT-таблицы, репликацию) через spdlog.
Консольный сток — stdout, под systemd это журнал; `sink: syslog` шлёт
через syslog() с меткой `p33r0x-relayd` (тоже в журнал); `both` включает
два сразу. Опциональный `file:` — ротируемый файл логов. Сообщения —
телеметрия на английском (не переводятся); уровень `debug` добавляет
построчные подробности (RPC DHT, запросы addr-echo).

## 4. Автозапуск

```sh
systemctl enable --now p33r0x-relayd
systemctl status p33r0x-relayd
```

## 5. Фаервол

Открыть **TCP 4202** (rendezvous), **TCP 4203** (DHT-RPC), **UDP 4204**
(addr-echo):

```sh
# ufw
ufw allow 4202/tcp
ufw allow 4203/tcp
ufw allow 4204/udp
# или firewalld
firewall-cmd --permanent --add-port=4202/tcp --add-port=4203/tcp --add-port=4204/udp
firewall-cmd --reload
```

## 6. DNS

- **A/AAAA**: `seed.p33r0x.io` → IP VPS.
- **TXT** (DNS-seed): манифест — см. §7.

## 7. DNS-seed (TXT-манифест)

Манифест — бинарный: `{ver u8, ts u64, ttl u64, count u16,
[node_id(32) | host_len u8 | host | port u16]…}`, отдаётся hex-строками
в TXT-записях домена (строки склеиваются, затем hex-декод). **Подписи
нет**: бутстрап доставляет лишь кандидатов, доверие — сверка отпечатка
в рукопожатии (PLAN §3.4/§5.8).

Манифест перечисляет **DHT-контакты**: `node_id` — DHT-идентификатор
seed-узла (из §2 или из строки запуска реле), `host:port` — его DHT-RPC
адрес (4203). Через эти контакты клиенты входят в DHT.

Генерация (`p33r0x-seedgen`):

```sh
cat > /tmp/seed-peers.yaml << 'YAML'
bootstrap:
  - {node_id: "<hex64 node_id>", host: seed.p33r0x.io, port: 4203}
YAML
p33r0x-seedgen --ttl 604800 /tmp/seed-peers.yaml
```

Вывод (hex) разбить на строки ≤ 255 символов и поместить в TXT-запись
домена seed'а. `--ttl` — срок годности манифеста (дефолт 604800 = 7 дней;
0 = никогда) — следите за обновлением или ставьте больший TTL осознанно.

Рendezvous-реле (4202) и addr-echo (4204) в манифест не входят: он
предназначен строго для DHT-бутстрап-контактов.

## 8. Проверка

На VPS:

```sh
systemctl status p33r0x-relayd          # active (running)
journalctl -u p33r0x-relayd -n 20       # строки запуска: rendezvous / dht / addr-echo
ss -tlnp | grep -E '4202|4203'          # TCP-порты слушают
ss -ulnp | grep 4204                    # UDP-порт слушает
```

Снаружи:

```sh
dig +short A seed.p33r0x.io
dig +short TXT seed.p33r0x.io           # если манифест опубликован
nc -vz seed.p33r0x.io 4202              # TCP-доступность реле
nc -vz seed.p33r0x.io 4203              # TCP-доступность DHT
```

## 9. Конфигурация клиента (пример)

Клиентский bootstrap-YAML (цепочка обнаружения: конфиг → DNS-seed →
IRC → mDNS; каждый способ отключается). DNS-seed возвращает DHT-контакты
из манифеста:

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

## 10. Замечания безопасности

- Реле — **неаутентифицированный каталог кандидатов** по замыслу
  (PLAN §5.8): доверие узлу устанавливается сверкой отпечатка в
  рукопожатии, реле не видит открытый текст трафика.
- DHT-записи подписаны владельцем; отравление отсекается проверкой
  подписи потребителем. Публичный DHT-узел — цель (eclipse/отравление
  таблицы), поэтому в манифесте полезно перечислять несколько
  независимых контактов.
- Защиты из аудита: кап соединений и I/O-таймауты (`policy:` в конфиге),
  кап регистраций на соединение, лимит кадра TCP.
- Демон работает от непривилегированного пользователя `p33r0x` (порты
  > 1024, конфиг только на чтение); аккаунт — `600`, пароль — в
  `/etc/p33r0x/relayd.env` (root, `600`).
- Роль DHT участвует активно: поддерживает таблицу маршрутизации (фоновый
  refresh), ре-реплицирует хранимые записи, публикует свою подписанную
  addr-запись (если задан `advertise_host`) и узнаёт пиров из входящих
  запросов. Запросы DHT-RPC несут node_id отправителя — wire-формат изменён
  до запуска сети, старые и новые узлы несовместимы.