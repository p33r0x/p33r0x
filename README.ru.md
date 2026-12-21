# p33r0x — P2P-мессенджер со сквозным шифрованием на ГОСТ

> English version: [README.en.md](README.en.md)

Статус сборки: [![CI](https://github.com/p33r0x/p33r0x/actions/workflows/ci.yml/badge.svg)](https://github.com/p33r0x/p33r0x/actions/workflows/ci.yml)

P2P-мессенджер со сквозным шифрованием на ГОСТ-криптографии и onion-маршрутизацией.
Без центрального сервера: узлы бывают клиентскими и ретрансляторами. Клиент может
иметь несколько устройств — они автоматически синхронизируют сообщения.
Недоставленные сообщения имеют TTL (по умолчанию 7 дней).

## Возможности

- полностью P2P: без центрального сервера, без единой точки отказа
- сквозное шифрование на ГОСТ-алгоритмах (подпись, хеш, блочный шифр, выработка ключа)
- onion-маршрутизация через цепочки ретрансляторов (ретранслятором может стать любой узел)
- прямые соединения, где возможно: надёжный UDP с hole punching (обмен наблюдаемыми
  адресами через DHT и rendezvous-релей), фолбэк на onion
- мультиустройственность: автоматическая синхронизация истории сообщений между устройствами
- сервис имён пользователя (человекочитаемое имя -> ключ пользователя, без центрального реестра)
- TTL для недоставленных сообщений (и для записей сети)
- базовые групповые чаты (приглашение, рассылка, ротация группового ключа)
- криптогибкость: версионируемый протокол + номерные криптографические наборы,
  спроектированные для будущего перехода на постквантовые алгоритмы
  (docs/VERSIONING.en.md)
- локализация (gettext): английские msgid в коде, русский каталог (po/ru.po),
  корректный откат на английский при отсутствующей локали/каталоге (docs/I18N.ru.md)
- клиенты: Linux (Qt 6), Android (Qt 6); iOS — опционально, позже
- данные v1: текст и файлы; звонки/голос зарезервированы в протоколе, не реализованы
- лицензия: GPL-3.0-or-later

## Шифрование

- ГОСТ Р 34.10-2012 (512 бит, параметроет A) — подписи идентичности, сертификаты устройств
- Стрибог-512/256 — отпечатки, MAC-ключи, хеши файлов
- Кузнечик-CTR + HMAC-Streebog-512 (Encrypt-then-MAC) — AEAD сообщений
- ECDH (34.10) + HKDF-Streebog, привязанный к транскрипту рукопожатия — сессионные ключи
- PBKDF2-HMAC-Streebog-512 — контейнеры ключей под паролем
- Провайдер: gost-engine 3.x как провайдер OpenSSL 3.4+/4.x (подробности: docs/PHASE0.ru.md)

Версионность и криптогибкость (PLAN §3.7, docs/VERSIONING.ru.md): протокол несёт байт
версии и согласует номерной криптографический набор (u16) внутри подписанного
транскрипта рукопожатия — алгоритмы можно заменять (включая постквантовую
миграцию через гибридные наборы ГОСТ+PQ), не ломая протокол, идентичности или
хранящиеся артефакты.

## Сборка

Требования: CMake >= 3.28, компилятор с поддержкой C++20, OpenSSL >= 3.4
с провайдером ГОСТ (`gostprov`, пакет `dev-libs/gost-engine`), GoogleTest,
doxygen (опционально, для цели `doc`), clang-tidy (опционально, для пресета
`clang-tidy`), GNU gettext — msgfmt/xgettext/msgmerge (опционально, для
локализации/NLS; без них сборка работает, gettext — тождественная замена).

Пресеты (configure + build + test в одном):

```sh
cmake --preset dev         && cmake --build --preset dev         && ctest --preset dev
cmake --preset release     && cmake --build --preset release     && ctest --preset release
cmake --preset asan        && cmake --build --preset asan        && ctest --preset asan
cmake --preset tsan        && cmake --build --preset tsan        && ctest --preset tsan
cmake --preset clang-tidy  && cmake --build --preset clang-tidy
```

Типы сборки: `Debug`, `Release`, `MinSizeRel`, `RelWithDebInfo`, `ASAN`, `TSAN`
(последние два — кастомные, в стиле gromacs: флаги санитайзеров через
`CMAKE_CXX_FLAGS_<CONFIG>`). clang-tidy включается опцией
`P33R0X_ENABLE_CLANG_TIDY=ON` (конфиг — `.clang-tidy` в корне).

Тесты — на GoogleTest; каждый `TEST` регистрируется в ctest отдельно
(`gtest_discover_tests`).

Замечание: в ASAN-сборках тестовых бинарников детект утечек выключен по
умолчанию (`__asan_default_options` в `tests/common/test_util.h`) —
LeakSanitizer требует ptrace и в контейнерах/песочницах обычно ограничен;
без этого бинарник падает ещё на старте, что ломало бы и обнаружение тестов
при сборке. Включить проверку утечек на хостовой машине:
`ASAN_OPTIONS=detect_leaks=1 ./build/asan/tests/test_crypto`
(переменная окружения имеет приоритет над дефолтом).

## Локализация (gettext)

NLS включён по опции `P33R0X_ENABLE_NLS` (авто-детект: msgfmt/xgettext/msgmerge
+ libintl.h). Строки в коде — английские msgid: `gettext("session: replay (old seq)")`;
переводы — `po/ru.po` (домен `p33r0x`). При выключенном NLS `gettext`/`N_` —
тождественные макросы: код не зависит от libintl и возвращает английские msgid.
Сообщения с аргументами — `i18n::format(gettext("...: {0}"), x)` (плейсхолдеры
`{N}` в переводах сохранять обязательно).

Порядок работы: добавить строку -> `cmake --build build/dev --target pot` ->
`--target po-merge` -> перевести новые записи в `po/ru.po` -> собрать.
Приложения один раз при старте вызывают `p33r0x::i18n::init()`.
Подробно: `docs/I18N.ru.md`.

## Установка

Ядро собирается versioned shared-библиотекой: файл
`libp33r0x_core.so.0.1.0`, soname `libp33r0x_core.so.0` (SOVERSION = мажор
версии проекта = граница ABI; при поломке ABI повышается мажор). Установка по
FHS (`GNUInstallDirs`; на 64-битных системах libdir определяется
автоматически — lib/lib64):

```sh
cmake --build build/release
cmake --install build/release                      # по умолчанию в /usr/local
DESTDIR=$PWD/stage cmake --install build/release   # стадинг для пакеров
```

Что устанавливается:

- `<libdir>/libp33r0x_core.so*` — библиотека
- `<includedir>/p33r0x/...` — заголовки (потребитель: `-I<includedir>/p33r0x`,
  затем `#include <crypto/gost.h>` — тот же стиль, что внутри проекта)
- `<libdir>/cmake/p33r0x-core/...` — CMake-пакет:
  `find_package(p33r0x-core REQUIRED)` даёт таргет `p33r0x::core`
  (публичный интерфейс + проверка версии, `SameMajorVersion`)
- `<libdir>/pkgconfig/p33r0x-core.pc` — pkg-config (для не-CMake потребителей)
- `<localedir>/ru/LC_MESSAGES/p33r0x.mo` — каталоги переводов
- `<bindir>/p33r0x-ctl` — консольный клиент (ниже)
- `<bindir>/p33r0x-seedgen` — генератор DNS-seed манифеста
- `<bindir>/p33r0x-relayd` — демон seed-узла (rendezvous-реле, DHT, addr-echo)
- `<systemd-unit-dir>/p33r0x-relayd.service` — systemd-юнит для relayd
  (по умолчанию `lib/systemd/system`, переопределяется `-DP33R0X_SYSTEMD_UNIT_DIR=`)
- `<sysconfdir>/p33r0x/relayd.yaml` — дефолтный конфиг relayd

## CLI: p33r0x-ctl

Консольный клиент фазы 1 (`p33r0x-ctl`): прямое соединение двух узлов по TCP
с рукопожатием v1 и сквозным шифрованием. Устанавливается в `<bindir>`.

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

Аккаунт: зашифрованный контейнер (пароль через `--password` или запрос в
терминале) либо открытый PEM (`--plaintext`, только разработка); создаётся при
первом запуске. Сверка отпечатка собеседника (защита от MITM): `--expect-fp FP`
(формат отображения или hex), `--yes` (принять любого с предупреждением)
или интерактивный запрос в tty; если tty нет и флаги не заданы — отказ.

Демонстрация (два терминала):

```sh
# терминал 1 — слушать
p33r0x-ctl listen --port 5555 --yes
# терминал 2 — подключиться и писать
p33r0x-ctl connect --yes localhost 5555
```

Punch (hole punching через seed-узел, PLAN §5.2): обе стороны запускают одну и
ту же команду с отпечатком друг друга — каждая попытка регистрирует
наблюдаемый UDP-адрес (запрошенный через тот самый сокет, которым делается
пробой), находит собеседника в реле rendezvous, выполняет пробой и обменивается
сообщением по надёжному UDP-каналу. Каждая попытка повторяется до трёх
раундов (новый сокет и регистрация на каждый раунд), поэтому отстающая
регистрация собеседника не валит попытку. `--attempts N` повторяет цикл и
печатает долю успешных попыток (статистика приёмки фазы 2); код возврата 0,
если удалась хотя бы одна попытка. Реле и сервер addr-echo обязательны
(`--relay`, `--addr-echo` — seed нигде не захардкожен); пробой фильтруется
парой отпечатков, поэтому запросов доверия нет. Позиционный аргумент —
отпечаток собеседника: строка «локальный аккаунт:» вывода `p33r0x-ctl nodeid`
(не строка `node_id:`). `--nat-probe HOST:PORT` классифицирует NAT через
второй эндпоинт addr-echo (например, второй экземпляр `p33r0x-relayd` с
`addr_echo.enabled: true` на другом порту seed-хоста; первый эндпоинт —
`--addr-echo`) и печатает вердикт (`cone`/`symmetric`/`unknown`) после
неудачной попытки — `symmetric` означает, что прямой пробой заведомо не
обойтись (фолбэк через реле, PLAN §5.6). Демонстрация (оба терминала; на
seed-узле запущен `p33r0x-relayd` с `addr_echo.enabled: true`):

```sh
# терминал 1 — аккаунт A (p33r0x-ctl nodeid --identity a.pem печатает его отпечаток)
p33r0x-ctl punch --identity a.pem --attempts 5 --relay seed.example.org:4202 \
    --addr-echo seed.example.org:4204 PEER_FINGERPRINT_B
# терминал 2 — аккаунт B
p33r0x-ctl punch --identity b.pem --attempts 5 --relay seed.example.org:4202 \
    --addr-echo seed.example.org:4204 PEER_FINGERPRINT_A
```

Onion (фаза 3, `docs/ONION.ru.md`): чат с собеседником по имени через
onion-цепочку через seed-реле — без прямого соединения; собеседники не видят
IP-адреса друг друга. Сторона B запускает `p33r0x-ctl onion --listen NAME ...`
(регистрирует имя в DHT и ждёт соединения); сторона A — `p33r0x-ctl onion NAME
...` (разрешает имя в onion-дескриптор собеседника, выполняет рукопожатие и
общается). Обязательны `--dht HOST:PORT` и `--dht-node NODE_ID` (адрес DHT и
node_id seed-реле); `--advertise HOST` — хост для анонса в onion-дескрипторе
(по умолчанию `127.0.0.1` — только для демонстраций на loopback; в боевом
использовании — публичный адрес). На seed-узле `p33r0x-relayd` должны быть
включены роли DHT и onion (`onion.enabled`, `dht.advertise_host`).
Демонстрация (оба терминала):

```sh
# терминал 1 — сторона B (имя "bob")
p33r0x-ctl onion --listen bob --dht seed.example.org:4203 --dht-node NODE_ID --yes
# терминал 2 — сторона A (пишет; B печатает "peer: ...")
p33r0x-ctl onion bob --dht seed.example.org:4203 --dht-node NODE_ID --yes
```

Русский интерфейс: `LANG=ru_RU.UTF-8 p33r0x-ctl ...` (каталоги из установки либо
`--catalog-dir build/dev/po` для запусков из дерева сборки).

Другие бинарники: `p33r0x-seedgen` генерирует DNS-seed манифест (hex для
TXT-записи seed-домена; `--help`); `p33r0x-relayd` — демон seed-узла
(rendezvous-реле включён всегда; роли DHT-узла и addr-echo — опционально,
в конфиге) — конфиг на YAML (`/etc/p33r0x/relayd.yaml`; если файла нет —
встроенные дефолты; `--config PATH` — явный путь), systemd-юнит, graceful-
остановка по SIGINT/SIGTERM. Подробно — `docs/SEED_NODE.ru.md`.

## Документация

API-документация (Doxygen) строится на двух языках сразу:

```sh
cmake --build build/dev --target doc     # EN + RU
cmake --build build/dev --target doc-en  # только английский
cmake --build build/dev --target doc-ru  # только русский
```

Результат: `build/dev/docs/en/html` и `build/dev/docs/ru/html`.

Проектные документы (двуязычные — пары .ru.md / .en.md):

- `PLAN.ru.md` / `PLAN.en.md` — подробный план разработки (архитектура, крипта, протокол, фазы)
- `docs/VERSIONING.ru.md` / `docs/VERSIONING.en.md` — версионность протокола и криптогибкость
  (криптографические наборы, PQ-миграция)
- `docs/PROTOCOL.ru.md` / `docs/PROTOCOL.en.md` — спецификация wire-протоколов (рукопожатие, конверт, DHT, реле, addr-echo)
- `docs/I18N.ru.md` / `docs/I18N.en.md` — локализация gettext: устройство, порядок работы, интеграция
- `docs/RISKS.ru.md` / `docs/RISKS.en.md` — реестр рисков
- `docs/PHASE0.ru.md` / `docs/PHASE0.en.md` — результаты проверки ГОСТ-стека (gost-engine)
- `docs/SEED_NODE.ru.md` / `docs/SEED_NODE.en.md` — развёртывание seed-узла (VPS): relayd, файрвол, DNS-seed
- `docs/THREAT_MODEL.ru.md` / `docs/THREAT_MODEL.en.md` — модель угроз (активы, противники, угрозы, меры)
- `docs/RELAY_GUIDE.ru.md` / `docs/RELAY_GUIDE.en.md` — руководство оператора реле (эксплуатация, федерация, мониторинг)
- `docs/ONION.ru.md` / `docs/ONION.en.md` — дизайн onion routing (фаза 3: цепочки, Sphinx-слои, PoP, guard'ы)
- `tests/phase0/` — PoC-тесты примитивов (CLI + EVP API)

## Статус

**Фазы 1–3 и NAT traversal (шаги A–B): выполнены.**

Что готово:

- **Ядро** — shared-библиотека `libp33r0x_core.so` с установкой по FHS
  (библиотека, заголовки, pkg-config, каталоги переводов):
  - `core/crypto` — ГОСТ-примитивы: подпись 34.10-2012, Стрибог, Кузнечик,
    ВКО, HKDF/PBKDF2;
  - `core/identity` — хранилище ключей под паролем, идентичность, сертификат
    устройства, ротационный сертификат, контакты, сервис имён
    (имя -> аккаунт);
  - `core/protocol` — рукопожатие (взаимные подписи, сверка отпечатков,
    согласование криптографических наборов), сессия (конверты, защита от
    replay, TTL), реестр наборов `suite.h`;
  - `core/net` — TCP-фреймы; UDP-датаграммы + надёжный UDP (ARQ) со встроенным
    hole punching; addr-echo (STUN-подобный наблюдаемый адрес); зонд типа NAT;
    rendezvous-релей (сервер + клиент);
  - `core/dht` — узел Kadемлии: NodeId, k-bucket таблица маршрутизации,
    подписанные владельцем записи, store/lookup с репликацией;
  - `core/onion` — onion-маршрутизация: слои Sphinx (ГОСТ), PoP-
    аутентификация узлов, цепочки, intro-точки (подписанные onion-
    дескрипторы в DHT), guard-хранилище, надёжный канал сообщений (ARQ
    поверх onion) с idle-keepalive и джиттером (TA v1);
  - `core/bootstrap` — цепочка обнаружения config -> DNS (seed-манифест) ->
    IRC -> mDNS (каждый способ отключается в конфиге);
  - `core/i18n` — локализация gettext (`po/ru.po`, 154 строки).
- **CLI** — `p33r0x-ctl` (`listen`/`connect`/`punch`/`onion`/`nodeid`,
  TOFU-сверка отпечатка, зашифрованная и открытая идентичность, русская
  локализация), `p33r0x-seedgen` (генератор DNS-seed манифеста),
  `p33r0x-relayd` (демон seed-узла: роли rendezvous-реле, DHT, addr-echo,
  onion-hop); устанавливаются в `<bindir>`.
- **Качество** — 344 теста зелёные (dev/asan/tsan/release); clang-tidy: 0
  замечаний; документация EN+RU: 0 предупреждений.

NAT traversal (PLAN §5.2): надёжный UDP с hole punching; обмен наблюдаемыми
адресами через DHT (шаг A: addr-echo, зонд типа NAT, подписанные записи
адресов пиров) и через rendezvous-релей (шаг B). Цель >= 70 % успеха прямых
соединений измеряется на реальных сетях (VPS); симметричные NAT используют
релей. Фаза 3 добавляет onion-маршрутизацию: чат через цепочки реле
(`p33r0x-ctl onion`, seed-реле как хоп цепочки) — подробно:
`docs/ONION.ru.md`.

Отпечаток привязан к криптографическому набору (docs/VERSIONING.ru.md §6.1);
чек-лист фазы (VERSIONING.ru.md §10) закрыт: инфраструктура версионности и
криптогибкости на месте — согласование наборов в подписанных транскриптах
рукопожатия и ротационный сертификат для смены ключа.

**Далее**: фаза 4 — сервис имён + TTL/mailbox с оффлайн-доставкой
(PLAN §11); отложенные пункты onion (8e-3: гибрид прямо/onion, guard-
сэмплинг, ответный реле через NAT — docs/ONION.ru.md §16). Подробно —
PLAN.ru.md §11.

## Сообщество

Обсуждения, сообщения о проблемах и общение — в IRC-канале
**#p33r0x** на сети **irc.libera.chat**:

- любой IRC-клиент: сервер `irc.libera.chat`, порт 6667 (plain TCP) или
  6697 (TLS), канал `#p33r0x`;
- веб-чат (без клиента): <https://web.libera.chat/#p33r0x>.

В том же канале живёт rendezvous-бот (`p33r0x-irc-bot`) и отвечает на
запросы каталога пиров `!p33r0x-list`.