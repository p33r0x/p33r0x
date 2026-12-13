# tests/phase0 — PoC-тесты ГОСТ-стека (Фаза 0)

Проверка gost-engine 3.0.5 (провайдер `gostprov`) на машине разработки.
Результаты и находки — в `docs/PHASE0.md`.

## Запуск

```sh
# CLI-тесты: Стрибог, Кузнечик-CTR/CBC, Магма, негативные тесты
bash tests/phase0/poc_cli.sh

# C-тесты: генерация ключей 34.10-2012, ECDHE, подпись+негативные,
# Кузнечик-CTR, Стрибог, экспорт PEM
gcc -O2 -Wall tests/phase0/poc_vko.c -lcrypto -o /tmp/poc_vko
/tmp/poc_vko /tmp
```

Оба должны закончиться сообщением «ВСЕ ... ТЕСТЫ ПРОЙДЕНЫ» и кодом возврата 0.

## Файлы

- `poc_cli.sh` — тесты через OpenSSL CLI (`-provider default -provider gostprov`).
- `poc_vko.c` — основной PoC через EVP API (генерация ключей только программно:
  CLI genpkey не передаёт параметроет провайдеру).
- `dbg_md_names.c` — отладка: какие имена алгоритмов резолвит `EVP_MD_fetch`.
- `reference/` — выдержки из исходников движка (gost-engine 3.0.5):
  - `test_derive.c` — официальные векторы ВКО (Р 50.1.113-2016 A.9, A.10);
  - `gost_ec_keyx.c` — реализация `VKO_compute_key` (полный ВКО: ECDH+KDF);
  - `gost_prov_keyexch.c` — провайдерский ECDHE (возвращает сырую X-координату).

## Ключевые грабли API (подробнее в docs/PHASE0.md)

1. Генерация ключей требует явного параметроета: `EVP_PKEY_CTX_set_group_name(ctx, "A")`.
2. Property-запрос `provider=gostprov` не работает — использовать `pq=NULL`.
3. Хеши fetch-ить как `md_gost12_512`/`md_gost12_256` (алиасы `streebog*` не резолвятся).
4. Провайдер `default` должен быть загружен: keygen тянет CTR-DRBG оттуда.