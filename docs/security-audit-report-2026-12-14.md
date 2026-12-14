# Внутренний аудит безопасности — 2026-12-14

Это внутренний обзор кода перед внешним аудитом, а не независимый отчёт.
Проверялись парсеры, криптографические границы, API, identity-файл,
транспорты и обработка недоверенных размеров.

## Итог

Найдено и исправлено несколько проблем, включая одну critical в wire-парсере.
Открытым остаётся только перечень известных ограничений модели угроз
(O-5); для них нужен внешний аудит и отдельные решения.

```text
critical: 1 (fixed)
high:     1 (fixed)
medium:   6 (fixed)
low:      5 (fixed) + 1 info
```

## Метод

- ручной review `src/link`, `src/session`, `src/route`, `src/node`,
  `src/transport`, `src/api`, `src/util`, `src/session/identity_file.c`;
- поиск `strcpy`, `sprintf`, `atoi`, `memcpy`, `+ len > cap`,
  парсеров длины и токенов;
- сверка с fuzz-целями и ASan/UBSan CI;
- проверка live API (CORS и токен) на реальном `jnet-stack`;
- сборка с `JNET_HARDENING=ON` на Linux и Windows.

## Findings

### C-1. Integer overflow в `jnet_wire_get_bytes` — fixed

**Где:** `src/wire/wire.c`, `jnet_wire_get_bytes()`.

**Проблема:** проверка `r->pos + len > r->len` переполнялась при
`len` около `SIZE_MAX`. TLV с огромной длиной мог пройти проверку, после
чего `r->pos` переполнялся, а вызывающий код получал указатель и длину,
выходящие за буфер.

**Влияние:** out-of-bounds read, crash/DoS на недоверенном wire/route/TLV
входе.

**Fix:** проверка через вычитание:

```c
if (!r->ok || r->pos > r->len || len > r->len - r->pos) { ... }
```

Аналогично ужесточены writer/reader в session, route_tree, flood,
wire/stream, TCP и node.

**Тест:** `test_wire.c::test_huge_tlv_length` — TLV с `UINT64_MAX`
возвращает `JNET_ERR_PROTOCOL`.

### H-1. CORS `*` на локальном API — fixed

**Где:** `src/api/api.c`, `api_reply_type()`.

**Проблема:** любой сайт мог читать ответы локального API через браузер,
а при отсутствии токена — инициировать управляющие запросы.

**Fix:** `Access-Control-Allow-Origin` отдаётся только для loopback и
private-range origins (`127.0.0.0/8`, `10/8`, `192.168/16`,
`172.16/12`, `localhost`, `[::1]`). Публичные origins заголовок не получают.

**Проверка:** live `jnet-stack` + `curl`:
- `http://127.0.0.1:7613` → ACAO есть;
- `http://192.168.1.5:7613` → ACAO есть;
- `https://evil.example` → ACAO нет.

### M-1. Сравнение API-токена не constant-time — fixed

**Где:** `src/api/api.c`, `api_token_ok()`.

**Проблема:** токен искался через `strstr`, сравнение зависело от содержимого.

**Fix:** заголовок `Authorization` парсится, `Bearer`-значение сравнивается
побайтно с накоплением `diff`.

**Проверка:** live API — 401 без токена/с неверным, 200 с верным
(включая lowercase `authorization`).

### M-2. Временный identity-файл мог быть world-readable — fixed

**Где:** `src/session/identity_file.c`, `id_open_write()`.

**Проблема:** `fopen(tmp, "wb")` создавал файл с umask (например, 0644),
и только после rename вызывался `chmod(0600)`. Секретный ciphertext был
доступен в окне между create и chmod.

**Fix:** POSIX использует `open(..., O_CREAT|O_TRUNC, 0600)` до записи;
Windows использует `_wopen` с owner read/write.

### M-3. Слишком высокий ceiling Argon2 из файла — fixed

**Где:** `src/session/identity_file.c`, `ID_MAX_*`.

**Проблема:** malicious identity-файл мог запросить 1 GiB памяти, 64
итерации и 64 lanes, вызвав resource exhaustion при загрузке.

**Fix:** ceiling снижен до 256 MiB, 32 итераций, 16 lanes. Дефолтный
профиль (64 MiB / 3 / 4) не затронут.

### M-4. Unchecked size arithmetic в нескольких слоях — fixed

**Где:** `session.c`, `route_tree.c`, `flood.c`, `wire/stream.c`, `tcp.c`,
`node.c`, `node_stream.c`, `node_link.c`.

**Проблема:** шаблон `x + len > cap` переполняется на 32-bit и на
экстремальных `len`.

**Fix:** везде заменено на `x > cap || len > cap - x`; для stream/txq
добавлены отдельные проверки. `seq + len` в stream переведён в `uint64_t`.

### L-1. Endpoint parser принимал некорректные порты — fixed

**Где:** `src/util/json.c`, `jnet_json_parse_endpoint()`.

**Проблема:** `host:70000` усекался до 16-bit, `host:123abc` принимался
частично.

**Fix:** strict `strtoul`, проверка конца строки и диапазона `0..65535`.
Добавлены тесты в `test_json.c`.

### L-2. API token/request buffers не зачищались — fixed

**Где:** `src/api/api.c`, `api_conn_forget()`, `jnet_api_destroy()`.

**Fix:** `jnet_secure_zero()` для `req`, `resp` и `api->token`.

## Открытые риски

### M-6. UDP ACK и conn_id не аутентифицированы — fixed

`transport_udp` принимал ACK по `conn_id`, который виден на проводе.
On-path наблюдатель мог инжектировать ACK.

Fix: ACK несёт 8-байтовый HMAC-SHA256 тег под per-direction ключом,
выведенным из link send/recv keys. ACK без валидного тега отбрасывается.
Это wire-изменение: UDP peer'ы должны быть обновлены вместе.

### O-2. Session resync — CPU DoS от аутентифицированного peer — fixed

`SESSION_RESYNC_MAX` снижен с 8192 до 1024 HKDF-операций на кадр. Этого
достаточно для потери серии сообщений, но ограничивает работу, которую
peer может навязать одним кадром.

### O-3. Windows identity ACL — fixed

Перед rename на temp-файл ставится explicit DACL только для текущего
пользователя (`SetNamedSecurityInfoW` с `PROTECTED_DACL_SECURITY_INFORMATION`).
Ошибка установки ACL теперь отменяет сохранение, не оставляя файл с
унаследованными правами. `test_identity_file` на Windows дополнительно
проверяет, что DACL защищён, содержит ровно один ACE и этот ACE принадлежит
SID текущего пользователя.

### O-4. CLI tools используют `atoi`/`strtoul` без строгой проверки — fixed

`jnet-mesh`, `jnet-node`, `jnet-sim`, `jnet-socks`, `jnet-stack` и
`jnet-tun` переведены на `tools/cli_parse.h`: пустая строка, знак,
хвостовой мусор, overflow и выход за диапазон отклоняются с кодом 2.
`test_cli_parse` покрывает границы.

### O-5. Известные ограничения модели — info

- метаданные видны соседям/relay;
- маршрутные подписи Ed25519, без PQ;
- нет глобального отзыва identity;
- Sybil не решается на уровне jnet;
- нет HSM;
- pre-1.0 ABI.

## Положительные контроли

- AEAD на link и session, монотонные counter'ы, replay window;
- подписанные announce/router info;
- bounded queues, key cache, candidate table;
- soft rate limits: candidate, key, lookup, announce;
- ASan/UBSan CI;
- fuzz-цели: wire, route, link, Ironwood, session, JSON, node channel, STUN,
  UDP ACK;
- hardening-сборка в CI и release;
- constant-time API token, CORS allowlist.

## Проверки после фиксов

- fast: **66/66**;
- Linux full: **79/79**;
- Windows full: **68/68**, включая проверку DACL identity-файла;
- ASan/UBSan fast: **66/66**;
- hardening Linux/Windows: зелёные;
- live API CORS/token: проверено.

## Рекомендации к внешнему аудиту

1. Сфокусироваться на hybrid KEM combiner, ratchet и replay edge cases.
2. Проверить все TLV/route парсеры на 32-bit и целочисленные границы.
3. Проверить UDP ACK spoofing и session resync как DoS.
4. Проверить API CORS/токен и обработку chunked/Content-Length.
5. Прогнать fuzzers 24h+ и ASan/UBSan на 32-bit сборке.
