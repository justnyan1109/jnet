# План развития jnet (архив 0.2.x)

> **Архив.** Это исторический план 0.2.x. Актуальный план —
> [plan-0.4.md](plan-0.4.md). JSON-конфиг заменён Lua-конфигом
> ([guide/configuration.md](guide/configuration.md)), часть пунктов ниже уже
> переработана.

Документ фиксирует решения после разбора пробелов. Это рабочий план, а не
обещание сроков. Мессенджер (`junq-messenger`) в этот план не входит.

Стратегический уровень и архитектурные риски вынесены в
[roadmap.md](roadmap.md).

## Статус на 2026-12-14

Сделано в `plan-a-foundation` и ветке `dev`:

- полный набор настроек в JSON-конфиге;
- `jnet config check/show`;
- безопасная загрузка identity без перезаписи при неверном пароле;
- проверка ошибок сохранения identity;
- `jnet identity rotate` с backup и восстановлением при ошибке;
- модуль `jnet_route_os` для Linux/Windows;
- установка и удаление маршрута с self IPv6 `/128`;
- пагинация `/v1/map`;
- снимок route cache и `/v1/routes`;
- метрики маршрутов в `/metrics`;
- понятная ошибка при отсутствии ML-DSA/OpenSSL/liboqs;
- ML-DSA-65 verify KAT (ACVP) и runtime self-tests + `jnet crypto check`;
- поток: SACK, out-of-order reassembly, выборочные retransmit, cwnd/rwnd,
  RTT/RTO и pacing; тесты out-of-order и 5% потерь;
- лёгкий heartbeat без Bloom; полный announce раз в 30 с и при изменениях;
- настраиваемый key cache (`max_keys`, `key_ttl_ms`) и масштабные тесты
  маршрутизации до 8000 узлов;
- `jnet_transport_ops` с TCP-адаптером; узел больше не зависит от TCP напрямую;
- UDP-адаптер с фрагментацией, ACK/retransmit и сохранением порядка;
- выбор транспорта через `transport: "tcp" | "udp"`;
- счётчики транспорта в `/v1/peers` и `/metrics`;
- измеренный idle-трафик стабильной пары: около 5.7 КБ/мин;
- opt-in persistence blocklist/revocations (`blocklist_file`);
- API `/v1/policy`, `POST /v1/block`, `/v1/unblock` и `/v1/config`;
- UDP-тесты с потерями, дублями и перестановкой фрагментов;
- STUN binding client (`jnet stun`) и discovery mapping для UDP-listener'а
  (`--stun-server`);
- signaling внешних candidate-адресов через `jnet_node_send_candidate()`;
- исходящие UDP-линки через listener-сокет для сохранения NAT mapping;
- `jnet_node_punch()` и `jnet_node_punch_peer()` для manual NAT punching
  с role-выбором по `node_id`;
- multi-candidate очередь и RELAY fallback через обычный линк к relay;
- candidate-pair state machine: WAITING/CHECKING/FAILED/SUCCEEDED,
  per-pair deadline и детерминированный relay после direct-пар;
- `jnet_node_candidate_list()` и метрики `pairs_{started,succeeded,failed}`;
- channel batching и `disable_route_ack` для small-message трафика;
- authenticated UDP ACK (8-byte HMAC) и агрегация ACK 2 мс;
- strict CLI parsing во всех tools;
- `node.c` разложен на module-файлы (859 строк);
- встроенный QUIC-провайдер на ngtcp2 и реестр внешних providers;
- ограничения NAT описаны в `docs/guide/nat.md`;
- релизы `v0.2.0`, `v0.2.0-dev`, `v0.2.1`, `v0.2.2`, `v0.2.3`, `v0.2.4`,
  `v0.2.5`, `v0.2.6`, `v0.2.7`, `v0.2.8` и `v0.2.9`.

Дальше по плану: эксплуатация QUIC, NAT hole punching и стабилизация ядра.

## Границы

jnet остаётся библиотекой и набором инструментов для оверлейных mesh-сетей:

- прямой overlay-транспорт;
- маршрутизация и карта сети;
- сквозные сессии;
- каналы, потоки, явные пути;
- локальный API и CLI;
- опциональные примитивы приватности.

jnet не становится:

- мессенджером;
- федерацией;
- blind storage;
- полноценным mixnet;
- заменой Tor;
- системой с обязательной анонимностью.

## Принятые решения

| Вопрос | Решение |
|---|---|
| macOS TUN | не делаем; macOS вне TUN-поддержки |
| IPv4 и домены в `jnet-stack` | не переводим в overlay; отправляем в системный стек |
| Полный JSON-конфиг | делаем |
| Маршруты в системе | делаем, без hardcode и с очисткой |
| Identity/пароль | делаем удобнее, но не заставляем задавать пароль |
| Криптографические пробелы | закрываем |
| Поток | усиливаем для WAN |
| Трафик в простое | уменьшаем, если не страдает построение карты |
| API и наблюдаемость | расширяем |
| DoS/Sybil | пока не enforce; только настройки с мягкими дефолтами |
| Масштаб маршрутизации | делаем |
| Транспорт | расширяем за пределы TCP |
| Мессенджер | отдельный проект, сюда не тянем |

## Принципы

1. **Обратная совместимость важнее идеальности.** Новые настройки
   добавляются с мягкими дефолтами, старые сценарии не ломаются.
2. **Безопасность не ухудшаем.** Ослабление лимитов — только явной
   настройкой.
3. **Сначала измерения, потом оптимизация.** Для трафика, потока и
   маршрутизации фиксируем бюджет и тест.
4. **Каждая функция — с тестом.** Для сетевых изменений — интеграционный
   тест, для парсеров — fuzz.
5. **Никакой самодельной криптографии.** Только проверенные примитивы и
   существующие провайдеры.

---

# 1. Конфиг и CLI

## CFG-1. Полная схема JSON-конфига

Добавить чтение и запись всех настроек узла:

- `listen`, `peers`, `seconds`, `identity`;
- `tun.*`;
- `socks.*`;
- `api.*`;
- `cover.*`;
- `path_delay_max_ms`;
- `map`, `map4`;
- `keepalive_ms`;
- `rtt_interval_ms`;
- `announce_interval_ms`;
- `heartbeat_interval_ms`;
- `parent_timeout_ms`;
- `stream_idle_ms`;
- `lookup_timeout_ms`;
- `max_links`;
- `max_streams`;
- `max_keys`;
- `key_ttl_ms`;
- `routing` (`ironwood`, `ironwood_full`, `tree`);
- `disable_e2e`;
- `disable_route_ack`;
- `control_token`;
- `crypto.provider`, `crypto.mode` (`default`, `classic`, `composed`);
- лимиты очередей и rate limit (мягкие дефолты).

Требования:

- неизвестные поля — предупреждение, не падение;
- явные диапазоны значений;
- `jnet config check --config PATH`;
- вывод нормализованного конфига без секретов;
- документация каждого поля.

Acceptance:

- тест парсера на каждое поле;
- тест неизвестного поля;
- тест неверного диапазона;
- пример полного конфига.

## CFG-2. CLI

- `jnet config check`;
- `jnet config show` без токенов/паролей;
- `jnet status` (локальный API или сводка);
- `jnet route ...`;
- `jnet identity ...`;
- понятные ошибки, если отсутствует `jnet-daemon`.

---

# 2. Маршруты в системе

## ROUTE-1. OS-модуль

Вынести установку маршрутов из `jnet-tun.c` и `jnet.c` в модуль:

```text
src/route_os/route_os_linux.c
src/route_os/route_os_windows.c
src/route_os/route_os_stub.c
```

API:

```c
jnet_status jnet_route_os_install(const char *ifname,
                                  const uint8_t self_ipv6[16],
                                  const char *prefix);
jnet_status jnet_route_os_remove(const char *ifname,
                                 const char *prefix);
```

Требования:

- префикс не hardcode `600::/7`, а вычисляется из
  `jnet_address_default_prefix()` / конфига;
- добавить self IPv6 `/128`;
- установить prefix route;
- удалить маршрут при штатном завершении;
- не падать, если маршрут уже существует;
- логировать, что именно изменено.

Linux: `ip` или netlink.
Windows: IP Helper API или `netsh`; только если TUN/Wintun активен.
macOS: заглушка `JNET_ERR_UNSUPPORTED` (TUN не поддерживаем).

## ROUTE-2. Конфиг

```json
"tun": {
  "install_routes": true,
  "route_prefix": "600::/7",
  "route_hosts": false
}
```

`route_hosts` — опционально устанавливать `/128` на известные узлы из map
events вместо одного широкого префикса.

## ROUTE-3. Cleanup

- `atexit`/signal handler для удаления маршрутов;
- не удалять чужие маршруты;
- хранить флаг «маршрут создан нами»;
- тест на повторный install/remove.

---

# 3. Identity и пароль

## ID-1. Удобство без обязательного пароля

- `jnet identity --id PATH` — создать/показать;
- `jnet identity --id PATH --check` — проверить загрузку;
- `--passphrase-file PATH` — опционально;
- если `JNET_PASSPHRASE` не задан, сохранить текущее поведение с
  дефолтным паролем;
- не требовать пароль там, где его не было.

## ID-2. Исправить опасные случаи

- `jnet-tun` и `jnet-stack` должны проверять `jnet_identity_save()`;
- если каталог для `--id` не существует — понятная ошибка;
- при существующем файле и неверном пароле **не перезаписывать** identity;
- atomic save + backup при ротации;
- не логировать passphrase и ключи.

## ID-3. Ротация

- `jnet identity rotate --id PATH` — новый ключ, старый файл в `.bak`;
- в документации объяснить, что `node_id` изменится.

---

# 4. Криптографические пробелы

## CRYPTO-1. KAT

- ML-DSA-65 verify KAT (ACVP или собственный фиксированный вектор);
- ML-DSA-87, если поддерживается;
- hybrid KEM KAT;
- Argon2id KAT оставить, но с проверкой версии OpenSSL.

## CRYPTO-2. Runtime-проверка

- если OpenSSL не умеет ML-KEM/ML-DSA, выдавать понятную ошибку:
  «нужен OpenSSL 3.5+ или liboqs; для отладки JNET_CRYPTO=classic»;
- не компилировать «мёртвые» константы без runtime-проверки;
- проверить Argon2 на OpenSSL < 3.2.

## CRYPTO-3. Отзыв и ключи

- persistence отзыва/blocklist между рестартами (opt-in);
- тест: отзыв, рестарт, отзыв всё ещё действует;
- документировать ограничения Ed25519 для routing-подписей.

---

# 5. Поток для WAN

## STREAM-1. Надёжность

- selective ACK / SACK;
- очередь out-of-order сегментов;
- повтор только потерянных сегментов;
- корректная обработка duplicate/old ACK;
- окно больше 32 КБ, настраиваемое.

## STREAM-2. Congestion control

- cwnd/rwnd;
- RTT estimator (min/rttvar);
- pacing;
- slow start / congestion avoidance;
- реакция на потери;
- fairness между потоками.

## STREAM-3. Тесты

- loopback 40 КБ;
- multi-hop A—B—C 16 КБ;
- эмуляция 1–5% потерь;
- RTT 100–300 мс;
- проверка, что поток не блокирует reactor;
- idle timeout.

Acceptance:

- пропускная способность не деградирует на потерях до неприемлемого уровня;
- нет зависаний при out-of-order;
- память ограничена.

---

# 6. Трафик в простое

Текущий результат: ~17 КБ/мин на две стабильные ноды. Цель — 5–10 КБ/мин
без ухудшения сходимости.

## TRAFFIC-1. Лёгкий heartbeat

- full Bloom announce только при изменении parent/coords/root/link;
- периодический lightweight heartbeat без Bloom для parent timeout;
- full announce раз в 30–60 с как fallback;
- RTT-пробы пропускать, если недавно был трафик.

## TRAFFIC-2. Настройки

```json
"traffic": {
  "announce_interval_ms": 30000,
  "heartbeat_interval_ms": 5000,
  "keepalive_ms": 10000,
  "rtt_interval_ms": 10000,
  "parent_timeout_ms": 60000
}
```

Дефолты — мягкие, чтобы не ломать быструю сходимость.

## TRAFFIC-3. Проверка

- 2 ноды, 60 секунд, стабильная топология: бюджет;
- 3–6 нод: карта строится не хуже текущей;
- маршрут находится не дольше текущего;
- тест на изменение parent/coords — announce сразу.

---

# 7. API и наблюдаемость

## API-1. Карта

- `/v1/map?offset=N&limit=M`;
- `total`, `truncated`, `offset`;
- фильтр по flags/роли/latency.

## API-2. Маршруты

- `/v1/routes` — destination, next hop, metric, expires;
- `/v1/lookup?dst=...` — результат поиска без отправки данных.

## API-3. Метрики

- route lookup success/failure/timeout;
- route table size;
- announce stale/bad;
- stream retransmits, cwnd, rtt;
- queue drops;
- cover bytes;
- sessions established/failed.

## API-4. Логи

- опциональные структурированные логи;
- уровень `error/warn/info/debug`;
- никогда не логировать ключи/payload.

---

# 8. Лимиты и мягкая защита

Пока федераций нет, enforcement не включаем. Нужны настройки, чтобы
пользователь сам решал.

## LIMIT-1. Конфиг

- `max_links`;
- `max_streams`;
- `max_keys`;
- `key_ttl_ms`;
- `max_map_entries`;
- `max_pending_datagrams`;
- `max_delayed_packets`;
- `max_cover_queue`;
- `rate_limit.peer_pps`;
- `rate_limit.lookup_pps`;
- `rate_limit.announce_pps`.

Дефолты — текущие или выше, чтобы ничего не ломать.

## LIMIT-2. Поведение

- при превышении — drop с метрикой, не падение;
- режим `off` для каждого лимита;
- документация: лимиты не являются защитой от распределённого flood.

---

# 9. Масштаб маршрутизации

## SCALE-1. Кэши

- настраиваемый размер key cache;
- TTL и очистка;
- map snapshot без лимита 96 в ядре (лимит API — отдельно);
- route/coord cache с TTL.

## SCALE-2. Signed router info

- реализовать/стабилизировать подписанную router info (ADR 0010);
- проверка parent signature;
- метрики `SIGNED_INFO_BAD`.

## SCALE-3. Тесты

- 100 узлов;
- 500 узлов;
- 1000 узлов в симуляции;
- память, время сходимости, stale announce;
- churn: link down/up.

## SCALE-4. Политика выбора пути

- latency/loss/cost;
- резервный путь;
- не ломать текущий Ironwood по умолчанию.

---

# 10. Транспорт

## TRANSPORT-1. Абстракция

Выделить `jnet_transport_ops`:

- connect/listen/send/recv;
- link handshake;
- reconnect;
- backpressure;
- таймеры.

TCP остаётся дефолтом.

## TRANSPORT-2. UDP

- UDP-адаптер для mesh-сетей;
- собственный reliability слой не дублировать: использовать stream/session;
- тесты потерь/дублей/перестановки.

## TRANSPORT-3. QUIC

- встроенный QUIC-адаптер на ngtcp2;
- `JNET_QUIC=AUTO` включает его при наличии зависимостей;
- `ON` требует ngtcp2 и OpenSSL 3.5+, `OFF` отключает;
- CI и release собирают QUIC на Linux и Windows.

## TRANSPORT-4. NAT

- исходящие соединения уже работают;
- hole punching/STUN — позже, отдельным этапом;
- документировать ограничения NAT.

---

# 11. Порядок работ

## Этап A — фундамент

1. CFG-1/CFG-2.
2. ID-2/ID-1.
3. ROUTE-1/2/3.
4. API-1 (пагинация карты).

## Этап B — надёжность

5. CRYPTO-1/2.
6. STREAM-1/2/3.
7. API-3 (метрики).

## Этап C — эффективность

8. TRAFFIC-1/2/3.
9. LIMIT-1/2.
10. SCALE-1/3.

## Этап D — транспорт

11. TRANSPORT-1.
12. TRANSPORT-2.
13. TRANSPORT-3 (опционально).

## Этап E — масштаб и полировка

14. SCALE-2/4.
15. API-2/4.
16. Документация, релизы, CI.

---

# 12. Критерии готовности

- Linux и Windows собираются с `-Werror`.
- 41 быстрый тест остаётся быстрым; полный набор доступен через
  `JNET_BUILD_ALL_TESTS=ON`.
- `jnet config check` валидирует полный конфиг.
- `jnet tun --install-routes` ставит и снимает маршрут.
- identity не перезаписывается при неверном пароле.
- ML-DSA KAT проходит.
- поток выдерживает 1–5% потерь и RTT 100–300 мс.
- трафик стабильных двух нод — 5–10 КБ/мин.
- `/v1/map` умеет пагинацию, `/v1/routes` показывает маршруты.
- 100/500/1000-узловые симуляции не падают и укладываются в бюджет памяти.
- TCP остаётся дефолтом; UDP/QUIC выбираются явно, QUIC авто-собирается при
  наличии зависимостей.

---

# 13. Вне плана

- macOS TUN;
- мессенджер, федерации, blind storage;
- onion/mixnet-политика уровня приложения;
- обязательные пароли;
- жёсткие rate limit по умолчанию;
- PoW/репутация/стейкинг.
