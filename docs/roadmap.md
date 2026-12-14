# Глобальный roadmap jnet

Документ фиксирует состояние проекта, архитектурные риски и план развития
после `0.2.x`. Это стратегический уровень; детальная реализация остаётся в
[plan.md](plan.md).

## 1. Где проект находится

Текущая линия:

```text
0.2.9
```

Последний стабильный релиз:

```text
v0.2.9
```

Масштаб кода:

| Часть | Файлов | Строк |
|---|---:|---:|
| `src/` | 77 | ~37 400 |
| `include/` | 36 | ~3 300 |
| `tests/` | 75 | ~13 700 |
| `fuzz/` | 8 | ~470 |
| `tools/` | 10 | ~6 700 |

Публичный API: около 370 `JNET_API` объявлений.

Тесты:

- 55 быстрых;
- 68 полных на Linux;
- 57 на Windows (с IOCP-вариантами);
- fuzz-цели для wire, route, link, session, JSON, Ironwood, node channel,
  STUN.

CI:

- Linux gcc/clang;
- Windows;
- macOS;
- ASan/UBSan;
- io_uring;
- fuzz-build.

## 2. Что уже закрыто

### Транспорт и связность

- TCP-линки с mutual auth;
- `jnet_transport_ops` и TCP-адаптер;
- reliable UDP: фрагментация, ACK, retransmit, дубли, reorder;
- listener STUN и `--stun-server`;
- candidate signaling;
- manual и auto punching;
- multi-candidate очередь с priority;
- RELAY fallback;
- счётчики транспорта и NAT.

### Маршрутизация

- компактный Ironwood;
- full Ironwood;
- эталонное дерево;
- координаты, Bloom, path lookup;
- signed router info в full backend;
- route OS install/remove;
- `/v1/routes`;
- масштабные тесты до 8000 узлов;
- heartbeat и idle-трафик около 5.7 КБ/мин.

### Криптография

- гибридный KEM по умолчанию;
- ML-DSA-65 verify KAT;
- crypto self-tests;
- identity rotation;
- persistent blocklist/revocations;
- провайдеры OpenSSL, liboqs, libsodium.

### Потоки и API

- SACK, out-of-order, cwnd/rwnd, RTT/RTO, pacing;
- `/v1/streams`;
- `/v1/policy`, `/v1/config`, `/v1/candidates`, `/v1/transport`;
- policy/settings/candidate/transport клиенты в `jnetctl`;
- `jnet_app` — фасад приложения (reactor, узел, listener, poll, каналы,
  явные пути, потоки, карта, route checks);
- `jnet_node_poll()` и очередь ответов из callbacks;
- live-панель с Bearer-токенами для отдельных API.

## 3. Главные архитектурные риски

### R1. `node.c` стал монолитом

`src/node/node.c` — около 177 КБ и содержит:

- линки и transport callbacks;
- stream;
- sessions;
- policy;
- NAT candidates;
- key cache;
- map events;
- API control responses.

Риск: сложно менять, высокий conflict-rate, тяжёлые тесты, случайные
регрессии.

Решение: вынести в отдельные внутренние модули:

```text
src/node/node_stream.c
src/node/node_session.c
src/node/node_policy.c
src/node/node_nat.c
src/node/node_gossip.c
src/node/node_internal.h
```

Сделано: `node_internal.h`, `node_nat.c`, `node_stream.c`,
`node_delivery.c`, `node_session.c`, `node_policy.c`, `node_map.c`,
`node_link.c`, `node_control.c` и `node_event.c`. `node.c` уменьшился с
~5.6k до ~1.5k строк. Остались create/destroy, tick и публичные getters.

### R2. Нет единой ABI-политики

ABI-версии есть у route, transport и crypto, но:

- `jnet_node_config` меняется без версии;
- публичные structs не имеют размера/версии;
- wire-формат не имеет общего negotiation.

Риск: приложение, собранное под старую версию, может тихо прочитать новую
структуру неправильно.

Решение:

- ввести `JNET_ABI_VERSION`;
- для расширяемых config-структур добавить `struct_size`;
- версионировать wire-протокол на уровне link/session;
- зафиксировать policy: до 1.0 ABI может меняться, после 1.0 — только
  additive.

Сделано: `JNET_ABI_VERSION`, `jnet_abi_version()`/`jnet_abi_policy()`,
`struct_size` у `jnet_node_config`, отдельные версии link/session/wire.
Политика зафиксирована в `docs/abi.md`.

### R3. Смешение manual и automatic NAT

Сейчас есть:

- `jnet_node_stun`;
- `send_candidate`;
- `punch`;
- `punch_peer`;
- `auto_punch`.

Но нет полноценного ICE:

- нет candidate pairs;
- нет проверки нескольких адресов одновременно;
- нет приоритетов ролей;
- нет таймаутов на пару;
- relay — просто обычный линк.

Риск: поведение зависит от приложения и может быть нестабильным на
symmetric NAT/CGNAT.

Решение: сделать явную state machine:

```text
IDLE -> GATHERING -> SIGNALING -> CHECKING -> CONNECTED
                                      \-> RELAY
```

Сделано: pair state machine с per-pair deadline и attempts, parallel punch по
direct candidates, priority/rank, relay только после исчерпания direct-пар,
`jnet_node_nat_peer_state()` и `jnet_node_candidate_list()` для UI. Осталось:
TURN и полный ICE checklist (foundation, controlling/controlled).

### R4. UDP reliability ограничен

UDP-адаптер сейчас фактически send-one-message-at-a-time с cumulative ACK:

- нет window > 1 на уровне сообщений;
- нет SACK на уровне UDP-адаптера;
- нет congestion control;
- throughput зависит от RTT.

Риск: WAN-производительность ниже ожидаемой.

Решение: либо добавить окно/SACK/pacing в UDP-адаптер, либо явно
задокументировать, что UDP-транспорт оптимизирован под контрольные сообщения
и небольшие линки, а большие потоки должны идти через TCP/QUIC.

Сделано: устранён разрыв link-счётчика при переполнении UDP-окна. Раньше
кадр шифровался, не помещался в очередь, а повтор шифровался с новым
счётчиком; peer видел gap и рвал линк. Теперь `AGAIN` возвращается до
шифрования. Окно из 8 сообщений держится в полёте целиком, а не по одному;
ACK несёт additive SACK bitmap, поэтому out-of-order сообщения не
переотправляются. Pacing/congestion control сознательно не добавляем:
UDP остаётся для control/small-link трафика, большие потоки — TCP/QUIC.

### R5. QUIC: провайдер есть, нужна эксплуатация

Встроенный QUIC-провайдер на ngtcp2 реализован и собирается автоматически
при наличии зависимостей. Остались:

- interop и soak-тесты QUIC↔TCP/UDP;
- политика выбора транспорта;
- проверка поведения на lossy WAN.

Сделано: релизы упаковывают libngtcp2/libssl/libcrypto (Linux) и
ngtcp2/OpenSSL DLL (Windows); Windows-пакет проверен по зависимостям.
Добавлен burst-soak: 32 channel-сообщения через QUIC.

### R6. Ограничения DoS/Sybil не enforce

Есть `max_*`, blocklist, revocations, но нет:

- rate limit на candidate/punch;
- лимитов на bootstrap;
- Sybil-score;
- квот на key gossip.

Решение: добавить мягкие лимиты по умолчанию, но не делать их обязательной
политикой.

Сделано: `rate_limit.candidate_pps` для входящих NAT candidates,
`rate_limit.key_pps` для key-записей, `rate_limit.lookup_pps` и
`rate_limit.announce_pps` для Ironwood-кадров, `jnet_node_get_rate_stats()`
и метрики.

### R7. CI-флейки

Были падения Windows job на зелёных локально коммитах. Добавлен
`--repeat until-pass:3`, но это лечение симптома.

Решение:

- собрать список flaky-тестов;
- для каждого сделать детерминированный mock/timeout;
- не полагаться на wall-clock в тестах, где можно использовать fake time.

Сделано: `node_udp` flake сведён к двум причинам: тихая потеря
e2e-сообщения при транзиентном `NO_ROUTE`/`TIMEOUT`/`IO` (теперь живёт до
TTL) и разрыв link-счётчика в UDP-адаптере (исправлен). Linux/io_uring/
sanitizers получили retry и выгрузку `LastTest.log` при падении. После
фиксов — 10/10 burst-прогонов и зелёные полные прогоны.

## 4. Roadmap

### Этап 0.3 — стабилизация ядра

Цель: уменьшить риск регрессий перед новыми транспортами.

- разбить `node.c` на модули;
- ввести `JNET_ABI_VERSION` и `struct_size`;
- добавить protocol/version negotiation;
- зафиксировать публичный API как experimental;
- убрать/пометить flaky-тесты;
- добавить `make check-release` / release checklist.

Acceptance:

- `node.c` меньше ~60 КБ;
- нет циклических зависимостей между node-модулями;
- все тесты проходят 3 раза подряд на Windows и Linux;
- публичная документация по ABI.

Сделано: `node.c` ~44 КБ, Linux 3x и Windows 3x зелёные, ABI-документация
есть.

### Этап 0.4 — транспорт и NAT

Цель: сделать транспорт предсказуемым.

- UDP window/SACK/pacing или явное ограничение;
- ICE-like state machine;
- candidate pairs с таймаутами;
- автоматический relay fallback;
- STUN keepalive;
- interop-тесты TCP↔UDP↔QUIC, IPv4/IPv6, NAT.

Acceptance:

- 1–5% потерь и RTT 100–300 мс не ломают поток;
- direct/relay выбор детерминирован;
- QUIC работает и покрыт interop-тестами;
- метрики NAT/транспорта полные.

### Этап 0.5 — безопасность и лимиты

Цель: закрыть эксплуатационные риски.

- soft rate limits;
- candidate/punch quotas;
- key gossip quotas;
- revocation persistence tests;
- audit crypto provider selection;
- fuzz NAT signaling;
- secret handling review;
- dependency/SBOM.

Acceptance:

- нет неограниченных очередей;
- все счётчики видны в `/metrics`;
- fuzz 24h без падений для новых парсеров;
- документированы модели угроз.

### Этап 1.0 — стабильный API

Цель: зафиксировать контракт.

- ABI/wire freeze;
- семантическое версионирование;
- migration guide;
- reproducible builds;
- signed releases;
- supported platform matrix;
- security audit;
- long-running soak tests.

Acceptance:

- API можно использовать без чтения исходников;
- wire-формат версионирован;
- релизы воспроизводимы;
- есть LTS-политика.

## 5. Приоритеты

### P0 — делать сейчас

1. Разбить `node.c`.
2. ABI/version policy.
3. Убрать flaky-тесты.
4. Эксплуатация QUIC: interop, soak, упаковка.

### P1 — следующее

1. UDP window/SACK/pacing.
2. ICE-like NAT state machine.
3. Rate limits.
4. NAT fuzz.

### P2 — позже

1. Sybil score.
2. Hole punching для symmetric NAT.
3. QUIC interop и миграция соединений.

## 6. Метрики проекта

Технические:

- размер `node.c`;
- количество flaky-тестов;
- покрытие ключевых парсеров fuzz’ом;
- p95 latency и throughput stream на 1–5% loss;
- idle-трафик;
- память на 100/500/1000 узлов.

Продуктовые:

- время до первого линка;
- успешность direct vs relay;
- количество ручных действий для NAT;
- число ошибок конфигурации.

## 7. Что не делать

- не тащить мессенджер в jnet;
- не делать macOS TUN;
- не обещать анонимность;
- не вводить обязательные пароли;
- не делать жёсткие rate limit по умолчанию;
- не делать ngtcp2 жёсткой зависимостью: QUIC авто-собирается только при
  наличии библиотек и отключается через `JNET_QUIC=OFF`.
