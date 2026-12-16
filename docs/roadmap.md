# Глобальный roadmap jnet

Документ фиксирует состояние проекта, архитектурные риски и план развития
после `0.2.x`. Это стратегический уровень; актуальный план реализации —
[plan-0.4.md](plan-0.4.md) (архив раннего плана — [plan.md](plan.md)).

## 1. Где проект находится

Текущая линия:

```text
0.3.0-dev (Unreleased)
```

Последний стабильный релиз:

```text
v0.2.9
```

Масштаб кода:

| Часть | Файлов | Строк |
|---|---:|---:|
| `src/` | 80 | ~30 000 |
| `include/` | 36 | ~3 400 |
| `tests/` | 76 | ~14 800 |
| `fuzz/` | 9 | ~480 |
| `tools/` | 11 | ~6 800 |

Публичный API: около 374 `JNET_API` объявлений.

Тесты:

- 67 быстрых;
- 80 полных на Linux;
- 69 на Windows (с IOCP-вариантами);
- ASan/UBSan: 67/67;
- fuzz-цели для wire, route, link, session, JSON, Ironwood, node channel,
  STUN, UDP ACK.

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
- reliable UDP: фрагментация, ACK/SACK, retransmit, дубли, reorder;
- UDP ACK агрегируется и аутентифицируется HMAC-тегом link-ключа;
- listener STUN и `--stun-server`;
- candidate signaling;
- manual и auto punching;
- candidate-pair state machine с per-pair deadline;
- multi-candidate очередь с priority;
- детерминированный RELAY fallback после direct-пар;
- счётчики транспорта, пар и NAT.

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
  batch, явные пути, потоки, карта, route checks);
- channel batching: 8×32B в одном frame — 72.9 B/msg;
- `disable_route_ack` для small-message трафика;
- `jnet_node_poll()` и очередь ответов из callbacks;
- live-симуляция из Lua-сценария (`jnet.sim{...}` / `sim = true`) или
  отдельным `jnet sim`/`jnet-sim` с Bearer-токенами и авто-подхватом списка
  инстансов;
- strict CLI parsing во всех tools.

## 3. Главные архитектурные риски

### R1. `node.c` стал монолитом — закрыто

`node.c` разложен на модули: `node_stream`, `node_session`, `node_policy`,
`node_nat`, `node_delivery`, `node_map`, `node_link`, `node_ingress`,
`node_control`, `node_event`, `node_config`, `node_getters`, `node_lifecycle`,
`node_route`, `node_tick`, `node_rate`, `node_channel` и общий
`node_internal.h`.

`node.c` уменьшился с ~5.6k строк/~177 КБ до 859 строк/~24 КБ. Остались
app ingress, dispatch, raw queue и публичные обёртки; дальнейшее дробление
не срочно.

`api.c` также разложен на `api_http.c`, `api_state.c`, `api_metrics.c`,
`api_control.c` и `api_internal.h`; в CMake добавлен `jnet_add_test`.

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

### R4. UDP reliability — закрыто в рамках small-link профиля

UDP-адаптер держит окно сообщений в полёте, ACK несёт additive SACK bitmap и
агрегируется с задержкой 2 мс. ACK аутентифицируется HMAC-тегом, поэтому
on-path spoofing не освобождает очередь.

Pacing/congestion control сознательно не добавляем: UDP остаётся для
control/small-link трафика, большие потоки идут через TCP/QUIC. Это
зафиксировано в `docs/guide/transport.md`.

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

Сделано: `node.c` ~24 КБ, Linux 3x и Windows 3x зелёные, ABI-документация
есть. Дополнительно: каналы/batch, authenticated ACK, pair state machine,
strict CLI, ASan/UBSan 66/66, JATTACH/JEXIT gateway.

### Этап 0.4 — ESP32-C6 / MCU

Цель: jnet-нода и exit/proxy на ESP32-C6 без TUN.

- `JNET_MCU`/`JNET_CLASSIC_ONLY`: урезанные статические массивы, classic
  crypto, без QUIC/TUN/API/full Ironwood;
- ESP-IDF component, Wi-Fi STA + lwIP, identity в NVS;
- 1–4 TCP-линка, compact Ironwood, sessions, channels;
- exit JPRX и SOCKS5 для LAN;
- карта памяти, питание и трафик.

Сделано: `-DJNET_MCU=ON` (8 линков, 4 сессии, 4 КБ handshake, 2 КБ
payload), classic crypto по умолчанию, `jnet_node` ~116 КБ, host-тесты
профиля и CI job `mcu-profile`. Начат companion-режим: `jnet_attach` с
мультиплексированием stream'ов и Ed25519 signed grant.

Детали и оценки: [esp32-plan.md](esp32-plan.md).

### Этап 0.5 — транспорт и NAT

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
