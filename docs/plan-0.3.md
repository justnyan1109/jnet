# План 0.3.x: трафик, безопасность, NAT

План после внутреннего аудита 2026-12-14. Приоритет — снизить трафик
коротких сообщений, закрыть оставшиеся security-риски и довести NAT/ICE
до предсказуемого состояния. Каждый пункт сопровождается тестом и
измерением.

## Статус 2026-12-14

Сделано:

- 1.1 route ACK knob и замеры;
- 1.2 channel batching (72.9 B/msg TCP, 72.9 B/msg UDP batch=8);
- 1.3 delayed ACK aggregation (2.20/1.12 datagrams/msg);
- 2.1 authenticated UDP ACK (8-byte HMAC);
- общий token bucket `node_rate.c`;
- channel dispatch/batch вынесены в `node_channel.c`.

Аудиты:

- [test-audit-2026-12-14.md](test-audit-2026-12-14.md);
- [architecture-audit-2026-12-14.md](architecture-audit-2026-12-14.md).

Добавлено в план по итогам аудитов:

- `test_api_security`, `test_app_config`, `test_session_resync`,
  fuzz ACK;
- параллелить безопасные node-тесты;
- `node_ingress.c` из `node_link.c`;
- `node_config.c`, `node_getters.c`, `node_lifecycle.c`, `node_route.c`,
  `node_tick.c` из `node.c`;
- CMake test helper;
- split `api.c`;
- `tools/cli_parse.h` (пункт 2.2).

## Фаза 1 — трафик приложения

### 1.1 Route ACK policy

- задокументировать `disable_route_ack` для app-каналов;
- добавить его в `jnet_app_config` (сделано);
- измерить trade-off на `bench_traffic`.

Acceptance: отчёт показывает снижение small-message трафика при выключенном
route ACK; поведение по умолчанию не меняется.

### 1.2 Channel batching

- API `jnet_node_send_channel_batch()` / `jnet_app_send_batch()`;
- новый channel `JNET_NODE_CHANNEL_BATCH`;
- один route/session frame несёт несколько app-сообщений;
- получатель разбирает batch и вызывает `on_channel_message` для каждого;
- bounds: count, длины, общий размер.

Acceptance:

- 8 сообщений по 32 байта передаются одним frame;
- bytes/msg заметно ниже 326;
- получатель видит отдельные callbacks с правильными channel/data;
- malformed batch не выходит за буфер.

Сделано: `jnet_node_send_channel_batch()` / `jnet_app_send_batch()`,
`JNET_NODE_CHANNEL_BATCH`, `test_node_batch`, batch-замеры: 72.9 B/msg TCP,
75.0 B/msg UDP (0.47 датаграммы/сообщение).

### 1.3 UDP ACK aggregation

- исследовать piggyback/агрегацию link ACK для нескольких сообщений;
- не ломать совместимость до 1.0;
- измерить datagrams/msg.

Acceptance: small-message UDP идёт не более 2 датаграмм/сообщение в
устойчивом режиме.

Сделано: delayed ACK 2 мс агрегирует подтверждения. Для 32B: 2.24
датаграммы/сообщение с route ACK, 1.12 без; batch=8 — 0.23.

## Фаза 2 — безопасность

### 2.1 Authenticated UDP ACK

- MAC ACK под ключом link-слоя или перенос ACK под link AEAD;
- защита от on-path spoofing;
- версия/совместимость.

Acceptance: spoofed ACK не освобождает очередь; fuzz ACK-парсера.

Сделано: ACK несёт 8-байтовый HMAC-SHA256 тег под per-direction ключом
link-слоя; ACK без валидного тега отбрасывается. Это wire-изменение,
UDP peer'ы обновляются вместе.

### 2.2 CLI strict parsing

- убрать `atoi`/частичный `strtoul` в tools;
- диапазоны портов, интервалов, count;
- тест на некорректные аргументы.

### 2.3 32-bit / sanitizers

- собрать и прогнать тесты на 32-bit (или `-m32` в контейнере);
- проверить найденные integer-overflow пути;
- fuzz 24h для wire/route/session.

## Фаза 3 — NAT / ICE

### 3.1 Candidate pairs

- таблица пар (local, remote), state, attempts, next_check, deadline;
- GATHERING -> CHECKING -> CONNECTED/RELAY/FAILED;
- таймауты на пару и общий deadline.

### 3.2 Relay fallback

- детерминированный переход в RELAY после исчерпания direct-пар;
- метрики и `jnet_node_nat_peer_state()`.

### 3.3 Real topology

- прогон PC ↔ OrangePi ↔ VPS на 0.3.x;
- ping/message, map, sessions, failover;
- зафиксировать конфиги и шаги в docs.

## Фаза 4 — релиз и аудит

- SBOM/лицензии в артефактах;
- внешний аудит по `docs/security-audit.md`;
- 0.3.0 с замороженным wire/ABI до 1.0;
- обновить roadmap и performance baseline.

## Порядок ближайших работ

1. Channel batching + benchmark.
2. Route ACK measurement/guidance в `bench_traffic`.
3. UDP ACK aggregation research.
4. Authenticated UDP ACK.
5. Candidate pair state machine.
6. 0.3.0 release.
