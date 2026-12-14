# Аудит архитектуры — 2026-12-14

Проверка модульности после разбиения `node.c`. Цель — не рефакторить ради
рефакторинга, а убрать дубли и оставить понятные границы.

## Текущие модули

```text
src/node/node_session.c   936  handshake, fragmentation, E2E, session API
src/node/node_stream.c    937  stream framing, SACK, cwnd, retransmit
src/node/node.c           860  app ingress, dispatch, raw queue, peers/map/
                              key/block wrappers
src/node/node_policy.c    718  keys, revocations, blocklist, gossip
src/node/node_link.c      560  links, transport callbacks, listen/connect
src/node/node_internal.h  560  shared structs/constants/prototypes
src/node/node_delivery.c  494  delivery, receipts, paths, deliver callback
src/node/node_nat.c       473  candidate pairs, punch, relay fallback
src/node/node_lifecycle.c 207  create/destroy
src/node/node_map.c       146  map snapshots/diff, delayed, cover
src/node/node_getters.c   117  event/rate/identity/address getters
src/node/node_channel.c   111  channel dispatch and batch
src/node/node_control.c   111  JCTL requests
src/node/node_tick.c      105  tick and poll
src/node/node_ingress.c    99  control frames and route ingress
src/node/node_route.c      76  route host callbacks
src/node/node_config.c     71  config default/settings
src/node/node_event.c      30  event ring
src/node/node_rate.c       27  shared token bucket
src/attach/attach.c       864  JATTACH mux, flow control, grants
src/attach/bridge.c       196  JATTACH <-> jnet stream relay
src/attach/socket.c       211  JATTACH <-> TCP relay
src/exit/exit.c           117  JEXIT target/grant header
src/crypto/mbedtls.c      380  classic mbedTLS provider for ESP/MCU
third_party/ed25519/      ref10 Ed25519 (zlib)
examples/esp32-hello/     ESP-IDF toolchain smoke test
ports/esp32/              companion ESP component scaffold
```

Крупные соседние слои:

```text
src/api/api.c            1657
src/transport/transport_udp.c 1627
src/session/session.c    1845
src/link/link.c          1301
```

## Что улучшено в этом цикле

- три копии token bucket (candidate, key, lookup/announce) сведены в
  `node_rate.c`;
- channel dispatch и batch вынесены в `node_channel.c`;
- ingress вынесен в `node_ingress.c`, route host — в `node_route.c`;
- lifecycle, config, getters и tick разложены по отдельным файлам;
- `node.c` уменьшился с ~1.6k до 860 строк.

## Что переусложнено / размыто

### A1. `node_link.c` — сделано

Ingress вынесен в `node_ingress.c` (`node_tcp_message`,
`jnet_node_route_input`, control frames и rate checks); `node_link.c` теперь
560 строк и отвечает за lifecycle/TX queue/callbacks.

### A2. `node.c` — сделано

- `node_config.c` — config_default, settings;
- `node_lifecycle.c` — create/destroy;
- `node_route.c` — route host callbacks, stats/sign/lookup key;
- `node_tick.c` — tick/poll;
- `node_getters.c` — event/rate/identity/address getters.

`node.c` (860 строк) оставляет app ingress, dispatch, raw queue и публичные
обёртки peers/map/key/block. Дальнейшее дробление возможно, но не срочно.

### A3. `api.c` — сделано

Разложен на:

- `api_http.c` (241) — разбор, CORS/token, reply, id;
- `api_state.c` (675) — status/peers/map/routes/streams/policy/events/
  candidates/transport и GET-dispatch;
- `api_metrics.c` (308) — Prometheus-метрики и dashboard;
- `api_control.c` (92) — POST peers/ping/send/block/unblock/session close;
- `api.c` (337) — reactor, соединения, accept, create/destroy;
- `api_internal.h` (68) — общий контракт.

`api_security` расширен проверками health/peers/map/config/metrics,
404 и POST-валидации.

### A4. CMake-регистрация тестов — сделано

Добавлена функция `jnet_add_test(name source)`, 31 стандартный блок
заменён вызовами; `CMakeLists.txt` уменьшился примерно на 300 строк.
Нестандартные цели (extra libs, несколько источников) оставлены явно.

### A5. CLI parsing в tools — сделано

`tools/cli_parse.h` (`cli_u16/u32/u64/int`) проверяет пустую строку, знак,
хвостовой мусор и диапазон. Все шесть tools обновлены; ошибка печатает флаг
и выходит с кодом 2. Закрывает 2.2 плана.

### A6. Дубли endian/hex helpers

`node_get_u16`/`node_u16`, `udp_rd16`, `iw_get_*`, hex в API/policy.
Часть дублей оправдана слоями. Можно свести node-level helpers в
`node_util.c`; transport/route оставить локальными.

## Что делить не нужно

- `node_session.c` и `node_stream.c` по ~900 строк, но это связные
  state machine с тестами; дальнейшее дробление ухудшит навигацию;
- `node_policy.c` — keys/revocations/blocklist логически связаны;
- `node_delivery.c` — delivery/receipts/path связаны;
- `node_nat.c` — candidates/state/rate связаны;
- `node_internal.h` — центральный контракт, пока 535 строк, приемлемо.

## Порядок рефакторинга

1. `node_ingress.c` из `node_link.c` — сделано.
2. `node_config.c` + `node_getters.c` из `node.c` — сделано.
3. `node_lifecycle.c` + `node_route.c` + `node_tick.c` — сделано.
4. CMake test helper — сделано.
5. `api.c` split — сделано.
6. `tools/cli_parse.h` — сделано.

Acceptance для каждого шага: поведение не меняется, fast/full тесты
зелёные, `node.c` уменьшается, нет новых циклических зависимостей.
