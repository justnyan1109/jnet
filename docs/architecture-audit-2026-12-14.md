# Аудит архитектуры — 2026-12-14

Проверка модульности после разбиения `node.c`. Цель — не рефакторить ради
рефакторинга, а убрать дубли и оставить понятные границы.

## Текущие модули

```text
src/node/node.c          1443  lifecycle, route host, config/settings,
                              getters, tick, app input
src/node/node_session.c   936  handshake, fragmentation, E2E, session API
src/node/node_stream.c    937  stream framing, SACK, cwnd, retransmit
src/node/node_policy.c    718  keys, revocations, blocklist, gossip
src/node/node_link.c      656  links, transport callbacks, listen/connect,
                              route ingress, ping/pong, rate limits
src/node/node_internal.h  535  shared structs/constants/prototypes
src/node/node_delivery.c  466  delivery, receipts, explicit paths
src/node/node_nat.c       309  candidates, punch, NAT state, rate
src/node/node_map.c       146  map snapshots/diff, delayed, cover
src/node/node_channel.c   111  channel dispatch and batch
src/node/node_control.c   111  JCTL requests
src/node/node_event.c      30  event ring
src/node/node_rate.c       27  shared token bucket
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
- `node.c` уменьшился с ~1.6k до ~1.44k строк.

## Что переусложнено / размыто

### A1. `node_link.c` смешивает три роли

- link lifecycle и TX queue;
- transport callbacks и control ping/pong;
- route ingress, rate limits, `jnet_node_route_input`.

Решение: вынести ingress в `node_ingress.c` (`node_tcp_message`,
`jnet_node_route_input`, rate checks), оставив link lifecycle в
`node_link.c`. Ожидаемый эффект: два файла ~350–450 строк вместо одного 656.

### A2. `node.c` всё ещё содержит разнородные вещи

- `jnet_node_create/destroy/listen/connect` — lifecycle;
- `jnet_node_config_default/get_settings` — config;
- route host callbacks и `jnet_node_create` — route wiring;
- `jnet_node_event_list`, `get_rate_stats`, peers/map/known ids — getters;
- `jnet_node_tick` — orchestration;
- `node_handle_app`/app input — app ingress.

Решение (поэтапно):

1. `node_config.c` — config_default, settings.
2. `node_lifecycle.c` — create/destroy/listen/connect/add/remove peer.
3. `node_route.c` — route host callbacks, route stats/sign/lookup key.
4. `node_tick.c` — tick.
5. `node_getters.c` — peers/stats/map/known ids/rate/event list.

`node.c` после этого — только include/composition или удаляется.

### A3. `api.c` — 1.6k строк

HTTP parser, CORS/token, JSON builders и десятки endpoints в одном файле.
Решение: `api_http.c` (parse/reply/CORS/token), `api_state.c`
(status/peers/map/routes), `api_control.c` (block/ping/send/config).
Не срочно, но снижает conflict-rate.

### A4. CMake-регистрация тестов

Каждый тест — 10–15 строк. Решение: функция
`jnet_add_test(name source [serial] [labels] [env])`, затем списки тестов.
Это уменьшит `CMakeLists.txt` и упростит добавление.

### A5. CLI parsing в tools

`atoi`/`strtoul` без проверок в `jnet-mesh`, `jnet-node`, `jnet-sim`,
`jnet-socks`, `jnet-stack`, `jnet-tun`. Решение: `tools/cli_parse.h` с
`cli_parse_u16/u32/int` и обновление call sites. Закрывает 2.2 плана.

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

1. `node_ingress.c` из `node_link.c`.
2. `node_config.c` + `node_getters.c` из `node.c`.
3. `node_lifecycle.c` + `node_route.c` + `node_tick.c`.
4. CMake test helper.
5. `api.c` split.
6. `tools/cli_parse.h`.

Acceptance для каждого шага: поведение не меняется, fast/full тесты
зелёные, `node.c` уменьшается, нет новых циклических зависимостей.
