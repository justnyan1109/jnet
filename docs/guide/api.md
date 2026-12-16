# API и метрики

У `jnet tun`, `jnet stack` и инстансов сценария `jnet -c` (поле `api`) есть
локальный API. Он нужен для скриптов, мониторинга и live-симуляции. API
отдаёт только JSON/метрики (и команды POST), без встроенного HTML-фронтенда:
`GET /` и `/ui` не существуют; визуализация запускается отдельным процессом
`jnet-sim`.

## Запуск

```sh
jnet tun --api-http 127.0.0.1:7600
jnet tun --api-http 127.0.0.1:7600 --api-unix /run/jnet.sock
jnet tun --api-http 127.0.0.1:7600 --api-token secret
```

API слушает **только loopback**. Unix socket доступен на Linux/macOS.
TLS нет: это локальный интерфейс. Если задан токен, он требуется для всех
endpoint'ов и методов (кроме `OPTIONS`); без токена — все запросы локальные.

## Клиент `jnetctl`

```sh
jnetctl status
jnetctl peers
jnetctl sessions
jnetctl streams
jnetctl map
jnetctl routes
jnetctl policy
jnetctl candidates
jnetctl transport
jnetctl settings
jnetctl metrics
jnetctl add-peer 203.0.113.10:7500
jnetctl close-session <node-id>
jnetctl block <node-id>
jnetctl unblock <node-id>
```

Если задан токен:

```sh
jnetctl --token secret status
```

Или:

```sh
export JNET_API_TOKEN=secret
```

## HTTP

```sh
curl -s http://127.0.0.1:7600/v1/status
curl -s http://127.0.0.1:7600/v1/peers
curl -s http://127.0.0.1:7600/v1/streams
curl -s http://127.0.0.1:7600/v1/map
curl -s http://127.0.0.1:7600/metrics
curl -s --unix-socket /run/jnet.sock http://localhost/v1/health
```

С токеном:

```sh
curl -s -H 'Authorization: Bearer secret' \
  http://127.0.0.1:7600/v1/status
```

## Live-симуляция `jnet-sim`

Live-режим обслуживается отдельным HTTP-сервером, а не эндпоинтами API
инстансов. Его можно поднять прямо из Lua-сценария `jnet -c` через
`jnet.sim{...}` / `jnet.sim()` или полем `sim` в декларативном конфиге —
тогда он работает в том же процессе и event loop:

```lua
-- scenario.lua
jnet.sim{ listen = "127.0.0.1:7600", web_root = "docs/sim" }
local a = jnet.instance{ name = "a", api = { http = "127.0.0.1:7615" }, ... }
```

Либо отдельным процессом (`jnet sim` / `jnet-sim`). При запуске сценария
`jnet -c config.lua` список инстансов с HTTP API автоматически пишется в
`jnet-instances.json` (путь меняется `--instances-file PATH` или
`JNET_INSTANCES_FILE`). И встроенный сервер, и отдельный `jnet-sim` читают
этот список через `GET /api/live` и сами включают live-режим со всеми
инстансами (их именами и токенами), без ручного ввода URL:

```sh
jnet -c examples/jnet-scenario.lua --seconds 0
# если sim не включён в сценарии — рядом запустить:
# jnet sim --web-root docs/sim
# открыть http://127.0.0.1:7600
```

В сценарии поле `sim` может быть `true` (loopback `127.0.0.1:7600`, статика
из `docs/sim`) или таблицей `{ listen = "host:port", web_root = "dir" }`;
подробности — в [scenario.md](scenario.md).

Ручной режим по-прежнему доступен через query-параметр:

```text
http://127.0.0.1:7600/?live=http://127.0.0.1:7615,http://127.0.0.1:7616%23secret
```

`%23` — закодированный `#`, разделитель base и токена. Удалённые API должны
быть доступны через SSH-туннель или проброс порта.

В live-режиме UI показывает IPv6-адреса узлов и пиров (из `/v1/status`,
`/v1/map`, `/v1/peers`), список пиров с трафиком в байтах (`B/KB/MB/GB`),
состоянием соединения и alive/dead, а также позволяет добавить пира
выбранному инстансу (`POST /v1/peers`). Подробнее:
[`../sim/README.md`](../sim/README.md).

## Что отдаёт

### `/v1/status`

```json
{
  "ok": true,
  "role": "tun",
  "node_id": "....",
  "ipv6": "....",
  "peers": 2,
  "sessions": 2,
  "uptime_s": 42
}
```

### `/v1/peers`

Список соседей: идентификатор, IPv6, линк, `transport`, up/down, RTT, байты,
сессия и счётчики транспорта (датаграммы, retransmit, дубли, dropped).
Для прямого соединения также отдаётся реальный сетевой endpoint:
`remote_ip`, `remote_port` и `inbound` (`true` — сосед подключился к нам,
`false` — мы подключились к нему). На одного пира узел держит не более
одного активного прямого линка: при одновременном взаимном подключении
дубликат закрывается.

Удаление прямого пира:

```sh
curl -s -X POST http://127.0.0.1:7600/v1/peers/remove \
  -H 'Authorization: Bearer secret' \
  -d '{"peer":"<64-hex-node-id>","block":false}'
```

Для outbound-пира останавливается переподключение и линк закрывается; для
inbound можно передать `"block": true`, чтобы закрыть линк и заблокировать
пира от повторного подключения (снять — `POST /v1/unblock` с тем же
`peer`). Вместо `peer` можно передать `host` и `port` для outbound-пира
(`block` в этом варианте не поддерживается).

### `/v1/sessions`

Список установленных сквозных сессий.

### `/v1/map`

Карта сети: `id`, `parent`, `root`, `coords`, `depth`, `latency_ms`,
`last_seen_ms`, `flags` и `ipv6`. `JNET_MAP_FLAG_PEER` (`0x02`) означает
прямого соседа; записи только с `JNET_MAP_FLAG_KNOWN` (`0x10`) — известные
через gossip узлы без прямого линка. Поле `total` показывает полное число
записей. Поддерживается пагинация:

```sh
curl -s 'http://127.0.0.1:7601/v1/map?offset=0&limit=32'
```

`truncated=true` означает, что есть ещё записи.

### `/v1/routes`

Кэш маршрутов: `dst`, `dst_ipv6`, `next` и `expires_ms`. `next` — следующий
hop для `dst`. Пустой список означает, что кэш пуст; маршрут может быть
найден через lookup, но ещё не закэширован.

### `/v1/streams`

Активные потоки: `id`, `peer`, `peer_ipv6`, `state`, `cwnd`, `ssthresh`,
`rwnd`, `srtt_ms`, `rttvar_ms`, `rto_ms`, `bytes_sent`, `bytes_acked`,
`retransmits`, `sacked_segments`, `duplicate_acks`, `out_of_order`.

### `/v1/policy`

Локальные блокировки и полученные revocations:

```json
{
  "blocked": ["<node-id>"],
  "revoked": ["<node-id>"],
  "blocked_total": 1,
  "revoked_total": 1
}
```

### `/v1/config`

Эффективные не-секретные настройки: транспорт, routing, интервалы, лимиты,
флаги отключения и имена выбранных crypto-алгоритмов:

```json
{
  "transport": "udp",
  "routing": 2,
  "kem": "hybrid-x25519-mlkem768",
  "aead": "chacha20-poly1305",
  "hash": "sha256",
  "kdf": "hkdf-sha256"
}
```

Секреты, ключи и identity сюда не попадают.

### `/v1/candidates`

Очередь auto-punch:

```json
{
  "peer": "...",
  "ip": "203.0.113.7",
  "port": 4242,
  "kind": "srflx",
  "priority": 10,
  "attempts": 1,
  "expires_ms": 123456
}
```

Поля: `peer`, `ip`, `port`, `kind`, `priority`, `attempts`, `expires_ms`.
`kind` — `host`, `srflx` или `relay`.

### `/v1/transport`

Сводка по активному транспорту:

```json
{
  "transport": "udp",
  "links": 2,
  "datagrams_sent": 120,
  "datagrams_received": 118,
  "retransmits": 3,
  "duplicates": 1,
  "dropped": 0
}
```

### `/v1/identity`

`node_id` и IPv6-адрес.

### `/metrics`

Формат Prometheus:

```text
jnet_up{role="tun"} 1
jnet_peers{role="tun"} 2
jnet_sessions{role="tun"} 2
jnet_blocked_peers{role="tun"} 1
jnet_revoked_peers{role="tun"} 0
jnet_streams{role="tun"} 1
jnet_stream_retransmits_total{role="tun"} 4
jnet_stream_sacked_segments_total{role="tun"} 3
jnet_peer_rtt_milliseconds{peer="...",link="1"} 2
jnet_transport_datagrams_sent_total{peer="...",transport="udp"} 120
jnet_transport_retransmits_total{peer="...",transport="udp"} 3
jnet_nat_candidates_received_total{role="tun"} 4
jnet_nat_candidates_seen_total{role="tun"} 8
jnet_nat_candidates_sent_total{role="tun"} 6
jnet_nat_candidates_dropped_total{role="tun"} 0
jnet_nat_punch_attempts_total{role="tun"} 6
jnet_nat_relay_fallbacks_total{role="tun"} 0
jnet_key_records_seen_total{role="tun"} 5
jnet_key_records_dropped_total{role="tun"} 0
jnet_route_lookups_seen_total{role="tun"} 12
jnet_route_lookups_dropped_total{role="tun"} 0
jnet_route_announces_seen_total{role="tun"} 40
jnet_route_announces_dropped_total{role="tun"} 0
jnet_route_events_total{role="tun",event="lookup_ok"} 12
jnet_route_events_total{role="tun",event="lookup_no_route"} 1
```

## Управление

```sh
curl -s -X POST http://127.0.0.1:7600/v1/peers \
  -H 'Authorization: Bearer secret' \
  -H 'Content-Type: application/json' \
  -d '{"host":"203.0.113.10","port":7500}'
```

```sh
curl -s -X POST http://127.0.0.1:7600/v1/sessions/close \
  -H 'Authorization: Bearer secret' \
  -H 'Content-Type: application/json' \
  -d '{"peer":"<64-hex-node-id>"}'
```

```sh
curl -s -X POST http://127.0.0.1:7600/v1/block \
  -H 'Authorization: Bearer secret' \
  -H 'Content-Type: application/json' \
  -d '{"peer":"<64-hex-node-id>"}'
```

`POST /v1/unblock` снимает локальную блокировку. Обе операции сохраняются в
`blocklist_file`, если он задан.

```sh
curl -s -X POST http://127.0.0.1:7600/v1/ping \
  -H 'Authorization: Bearer secret' \
  -H 'Content-Type: application/json' \
  -d '{"peer":"<64-hex-node-id>","payload":"hello"}'
```

```sh
curl -s -X POST http://127.0.0.1:7600/v1/send \
  -H 'Authorization: Bearer secret' \
  -H 'Content-Type: application/json' \
  -d '{"peer":"<64-hex-node-id>","payload":"hello mesh"}'
```

`/v1/ping` отправляет служебный канал `PING`; удалённый узел отвечает `PONG`.
`/v1/send` ставит обычное сообщение в E2E-очередь узла.

## Python

```python
from jnet_api import Client

api = Client(http="127.0.0.1:7600", token="secret")
print(api.status())
print(api.peers())
```

Файл: [`../../bindings/python/jnet_api.py`](../../bindings/python/jnet_api.py).

API отдаёт только JSON/метрики и команды; HTML-фронтенда (`jnet Access`) в
нём нет. Для браузерной карты используйте `jnet.sim{...}` в Lua-сценарии или
отдельный `jnet-sim`.
