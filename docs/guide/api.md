# API и метрики

У `jnet-tun` и `jnet-stack` есть локальный API. Он нужен для панели,
скриптов и мониторинга.

## Запуск

```sh
jnet tun --api-http 127.0.0.1:7600
jnet tun --api-http 127.0.0.1:7600 --api-unix /run/jnet.sock
jnet tun --api-http 127.0.0.1:7600 --api-token secret
```

API слушает **только loopback**. Unix socket доступен на Linux/macOS.
TLS нет: это локальный интерфейс.

## Клиент `jnetctl`

```sh
jnet ctl status
jnet ctl peers
jnet ctl sessions
jnet ctl metrics
jnet ctl add-peer 203.0.113.10:7500
jnet ctl close-session <node-id>
```

Если задан токен:

```sh
jnet ctl --token secret status
```

Или:

```sh
export JNET_API_TOKEN=secret
```

## HTTP

```sh
curl -s http://127.0.0.1:7600/v1/status
curl -s http://127.0.0.1:7600/v1/peers
curl -s http://127.0.0.1:7600/metrics
curl -s --unix-socket /run/jnet.sock http://localhost/v1/health
```

С токеном:

```sh
curl -s -H 'Authorization: Bearer secret' \
  http://127.0.0.1:7600/v1/status
```

## Что отдаёт

### `/v1/status`

```json
{
  "ok": true,
  "role": "tun",
  "node_id": "....",
  "peers": 2,
  "sessions": 2,
  "uptime_s": 42
}
```

### `/v1/peers`

Список соседей: идентификатор, линк, up/down, RTT, байты, сессия.

### `/v1/sessions`

Список установленных сквозных сессий.

### `/v1/identity`

`node_id` и IPv6-адрес.

### `/metrics`

Формат Prometheus:

```text
jnet_up{role="tun"} 1
jnet_peers{role="tun"} 2
jnet_sessions{role="tun"} 2
jnet_peer_rtt_milliseconds{peer="...",link="1"} 2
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

## Панель

`GET /` открывает `jnet Access` — простую панель со статусом, соседями и
кнопками управления.

Если задан токен, введите его на странице. Сама страница открывается без
токена, а API-запросы — с токеном.

## Python

```python
from jnet_api import Client

api = Client(http="127.0.0.1:7600", token="secret")
print(api.status())
print(api.peers())
```

Файл: [`../../bindings/python/jnet_api.py`](../../bindings/python/jnet_api.py).

## Подробности

Это полное описание локального API. Отдельного расширенного документа нет.
