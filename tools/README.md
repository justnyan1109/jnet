# Tools

Пользовательское руководство: [`../docs/guide/`](../docs/guide/).

## Бинарники

| Программа | Назначение |
|---|---|
| `jnet` | универсальный CLI: `tun`, `stack`, `sim`, `socks`, `ctl`, `identity`, `route`, `-c scenario.lua` |
| `jnet-stack` | userspace TCP/IP + SOCKS5 без root |
| `jnetctl` | клиент локального HTTP/Unix API |
| `jnet-sim` | интерактивная модель сети + live-режим (`jnet sim`) |
| `jnet-mesh` | демонстрационная mesh-сеть |
| `jnet-node` | минимальный пример узла |
| `jnet-socks` | SOCKS-путь для совместимости |
| `jnet-attach` | companion-peer gateway для classic/ESP attachment |

```sh
jnet -c examples/jnet-scenario.lua --seconds 10
jnet config gen jnet.lua
jnet config check --config jnet.lua
jnet tun --config jnet.lua
jnet stack --config jnet.lua
jnet sim --web-root docs/sim
jnet ctl status
```

Сценарий `jnet -c` исполняет Lua-скрипт внутри процесса через `libjnet`:
можно создавать несколько инстансов, генерировать identity, поднимать SOCKS
и API без запуска внешних бинарников. Live-симуляция реальной сети
запускается прямо из сценария — `jnet.sim{ listen = "127.0.0.1:7600",
web_root = "docs/sim" }` / `jnet.sim()` или `sim = true` в декларативном
конфиге. `jnet -c` пишет список инстансов с HTTP API в
`jnet-instances.json`; встроенный сервер симуляции (или отдельный
`jnet sim`/`jnet-sim`) автоматически открывает live-карту, показывает трафик
в байтах и список пиров (alive/dead, соединение) и позволяет добавлять
пиров. Документация:
[`docs/guide/scenario.md`](../docs/guide/scenario.md),
[`docs/sim/README.md`](../docs/sim/README.md).

## jnet-node demo

Два процесса, TCP loopback, 3-flight link handshake и обмен сообщением.

Терминал 1:

```powershell
.\build\jnet-node.exe listen 34567 10
```

Терминал 2:

```powershell
.\build\jnet-node.exe connect 127.0.0.1 34567 5
```

Оба печатают `node=...`, `io=iocp` (или `poll`), `link established,
peer=...`, `message(...)`.

## jnet-attach: ESP companion gateway

Полноценный jnet-узел плюс отдельный classic attach-listener:

```sh
jnet-attach --listen 7500 --attach-listen 7610 \
  --connect 203.0.113.10:7500 --allow-tcp
```

- ESP подключается к `127.0.0.1:7610`;
- remote jnet stream с JEXIT-заголовком уходит в JATTACH и на ESP;
- `--allow-tcp` разрешает ESP просить локальные TCP-targets (lab-only,
  без ACL).

## jnet tun / jnet stack: Lua config и API

`jnet tun` и `jnet stack` принимают `--config PATH` (см.
`docs/guide/configuration.md`) и умеют поднять локальный HTTP/Unix JSON API
без HTML-фронтенда (live-визуализация — `jnet.sim` в Lua-сценарии или
отдельный `jnet sim`):

```sh
jnet tun --config examples/jnet-tun.lua
jnet stack --config examples/jnet-stack.lua
```

Или без файла:

```sh
jnet tun --listen 7500 --tun jnet0 --mtu 65000 \
  --api-http 127.0.0.1:7600 --api-unix /run/jnet.sock \
  --api-token secret
```

```sh
curl -s http://127.0.0.1:7600/v1/status
curl -s --unix-socket /run/jnet.sock http://localhost/v1/health
```

Endpoints и формат JSON — в `docs/guide/api.md`. Управление: `POST /v1/peers`,
`POST /v1/sessions/close`; статус: `/v1/health`, `/v1/status`, `/v1/identity`,
`/v1/peers`, `/v1/sessions`; метрики: `/metrics` (Prometheus).

Клиент:

```sh
build/jnetctl --http 127.0.0.1:7600 --token secret status
build/jnetctl --http 127.0.0.1:7600 --token secret metrics
build/jnetctl --unix /run/jnet.sock --token secret peers
build/jnetctl --http 127.0.0.1:7600 --token secret add-peer 203.0.113.10:7500
```

`seconds = 0` в Lua-конфиге означает «работать до остановки»; это удобно для
сервиса, а не для короткого теста.
