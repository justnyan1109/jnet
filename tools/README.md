# Tools

Пользовательское руководство: [`../docs/guide/`](../docs/guide/).

## Command-line interface

```sh
jnet tun --config examples/jnet-tun.json
jnet access --config examples/jnet-tun.json
jnet stack --config examples/jnet-stack.json
jnet run --config examples/jnet-tun.json
jnet run --mode stack --config examples/jnet-stack.json
jnet ctl status
jnet version
```

`jnet access` — тот же `jnet-tun`, но с локальной панелью на `/` (если в
конфиге включён `api.http`).

`jnet` — CLI с подкомандами: он находит `jnet-tun`, `jnet-stack`,
`jnetctl` и т.д. рядом с собой (или в `PATH`) и передаёт им аргументы.
Сами event-loop'ы остаются в отдельных исполняемых файлах.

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

## jnet-tun / jnet-stack: JSON config и API

Оба tool'а принимают `--config PATH` (см. `docs/guide/configuration.md`) и
умеют поднять локальный HTTP/Unix JSON API:

```sh
jnet-tun --config examples/jnet-tun.json
jnet-stack --config examples/jnet-stack.json
```

Или без файла:

```sh
jnet-tun --listen 7500 --tun jnet0 --mtu 65000 \
  --api-http 127.0.0.1:7600 --api-unix /run/jnet-tun.sock \
  --api-token secret
```

```sh
curl -s http://127.0.0.1:7600/v1/status
curl -s --unix-socket /run/jnet-tun.sock http://localhost/v1/health
```

Endpoints и формат JSON — в `docs/guide/api.md`. Управление: `POST /v1/peers`,
`POST /v1/sessions/close`; статус: `/v1/health`, `/v1/status`, `/v1/identity`,
`/v1/peers`, `/v1/sessions`; метрики: `/metrics` (Prometheus).

Клиент:

```sh
build/jnetctl --http 127.0.0.1:7600 --token secret status
build/jnetctl --http 127.0.0.1:7600 --token secret metrics
build/jnetctl --unix /run/jnet-tun.sock --token secret peers
build/jnetctl --http 127.0.0.1:7600 --token secret add-peer 203.0.113.10:7500
```

`seconds: 0` в JSON-конфиге означает «работать до остановки»; это удобно для
сервиса, а не для короткого теста.
