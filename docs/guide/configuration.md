# JSON-конфиг

`jnet-tun`, `jnet-stack` и `jnet` читают один JSON-файл:

```sh
jnet tun --config jnet.json
jnet stack --config jnet.json
```

Флаги командной строки имеют приоритет над файлом.

## Пример

```json
{
  "identity": "/var/lib/jnet/jnet.id",
  "listen": 7500,
  "peers": ["203.0.113.10:7500"],
  "seconds": 0,

  "tun": {
    "name": "jnet0",
    "mtu": 65000
  },

  "socks": "127.0.0.1:1080",

  "cover": {
    "interval_ms": 1000,
    "size": 512
  },

  "api": {
    "http": "127.0.0.1:7600",
    "unix": "/run/jnet.sock",
    "token": "change-me"
  }
}
```

## Поля

| Поле | Что делает |
|---|---|
| `identity` | путь к файлу ключей |
| `listen` | порт для входящих соседей |
| `peers` | список `host:port` для подключения |
| `seconds` | время работы; `0` — пока не остановят |
| `tun.name` | имя TUN-интерфейса |
| `tun.mtu` | MTU, обычно `65000` |
| `tun.exit` | node id exit-узла |
| `tun.exit_secret` | секрет для exit |
| `tun.exit_allow` | список разрешённых node id |
| `tun.exit_deny` | список запрещённых node id |
| `socks` | локальный SOCKS5 для `jnet-stack` |
| `cover.interval_ms` | период фонового трафика; `0` — выключено |
| `cover.size` | размер фонового пакета |
| `path_delay_max_ms` | максимальная случайная задержка relay'я |
| `api.http` | HTTP API на loopback |
| `api.unix` | Unix socket для API (POSIX) |
| `api.token` | токен доступа к API |

## Пароль от ключей

Пароль берётся из `JNET_PASSPHRASE`:

```sh
export JNET_PASSPHRASE='...'
```

Если переменной нет, используется встроенный пароль для разработки. Для
настоящего узла задайте свой.

## Что не является секретом

- `node_id`;
- `ipv6`;
- `listen`;
- публичные ключи.

Секреты: `identity`-файл, пароль, `api.token`, `exit_secret`.

## Подробности

Все поля и примеры — на этой странице и в `examples/*.json`.
