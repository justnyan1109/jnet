# JSON-конфиг

`jnet tun` и `jnet stack` читают один JSON-файл:

```sh
jnet tun --config /etc/jnet/jnet.json
jnet stack --config /etc/jnet/jnet.json
```

Флаги командной строки имеют приоритет над файлом.

## Полный пример

```json
{
  "identity": "/var/lib/jnet/jnet.id",
  "listen": 7500,
  "peers": [
    "203.0.113.10:7500",
    "203.0.113.11:7500"
  ],
  "seconds": 0,

  "tun": {
    "name": "jnet0",
    "mtu": 65000,
    "install_routes": true,

    "exit": "<64-hex-exit-node-id>",
    "exit_secret": "long-random-secret",
    "exit_allow": ["<64-hex-client-id>"],
    "exit_deny": ["<64-hex-bad-id>"]
  },

  "socks": "127.0.0.1:1080",

  "cover": {
    "interval_ms": 1000,
    "size": 512
  },

  "path_delay_max_ms": 20,

  "map": [
    "2001:db8::10=<64-hex-node-id>"
  ],
  "map4": [
    "10.0.0.2=<64-hex-node-id>"
  ],

  "api": {
    "http": "127.0.0.1:7600",
    "unix": "/run/jnet.sock",
    "token": "change-me"
  }
}
```

## Поля

### Основное

| Поле | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `identity` | строка | нет | путь к файлу ключей; если файла нет, создаётся при старте |
| `listen` | число | `0` | TCP-порт для входящих соседей; `0` — не слушать |
| `peers` | массив строк | пусто | начальные соседи в формате `host:port` |
| `seconds` | число | `60` | время работы; `0` — пока процесс не остановят |

### TUN

| Поле | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `tun.name` | строка | `jnet` / `jnet%d` | имя TUN-интерфейса |
| `tun.mtu` | число | `1280` | MTU, допустимо `1280..JNET_SESSION_MAX_PAYLOAD` |
| `tun.install_routes` | bool | `false` | после открытия TUN добавить `600::/7 dev <tun>` через `ip` |
| `tun.exit` | hex | нет | node id exit-узла для IPv4 |
| `tun.exit_secret` | строка | нет | общий секрет с exit |
| `tun.exit_allow` | массив hex | пусто | разрешённые клиенты exit |
| `tun.exit_deny` | массив hex | пусто | запрещённые клиенты exit; приоритет выше allow |

`tun.*` использует только `jnet tun`. `jnet stack` TUN не создаёт.

### SOCKS

| Поле | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `socks` | `host:port` | нет | локальный SOCKS5 для `jnet stack` |

### Приватность

| Поле | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `cover.interval_ms` | число | `0` | период cover-трафика; `0` — выключено |
| `cover.size` | число | `512` | размер cover-пакета, до 4096 |
| `path_delay_max_ms` | число | `0` | максимальная случайная задержка relay'я; `0` — выключено |

Cover-трафик и задержка — **opt-in**. По умолчанию выключены.

### Карта адресов

| Поле | Тип | Что делает |
|---|---|---|
| `map` | массив `IPV6=NODE_ID` | статическая привязка overlay IPv6 к node id |
| `map4` | массив `A.B.C.D=NODE_ID` | статическая привязка IPv4 к node id для exit |

### Локальный API

| Поле | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `api.http` | `host:port` | нет | HTTP API на loopback |
| `api.unix` | путь | нет | Unix socket API (POSIX) |
| `api.token` | строка | пусто | токен `Authorization: Bearer ...` |

API слушает только loopback. Если задан ``api.token``, клиент должен передать его
явно или через `JNET_API_TOKEN`.

## Пароль от ключей

Пароль берётся из `JNET_PASSPHRASE`:

```sh
export JNET_PASSPHRASE='длинный-случайный-пароль'
```

Если переменной нет, используется встроенный пароль для разработки. Для
настоящего узла задайте свой.

При неверном пароле существующий identity-файл не загрузится. Не удаляйте
и не перезаписывайте его без backup: потеря файла означает новый `node_id`.

## Создание identity

```sh
jnet identity --id /var/lib/jnet/jnet.id
```

Первый запуск создаст файл и напечатает:

```text
identity=/var/lib/jnet/jnet.id
node=jnet:<hex>
ipv6=<overlay-ipv6>
```

Повторный запуск загрузит тот же файл.

## Установка маршрутов

Через конфиг:

```json
"tun": {
  "name": "jnet0",
  "install_routes": true
}
```

Или флагом:

```sh
jnet tun --config /etc/jnet/jnet.json --install-routes
```

Или вручную:

```sh
jnet route install --tun jnet0
ip -6 route replace 600::/7 dev jnet0
```

Удалить:

```sh
jnet route remove --tun jnet0
```

`jnet route` использует системную команду `ip` и требует `CAP_NET_ADMIN`
или root.

## Приоритет настроек

1. аргументы командной строки;
2. JSON-файл;
3. встроенные значения.

Например, `--listen 7501` переопределит `"listen": 7500` из файла.

## Проверка конфига

```sh
jnet tun --config /etc/jnet/jnet.json --seconds 1
```

При ошибке будет сообщение вида:

```text
config: tun.mtu out of range
```

Частые ошибки:

- `identity` указывает на каталог, которого нет;
- `tun.exit` не 64 hex-символа;
- `socks` без порта;
- `api.http` без порта;
- `cover.size` больше 4096;
- `tun.mtu` меньше 1280.

## Что не является секретом

- `node_id`;
- overlay IPv6;
- `listen`;
- публичные ключи.

Секреты:

- identity-файл;
- `JNET_PASSPHRASE`;
- `api.token`;
- `tun.exit_secret`.
