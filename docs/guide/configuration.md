# Lua-конфиг

`jnet tun` и `jnet stack` читают Lua-файл, который выполняется в песочнице
и возвращает таблицу настроек. Тот же файл может быть сценарием для
`jnet -c` (см. [scenario.md](scenario.md)); сгенерированный `jnet config gen`
файл уже имеет формат `instances` и подходит для обоих режимов (tun/stack
берут первый инстанс):

```sh
jnet tun --config /etc/jnet/jnet.lua
jnet stack --config /etc/jnet/jnet.lua
jnet -c /etc/jnet/jnet.lua --seconds 0
```

В конфиге доступны базовые функции Lua, `string`, `table`, `math`, `utf8` и
`jnet.env("NAME")` для чтения переменных окружения с префиксом `JNET_`
(например, `JNET_API_TOKEN`). Остальные переменные скрыты. `os`, `io`,
`debug`, `package`, `require`, `load*` и `collectgarbage` заблокированы;
выполнение ограничено по числу инструкций. Можно использовать локальные
переменные, вычисления, функции и `string.format`.

Флаги командной строки имеют приоритет над файлом. Для нескольких
инстансов/сервисов в одном процессе используйте `instances` в `jnet -c`
(динамические порты, методы `:connect()`/`:socks()` и т.д.).

## Плоский пример

```lua
local exit_enabled = false

return {
  identity = "/var/lib/jnet/jnet.id",
  listen = 7500,
  peers = {
    "203.0.113.10:7500",
    "203.0.113.11:7500",
    { host = "peer.example.org", port = 7500 },
  },
  seconds = 0,
  discovery = true,

  crypto = {
    mode = "default",
    provider = "auto",
    kem = "auto",
    aead = "chacha20-poly1305",
    hash = "sha256",
    kdf = "hkdf-sha256",
  },

  tun = {
    name = "jnet0",
    mtu = 65000,
    install_routes = true,

    exit = exit_enabled and "<64-hex-exit-node-id>" or "",
    exit_secret = "long-random-secret",
    exit_allow = { "<64-hex-client-id>" },
    exit_deny = { "<64-hex-bad-id>" },
  },

  socks = "127.0.0.1:1080",

  cover = {
    interval_ms = 1000,
    size = 512,
  },

  path_delay_max_ms = 20,

  keepalive_ms = 5000,
  rtt_interval_ms = 5000,
  announce_interval_ms = 30000,
  heartbeat_interval_ms = 5000,
  parent_timeout_ms = 30000,
  max_streams = 24,
  max_keys = 32,
  key_ttl_ms = 300000,
  routing = "ironwood",
  transport = "tcp",
  blocklist_file = "/var/lib/jnet/policy.txt",

  address = {
    prefix = "600::/7",
  },

  map = {
    "2001:db8::10=<64-hex-node-id>",
  },
  map4 = {
    "10.0.0.2=<64-hex-node-id>",
  },

  api = {
    http = "127.0.0.1:7600",
    unix = "/run/jnet.sock",
    token = jnet.env("JNET_API_TOKEN") or "change-me",
  },
}
```

## Поля

### Основное

| Поле | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `identity` | строка | нет | путь к файлу ключей; если файла нет, создаётся при старте |
| `listen` | число | `0` | TCP-порт для входящих соседей; `0` — не слушать |
| `peers` | массив строк или `{host, port}` | пусто | начальные соседи |
| `discovery` | bool | `false` | LAN discovery (UDP-маячок, порт 7602) |
| `seconds` | число | `0` | время работы; `0` — пока процесс не остановят (для тестов можно задать `N`) |

### TUN

| Поле | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `tun.enabled` | bool | авто | явно включить/выключить TUN в `jnet -c`; по умолчанию включается при `install_routes=true`, `exit*` или `map`/`map4`. `jnet tun` TUN открывает всегда |
| `tun.name` | строка | `jnet0` | имя TUN-интерфейса |
| `tun.mtu` | число | `1280` | MTU, допустимо `1280..65000` (`JNET_SESSION_MAX_PAYLOAD`) |
| `tun.install_routes` | bool | `false` | после открытия TUN добавить `600::/7 dev <tun>` через `ip` |
| `tun.exit` | hex | `""` | node id exit-узла для IPv4 (64 hex) |
| `tun.exit_secret` | строка | `""` | общий секрет с exit |
| `tun.exit_allow` | массив hex | пусто | разрешённые клиенты exit |
| `tun.exit_deny` | массив hex | пусто | запрещённые клиенты exit; приоритет выше allow |

`tun.*` использует `jnet tun` и Lua-сценарий `jnet -c`: если блок `tun`
задан в таблице инстанса, сценарий открывает TUN-интерфейс (нужны
`root`/`CAP_NET_ADMIN`; в WSL — `sudo`). `jnet stack` TUN не создаёт.
Помимо полей таблицы, для TUN поддерживаются статические привязки
`map = { "ipv6=node_id" }` и `map4 = { "a.b.c.d=node_id" }`.

### SOCKS

| Поле | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `socks` | `host:port` или `""` | нет | локальный SOCKS5 для `jnet stack` и сценариев (`jnet -c`) |

### Криптография

Все поля строковые; подробности и приоритет `JNET_CRYPTO`/`JNET_CRYPTO_PROVIDER`
см. в разделе «Генерация конфига» ниже. `crypto.mode = "classic"` влияет на
генерацию **новой** identity; у существующего identity-файла остаётся его
собственный `sig_alg`/`pq_sig_alg`.

| Поле | Допустимые значения | По умолчанию |
|---|---|---|
| `crypto.mode` | `default`, `classic`, `composed` | `default` |
| `crypto.provider` | `auto`, `openssl`, `liboqs`, `libsodium`, `compose` | `auto` |
| `crypto.kem` | `auto`, `x25519`, `mlkem768`, `mlkem1024`, `hybrid_x25519_mlkem768`, `composed_x25519_mlkem768` | `auto` |
| `crypto.aead` | `auto`, `chacha20-poly1305`, `aes256-gcm` | `chacha20-poly1305` |
| `crypto.hash` | `auto`, `sha256`, `sha512`, `sha3-256` | `sha256` |
| `crypto.kdf` | `auto`, `hkdf-sha256`, `hkdf-sha512` | `hkdf-sha256` |

### Приватность

| Поле | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `cover.interval_ms` | число | `0` | период cover-трафика; `0` — выключено |
| `cover.size` | число | `512` | размер cover-пакета, до 4096 |
| `path_delay_max_ms` | число | `0` | максимальная случайная задержка relay'я; `0` — выключено |

Cover-трафик и задержка — **opt-in**. По умолчанию выключены.

### Таймеры и лимиты

| Поле | По умолчанию | Что делает |
|---|---|---|
| `keepalive_ms` | `5000` | keepalive линка |
| `rtt_interval_ms` | `5000` | период RTT-проб; `0` — выключить |
| `announce_interval_ms` | `30000` | полный announce; изменения анонсируются сразу |
| `heartbeat_interval_ms` | `5000` | лёгкий heartbeat без Bloom; `0` — выключить |
| `parent_timeout_ms` | `30000` | таймаут parent при отсутствии announce или heartbeat |
| `max_streams` | `16` | одновременных потоков, до `64` |
| `max_keys` | `16` | размер key cache, до `64` |
| `key_ttl_ms` | `300000` | TTL записи key cache |
| `stream_idle_ms` | `0` | закрыть idle-поток; `0` — не закрывать |
| `lookup_timeout_ms` | `3000` | таймаут поиска пути |
| `delivery_timeout_ms` | `5000` | таймаут receipt для tracked channel |
| `rate_limit.candidate_pps` | `0` | мягкий лимит входящих NAT candidates; `0` — выключен |
| `rate_limit.key_pps` | `0` | мягкий лимит входящих key-записей; `0` — выключен |
| `rate_limit.lookup_pps` | `0` | мягкий лимит lookup-кадров на линк; `0` — выключен |
| `rate_limit.announce_pps` | `0` | мягкий лимит announce-кадров на линк; `0` — выключен |
| `idle_timeout_ms` | `0` | idle timeout линка |
| `handshake_timeout_ms` | `10000` | таймаут handshake |
| `rekey_interval_ms` | `3600000` | период rekey |
| `max_links` | `64` (MCU: `8`) | максимум direct-линков, 1..64 |
| `lookup_ttl` | `16` | TTL lookup, 1..255 |
| `max_hops` | `32` | максимум hop'ов, 1..255 |

### Routing и служебные флаги

| Поле | Значение | Что делает |
|---|---|---|
| `routing` | `ironwood` | основной backend |
| `routing` | `tree_dht` | эталонное дерево + DHT |
| `routing` | `tree_flood` | эталонное дерево + flood |
| `transport` | `tcp` | `tcp`, `udp`, `quic` (если собран с ngtcp2) или `tls` (если собран TLS 1.3 outer transport) |
| `disable_bloom_data` | bool | отключить Bloom-подсказки |
| `disable_route_ack` | bool | не ждать route-level ACK |
| `disable_e2e` | bool | raw payload без E2E |
| `disable_sessions` | bool | не создавать сессии |
| `control_token` | строка | токен служебного JCTL-канала |
| `auto_punch` | bool | автоматически punch'ить по входящему candidate |
| `blocklist_file` | путь | opt-in persistent blocklist и revocations |
| `address.prefix` | `600::/7` | IPv6-префикс overlay |

`address.prefix` влияет на вычисление overlay-IPv6 и на автоматический
маршрут при `tun.install_routes`.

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
| `api.token` | строка | обязателен при `api.http`/`api.unix` | токен `Authorization: Bearer ...` |

API слушает только loopback и отдаёт только JSON/метрики/POST-команды — без
встроенного HTML-фронтенда. Если включён `api.http` или `api.unix`, `api.token`
обязателен (`jnet_api_create` без токена возвращает ошибку); клиент должен
передать его явно или через `JNET_API_TOKEN` для любого запроса (даже `/` 401
без токена и 404 с токеном). Live-визуализация запускается из
Lua-сценария (`jnet.sim{...}` / `sim = true`) или отдельным процессом
`jnet sim`/`jnet-sim`.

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

## Ротация identity

```sh
jnet identity rotate --id /var/lib/jnet/jnet.id
```

Старый файл сохраняется как:

```text
/var/lib/jnet/jnet.id.bak
```

Пароль проверяется до изменения файлов. Если запись нового ключа не удалась,
старый файл восстанавливается. **`node_id` после ротации меняется**, поэтому
соседям и картам нужно время, чтобы увидеть новый идентификатор.

## Blocklist и revocations

Если задан `blocklist_file`, локальные блокировки и полученные advisory
revocations сохраняются между рестартами:

```lua
return {
  blocklist_file = "/var/lib/jnet/policy.txt",
}
```

Файл обновляется атомарно через временный файл. Без этой настройки политика
живёт только в памяти процесса.

## Установка маршрутов

Через конфиг:

```lua
tun = {
  name = "jnet0",
  install_routes = true,
}
```

Или флагом:

```sh
jnet tun --config /etc/jnet/jnet.lua --install-routes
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
2. Lua-файл;
3. встроенные значения.

Например, `--listen 7501` переопределит `listen = 7500` из файла.

Ключевые параметры можно задать и в командной строке:

```sh
jnet stack --listen 7501 --transport udp
jnet stack --connect 203.0.113.10:7500 --routing tree_dht
jnet tun --config /etc/jnet/jnet.lua --blocklist /var/lib/jnet/policy.txt
jnet stack --listen 7500 --transport udp \
  --stun-server stun.cloudflare.com:3478
```

Поддерживаются `--transport tcp|udp|quic|tls`,
`--routing ironwood|tree_dht|tree_flood`, `--blocklist PATH`, `--auto-punch`
и `--stun-server HOST:PORT`. STUN печатает `external=IP:PORT` для
UDP-listener'а.

## Генерация конфига

```sh
jnet -genconf > /etc/jnet/jnet.lua
jnet config gen /etc/jnet/jnet.lua        # refuses to overwrite an existing file
jnet config gen /etc/jnet/jnet.lua --force
```

`config gen` (как `yggdrasil -genconf`) записывает Lua-сценарий в формате
`return { seconds = 0, instances = { node1 = { ... } } }` со всеми
поддерживаемыми параметрами, значениями по умолчанию и комментариями:
назначение полей, допустимые значения/диапазоны, реализованные команды `jnet`
и пример императивного API для `jnet -c`. `jnet -genconf` и
`jnet config gen -` печатают тот же конфиг в stdout. Чтобы добавить ещё
инстанс, скопируйте блок `node1` под другим именем и поменяйте
`identity`/`listen`/`socks`/`api`. `jnet tun`/`jnet stack --config` с таким
файлом берут первый инстанс.

`jnet -c config.lua` выполняет сценарий и (если у инстансов задан `api.http`)
пишет их список в `jnet-instances.json` для live-симуляции. Live-симуляция
включается в самом сценарии: `sim = true` / `sim = { listen = "127.0.0.1:7600",
web_root = "docs/sim" }` в декларативной таблице или `jnet.sim{...}` в
императивном сценарии; отдельный `jnet-sim` при этом не нужен (но остаётся
альтернативой). См. [scenario.md](scenario.md) и
[../sim/README.md](../sim/README.md).

Поддерживаемые формы `instances`: именованная map (`node1 = {...}`), массив
(`instances = { { name = "x", ... }, ... }`), а также глобальные присваивания
`instances = {...}` или `a = {...}; b = {...}` (без `return`).

LAN discovery (UDP-маячок, порт 7602) включён в шаблоне (`discovery = true`)
и отключается через `discovery = false` в конфиге или флагом
`--no-discover` (он переопределяет конфиг). Без `--discover`/`discovery = true`
маячки не отправляются и не слушаются; `jnet-attach` также не включает
broadcast без `--discover`.

Маршрутизация и криптография тоже задаются в конфиге:
- `routing`: `ironwood` (по умолчанию), `tree_dht`, `tree_flood`;
- `transport`: `tcp` (по умолчанию), `udp`, `quic`, `tls`;
- `crypto.mode`: `default` (PQ-first), `classic`, `composed`;
- `crypto.provider`: `auto` (по умолчанию), `openssl`, `liboqs`, `libsodium`,
  `compose`;
- `crypto.kem`: `auto` (гибрид X25519+ML-KEM-768 с fallback на composed),
  `x25519`, `mlkem768`, `mlkem1024`, `hybrid_x25519_mlkem768`,
  `composed_x25519_mlkem768`;
- `crypto.aead`: `chacha20-poly1305` (по умолчанию), `aes256-gcm`;
- `crypto.hash`: `sha256` (по умолчанию), `sha512`, `sha3-256`;
- `crypto.kdf`: `hkdf-sha256` (по умолчанию), `hkdf-sha512`.

`crypto.mode`/`crypto.provider` транслируются в `JNET_CRYPTO` и
`JNET_CRYPTO_PROVIDER` перед инициализацией, поэтому явно выставленные
переменные окружения имеют приоритет над конфигом.

## Проверка конфига

```sh
jnet config check --config /etc/jnet/jnet.lua
jnet config show --config /etc/jnet/jnet.lua
```

`check` валидирует загруженные поля и Lua-синтаксис. `show` печатает
нормализованные значения без секретов в виде JSON для машинной обработки.

```sh
jnet tun --config /etc/jnet/jnet.lua --seconds 1
```

При ошибке будет сообщение вида:

```text
config: tun.mtu out of range
```

## Проверка криптографии

```sh
jnet crypto check
```

Команда запускает короткие self-tests для SHA-256, X25519, ML-KEM-768,
Ed25519, ML-DSA-65/87 и ChaCha20-Poly1305 и печатает выбранный backend.
Отсутствующий алгоритм отображается как `missing`, сломанный — как `FAILED`.
ML-DSA-65 дополнительно проверяется по ACVP KAT в тестах.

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
