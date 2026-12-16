# Lua-сценарий запуска (`jnet -c`)

Конфиг jnet — это Lua-скрипт. Кроме одиночного конфига для
`jnet tun --config config.lua` / `jnet stack --config config.lua`, CLI `jnet`
умеет выполнять сценарий запуска **внутри процесса**, через `libjnet`:

```sh
jnet -c scenario.lua
jnet -c scenario.lua --seconds 30
jnet --scenario scenario.lua --seconds 0
jnet -c scenario.lua --instances-file /tmp/live.json
```

`jnet -c` также пишет список инстансов с HTTP API (`api.http`) в
`jnet-instances.json` (или путь из `--instances-file PATH` /
`JNET_INSTANCES_FILE`). Live-симуляцию реальной сети можно поднять прямо из
сценария — `jnet.sim{...}` / `jnet.sim()` (императивно) или полем `sim` в
декларативной таблице (см. ниже). Она обслуживается тем же event loop и
открывает карту по адресу `listen` (по умолчанию `http://127.0.0.1:7600`).
Отдельный процесс `jnet sim` / `jnet-sim` читает тот же реестр и тоже
подходит; инстансы без `api.http` в реестр не попадают.

Сценарий не запускает внешние бинарники (`jnet-daemon`, `jnet-stack` и т.д.):
он создаёт узлы, identity, SOCKS-прокси и API в одном процессе и обслуживает
их общим event loop. Несколько инстансов живут одновременно.

Скрипт исполняется в песочнице: доступны базовые функции Lua, `string`,
`table`, `math`, `utf8`, `print` и `jnet.*`; `os`, `io`, `package`, `debug`,
`require`, `load*` и `collectgarbage` недоступны.

## API

### `jnet.identity(opts)`

Создаёт или загружает identity (в сценарии `path`/`identity` — только
относительный путь внутри рабочего каталога).

```lua
local id = jnet.identity{
  path = "node.id",       -- если файла нет, он будет создан
  passphrase = "secret",  -- иначе JNET_PASSPHRASE или "jnet"
  classic = false,        -- true: Ed25519 без ML-DSA-65
  save = true,            -- сохранять новый файл по path
}
print(id:hex(), id:node(), id:ipv6(), id:path())
```

Без `path` создаётся временная identity в памяти. `path` должен быть
относительным путём внутри рабочего каталога (без `..`, абсолютных путей и
дисков). Методы: `hex()`, `node()` (`jnet:<hex>`), `ipv6()`, `path()`.

### `jnet.instance(opts)`

Создаёт полноценный узел (`jnet_node`) и возвращает handle. Поля `opts` —
те же, что у обычного Lua-конфига (`listen`, `peers`, `discovery`, `crypto`,
`routing`, `transport`, таймеры, лимиты, `api`, `socks`, `tun`, ...), плюс:

- `name` — имя для логов;
- `identity` — userdata из `jnet.identity(...)` **или** путь к файлу;
- `passphrase`, `classic` — для загрузки/генерации identity;
- `bind_any` — слушать на всех интерфейсах (по умолчанию `true`; для
  loopback-сценариев ставьте `false`).

Если сценарий запрашивает TUN (`tun.enabled = true`, либо `install_routes =
true`, либо заданы `exit`/`exit_secret`/`exit_allow`/`exit_deny`/`map`/`map4`),
он открывает TUN-устройство (`tun.name`, `tun.mtu`), поднимает маршрут (на
POSIX при `install_routes = true`, через `ip`) и гоняет IPv6/IPv4-пакеты
между TUN и узлом — так же, как `jnet tun`. Пустой/сгенерированный блок
`tun` с `install_routes = false` и `mtu = 1280` сам по себе TUN в `jnet -c`
не открывает; для TUN без маршрутов укажите `tun.enabled = true`. Для открытия TUN нужны права
`root`/`CAP_NET_ADMIN`: в WSL запускайте с `sudo` (и сохраняйте окружение,
если нужен `JNET_PASSPHRASE`, например `sudo -E ./build-linux/jnet -c config.lua`).
При нехватке прав сценарий завершается ошибкой
`tun open failed (needs root/CAP_NET_ADMIN)`. На Windows нужен запуск от
администратора и `wintun.dll` рядом с `jnet.exe`.

```lua
tun = {
  name = "jnet0",
  mtu = 65000,
  install_routes = true,
  -- exit = "<64-hex-exit-node-id>",
  -- exit_secret = "long-random-secret",
  -- exit_allow = { "<64-hex-client-id>" },
  -- exit_deny = { "<64-hex-bad-id>" },
}
```

```lua
local node = jnet.instance{
  name = "client",
  identity = "client.id",
  listen = 7500,
  bind_any = true,
  peers = { "203.0.113.10:7500" },
  routing = "ironwood",
  transport = "tcp",
  socks = "127.0.0.1:1080",
  api = { http = "127.0.0.1:7600", token = jnet.env("JNET_API_TOKEN") },
}
```

Методы handle:

- `node:listen(port)` — начать слушать порт (можно `0` — ephemeral);
  возвращает фактический порт;
- `node:connect("host:port")` или `node:connect("host", port)` — добавить
  пира;
- `node:socks("host:port")` или `node:socks("host", port)` — поднять ещё один
  SOCKS5-прокси на userspace-netstack этого инстанса (netstack создаётся
  лениво и общий для прокси одного инстанса; netstack собирается по умолчанию,
  `-DJNET_BUILD_NETSTACK=ON`);
- `node:id()`, `node:node()`, `node:ipv6()`, `node:name()`.

Несколько инстансов в одном сценарии:

```lua
local a = jnet.instance{ name = "a", identity = "a.id", listen = 7510,
                         bind_any = false }
local port = a:listen(0)
local b = jnet.instance{ name = "b", identity = jnet.identity{ path = "b.id" } }
b:connect("127.0.0.1", port)
b:socks("127.0.0.1:11081")
```

### `jnet.sim([opts])`

Поднимает live-симуляцию реальной сети в текущем процессе на loopback:
отдаёт HTML-карту из `web_root` и `GET /api/live` со списком инстансов из
`jnet-instances.json` (путь из `--instances-file` / `JNET_INSTANCES_FILE`).
Возвращает фактический порт; реестр читается на каждый запрос `/api/live`.

```lua
jnet.sim()                       -- 127.0.0.1:7600, web_root = "docs/sim"
jnet.sim(true)                   -- то же
local port = jnet.sim{
  listen = "127.0.0.1:7610",     -- только loopback
  web_root = "docs/sim",         -- каталог со статикой
}
jnet.sim{ enabled = false }      -- выключено (порт 0)
```

Симуляцию можно вызвать до или после `jnet.instance(...)`. В live-режиме UI
сам подхватывает инстансы с `api.http` из реестра, показывает трафик в
байтах и список пиров, позволяет добавлять пиров. Если симуляция включена,
`jnet -c` работает до `seconds`, даже когда инстансов нет.

### `jnet.run(seconds)` и `--seconds`

Если сценарий не вызвал `jnet.run`, event loop запускается автоматически
после выполнения скрипта. `--seconds N` (или `jnet.run(N)` / `jnet.run{
seconds = N }`) ограничивает время работы; `0` — работать до остановки
процесса. Если сценарий вызвал `jnet.run` сам, повторный запуск после
скрипта не происходит.

## Декларативный вариант

Скрипт может просто вернуть таблицу — тогда `jnet -c` создаст инстансы
из `instances` (именованная map или массив). Именно этот формат генерирует
`jnet config gen` / `jnet -genconf`:

```lua
return {
  seconds = 5,
  -- live-симуляция реальной сети в этом же процессе:
  -- sim = true                       -- 127.0.0.1:7600, docs/sim
  -- sim = { listen = "127.0.0.1:7600", web_root = "docs/sim" }
  sim = true,
  instances = {
    node1 = {
      identity = "node1.id", listen = 17555, bind_any = false,
      api = { http = "127.0.0.1:17615" },
      socks = "127.0.0.1:11080",
    },
    node2 = {
      identity = "node2.id", listen = 17556, bind_any = false,
      peers = { "127.0.0.1:17555" },
    },
  },
}
```

Поле `sim` принимает `true` (loopback `127.0.0.1:7600`, статика из
`docs/sim`), таблицу `{ enabled, listen, web_root }` или `false`/`nil`.
Вместе с `sim` `jnet -c` сам обслуживает live-карту и `/api/live`, отдельный
`jnet-sim` не нужен.

Массивный вариант тоже поддержан:
`instances = { { name = "x", ... }, { name = "y", ... } }`.
Можно и без `return`, глобальными присваиваниями:

```lua
seconds = 5
sim = true
a = { identity = "a.id", classic = true, listen = 17557, bind_any = false }
b = { identity = "b.id", classic = true, listen = 17558, bind_any = false,
      peers = { "127.0.0.1:17557" } }
```

или `instances = { a = {...}, b = {...} }`. Имена глобальных таблиц/ключей
используются как `name` инстанса. Для сложных сценариев (динамические
порты, методы `:connect()`, несколько SOCKS) используйте императивный
`jnet.instance`.

`jnet config check --config config.lua` проверяет файл; для `jnet tun` /
`jnet stack --config` можно использовать как плоский формат, так и
сгенерированный `instances` (будет взят первый инстанс).

Пример сценария: [`examples/jnet-scenario.lua`](../../examples/jnet-scenario.lua).
