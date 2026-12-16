# Lua-лаунчер, конфиг и правила (экспериментальная ветка)

Ветка `exp/lua` добавляет тонкий C-хост `jnet-lua`, встраивающий Lua 5.4.7,
и набор Lua-модулей в `tools/lua/`:

```text
tools/lua/jnet.lua          # лаунчер и маршрутизация команд
tools/lua/jnet/config.lua   # config check/show/gen
tools/lua/jnet/rules.lua    # декларативные OS-правила (TUN/routes/firewall)
tools/lua/jnet/doctor.lua   # диагностика
```

C-демоны (`jnet-daemon`, `jnet-stack`, `jnet-attach`, `jnetctl`,
`jnet-socks`) остаются отдельными бинарниками. Скрипты устанавливаются в
`${datadir}/jnet/lua` (при сборке копируются рядом с `jnet-lua` в `lua/`)
и меняются без пересборки C.

## Команды

```sh
jnet-lua version
jnet-lua config gen /etc/jnet/jnet.lua
jnet-lua config check --config /etc/jnet/jnet.lua
jnet-lua config show --config /etc/jnet/jnet.lua
jnet-lua doctor --config /etc/jnet/jnet.lua
jnet-lua rules plan --config /etc/jnet/jnet.lua
jnet-lua rules apply --config /etc/jnet/jnet.lua --dry-run
jnet-lua tun --config /etc/jnet/jnet.lua --seconds 5
jnet-lua stack --config /etc/jnet/jnet.lua --seconds 5
```

`config`/`rules`/`doctor`/`version` реализованы в Lua. `tun`, `stack`,
`attach`, `socks`, `ctl` запускают соответствующий C-демон. Остальные
команды (`identity`, `crypto`, `stun`, `route`, `mesh`, `node`, `sim`) пока
переходно делегируются старому C CLI `jnet`.

## Конфиг

Файл конфига — Lua-скрипт, возвращающий таблицу (JSON-конфиг на этой ветке
не используется). Исполнение в песочнице: доступны базовые функции Lua,
`string`, `table`, `math`, `utf8` и `jnet.env("NAME")`; `os`, `io`, `debug`,
`package`, `require`, `load*` и `collectgarbage` запрещены; лимит 5 млн
инструкций; поддерживается UTF-8 BOM.

```lua
return {
  identity = "/var/lib/jnet/jnet.id",
  listen = 7500,
  peers = { "203.0.113.10:7500", { host = "peer.example.org", port = 7500 } },
  discovery = true,
  crypto = { mode = "default" },
  tun = { name = "jnet0", mtu = 1280, install_routes = true },
  api = { http = "127.0.0.1:7600", token = jnet.env("JNET_API_TOKEN") },
}
```

Полный список полей и значений — в [configuration.md](configuration.md).

## Высокоуровневые правила `system`

Лаунчер умеет планировать и применять OS-правила из секции `system`
(она игнорируется C-демонами и не влияет на data plane):

```lua
return {
  listen = 7500,
  discovery = true,
  system = {
    tun = {
      manage = false,          -- true: создать TUN через ip (Linux)
      name = "jnet0",
      mtu = 1280,
      addresses = { "600::1/7" },
    },
    routes = {
      { action = "replace", family = "inet6", prefix = "600::/7", dev = "jnet0" },
    },
    firewall = {
      backend = "auto",        -- auto | iptables | netsh
      tcp_ports = { 7500 },
      udp_ports = { 7602 },
      rules = {
        { action = "allow", direction = "in", proto = "tcp", port = 7501,
          source = "192.168.0.0/24", comment = "jnet test" },
      },
    },
  },
}
```

Команды:

- `rules plan --config PATH [--platform linux|windows]` — только печать
  argv-шагов (без исполнения);
- `rules apply --config PATH [--dry-run] [--no-rollback]` — выполнить шаги;
  при ошибке откатить уже выполненные шаги (кроме `--no-rollback`);
- `rules down --config PATH [--dry-run]` — обратные шаги (удалить правила,
  маршруты, TUN).

Бэкенды:

- Linux: `iptables`/`ip6tables`, `ip` (tun/route);
- Windows: `netsh advfirewall` (только `system.firewall`);
- `tun`/`routes` в Lua-планере пока только Linux;
- команды выполняются через argv (без shell), поэтому строки не
  интерполируются в shell;
- `system.tun.manage = true` предназначен для сценариев, где TUN создаётся
  отдельно от демона; по умолчанию TUN создаёт сам `jnet tun`.
