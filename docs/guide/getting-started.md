# Быстрый старт

## 1. Собрать

### Linux / WSL

```sh
sudo apt update
sudo apt install build-essential cmake ninja-build libssl-dev pkg-config
git clone --recursive <repo> jnet
cd jnet
./tools/build-linux.sh
```

Если клонировал без `--recursive`:

```sh
git submodule update --init --recursive
```

Готовые программы:

```text
build-linux/jnet
build-linux/jnet-daemon
build-linux/jnet-stack
build-linux/jnet-sim
build-linux/jnetctl
build-linux/jnet-attach
```

`build-linux/` можно удалить и пересобрать в любой момент. Lua 5.4.7
вендорен в `third_party/lua`; отдельная установка Lua не нужна.

### Windows

Нужны MSYS2 (MinGW64), CMake, Ninja и OpenSSL:

```powershell
$env:PATH = "C:\msys64\mingw64\bin;$env:PATH"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
cmake --build build --target jnet-cli jnet-tun jnet-stack jnet-sim jnetctl jnet-attach
```

Для TUN на Windows нужен [Wintun](https://www.wintun.net/) и запуск от
администратора. Без TUN используйте `jnet-stack`.

`wintun.dll` больше не лежит в репозитории: скачайте официальный архив с
[wintun.net](https://www.wintun.net/) и положите DLL рядом с `jnet.exe`
или передайте путь при сборке:

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release `
  -DJNET_WINTUN_DLL=C:\path\to\wintun.dll
```

## 2. Запустить узел без root

Самый простой путь — `jnet-stack`. Он не создаёт TUN, работает в обычном
процессе и даёт локальный SOCKS5.

```sh
./build-linux/jnet-stack --listen 7500 --id /tmp/jnet.id \
  --api-http 127.0.0.1:7600 --seconds 0
```

`--seconds 0` — работать, пока процесс не остановят.

Проверка:

```sh
./build-linux/jnetctl --http 127.0.0.1:7600 status
```

Ответ примерно такой:

```json
{"ok":true,"role":"stack","node_id":"...","peers":0,"sessions":0,"uptime_s":3}
```

API отдаёт только JSON/метрики и POST-команды, без HTML-фронтенда.
Live-визуализация запускается отдельно: `jnet sim` (или `jnet-sim`), затем
открыть `http://127.0.0.1:7600`; список live-инстансов подхватывается из
`jnet-instances.json` автоматически.

## 3. Запустить TUN

TUN нужен, если вы хотите ходить в сеть как в обычную IPv6-сеть.
На Linux нужен root или `CAP_NET_ADMIN`.

```sh
sudo ./build-linux/jnet tun --config examples/jnet-access.lua
```

В конфиге задаются идентичность, порт, соседи и параметры TUN.
После запуска появится интерфейс `jnet0`.

## 4. Подключить второй узел

На первом узле:

```sh
./build-linux/jnet-stack --listen 7500 --id /tmp/a.id \
  --api-http 127.0.0.1:7600 --seconds 0
```

На втором:

```sh
./build-linux/jnet-stack --connect 127.0.0.1:7500 --id /tmp/b.id \
  --api-http 127.0.0.1:7601 --seconds 0
```

Через несколько секунд:

```sh
jnetctl --http 127.0.0.1:7600 peers
jnetctl --http 127.0.0.1:7601 peers
```

## 5. Файл конфига и генерация

```sh
jnet config gen /tmp/jnet.lua
jnet config check --config /tmp/jnet.lua
```

Сгенерированный Lua-конфиг уже содержит `instances` и комментарии со всеми
полями/значениями/диапазонами. Плоские примеры:

```sh
jnet tun --config examples/jnet-tun.lua
jnet stack --config examples/jnet-stack.lua
jnet tun --config examples/jnet-access.lua
```

`jnet tun`/`jnet stack --config` понимают и плоский формат, и `instances`
(будет взят первый инстанс). Подробности:
[configuration.md](configuration.md).

## 6. Lua-сценарий и live-симуляция

Несколько узлов/сервисов (SOCKS/API) в одном процессе через `libjnet`:

```sh
jnet -c examples/jnet-scenario.lua --seconds 30
```

Сценарий пишет список инстансов с HTTP API в `jnet-instances.json`, а
live-симуляцию можно поднять прямо из Lua-сценария:

```lua
jnet.sim{ listen = "127.0.0.1:7600", web_root = "docs/sim" }
-- или декларативно: return { sim = true, instances = { ... } }
```

Либо отдельным процессом — он также автоматически подхватывает реестр:

```sh
jnet sim --web-root docs/sim
# открыть http://127.0.0.1:7600
```

В live-режиме можно добавлять пиров, смотреть трафик в байтах и список
пиров. Подробности: [scenario.md](scenario.md),
[../sim/README.md](../sim/README.md).

## 6.1. Старые IPv4-only игры через jnet

jnet TUN работает с IPv6-overlay, поэтому IPv4-only игре нужен локальный
TCP/UDP мост. Готовый скрипт: `tools/jnet-portbridge.py` (без зависимостей,
кроме Python 3).

IPv4-клиент → хост в jnet (клиент игры подключается к `127.0.0.1:25565`):

```sh
python3 tools/jnet-portbridge.py \
  --listen 127.0.0.1:25565 \
  --target [79f:bc18:e166:4bb:e2eb:ff95:6013:ba00]:11109 \
  --proto both
```

IPv4-only сервер на `127.0.0.1:1109` → доступен на `jnet0` этого узла:

```sh
python3 tools/jnet-portbridge.py \
  --listen [79f:bc18:e166:4bb:e2eb:ff95:6013:ba00]:11109 \
  --target 127.0.0.1:1109 \
  --proto both
```

`--proto` можно ограничить до `tcp` или `udp`. Для нескольких портов
запускается несколько экземпляров.

## 7. Проверить сборку

```sh
ctest --test-dir build-linux --output-on-failure
```

Все тесты должны пройти. Если что-то не запускается — см.
[troubleshooting.md](troubleshooting.md).
