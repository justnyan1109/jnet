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
build-linux/jnetctl
```

`build-linux/` можно удалить и пересобрать в любой момент.

### Windows

Нужны MSYS2 (MinGW64), CMake, Ninja и OpenSSL:

```powershell
$env:PATH = "C:\msys64\mingw64\bin;$env:PATH"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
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

## 5. Если нужен файл конфигурации

```sh
jnet tun --config examples/jnet-tun.lua
jnet stack --config examples/jnet-stack.lua
jnet tun --config examples/jnet-access.lua
```

Подробно: [configuration.md](configuration.md).

## 6. Проверить сборку

```sh
ctest --test-dir build-linux --output-on-failure
```

Все тесты должны пройти. Если что-то не запускается — см.
[troubleshooting.md](troubleshooting.md).
