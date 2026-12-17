# Разработка

## Сборка

Репозиторий использует git-сабмодули `third_party/lwip` и
`third_party/wintun`. Lua 5.4.7 вендорен в `third_party/lua` (не сабмодуль),
Ed25519 ref10 — в `third_party/ed25519`. После клонирования:

```sh
git submodule update --init --recursive
```

```sh
./tools/build-linux.sh
```

Скрипт собирает основной `build-linux/jnet` со всеми транспортами
(TCP/UDP/QUIC/TLS), TUN и netstack. По умолчанию тесты и дополнительные
утилиты не собираются; для них:

```sh
JNET_BUILD_TESTS=ON ./tools/build-linux.sh   # тесты + ctest
JNET_BUILD_EXTRAS=1 ./tools/build-linux.sh   # jnet-daemon, jnet-stack, jnetctl, ...
```

Windows:

```powershell
$env:PATH = "C:\msys64\mingw64\bin;$env:PATH"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
cmake --build build --target jnet-cli jnet-tun jnet-stack jnet-sim jnetctl jnet-attach
ctest --test-dir build --output-on-failure
```

## Тесты

```sh
ctest --test-dir build-linux --output-on-failure
```

По умолчанию собираются основные быстрые тесты. Тяжёлые интеграционные и
simulation-тесты включаются отдельно:

```sh
cmake -S . -B build-full -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DJNET_BUILD_ALL_TESTS=ON
cmake --build build-full -j4
ctest --test-dir build-full --output-on-failure
```

Быстрый набор содержит 69 тестов. Полный набор (`-DJNET_BUILD_ALL_TESTS=ON`)
добавляет тяжёлые интеграционные и simulation-тесты (`sim_*`, `node_idle`,
`node_multihop_full`, `tcp_parity` и др.).

Основные группы:

- `node` — два узла: соседи, сессии, каналы, карта;
- `node_stream` — надёжный поток;
- `node_udp` — UDP-транспорт, сессия и поток;
- `node_idle` — idle-трафик стабильной пары;
- `node_policy` — persistent blocklist/revocations;
- `transport` — TCP/UDP адаптеры, потери и дубли;
- `node_path` — явный маршрут и receipt;
- `node_cover` — фоновый трафик;
- `node_multihop` — несколько промежуточных узлов;
- `sim_*` — моделирование сети.

Цели CMake:

```sh
cmake --build build-rel --target check-fast
cmake --build build-rel --target check-full
```

`check-full` не собирает тесты сам — сначала нужна обычная сборка.

## Fuzz

Файлы в `fuzz/`:

- `fuzz_wire` — кадры и TLV;
- `fuzz_route` — события маршрутизации;
- `fuzz_link` — линк;
- `fuzz_ironwood` — Ironwood;
- `fuzz_session` — сессии;
- `fuzz_json` — JSON-парсер (API/запросы/JSON-ответы);
- `fuzz_node_channel` — channel/path/stream/receipt;
- `fuzz_ack` — ACK/SACK bookkeeping;
- `fuzz_stun` — STUN-парсер.

Сборка:

```sh
cmake -S . -B build-fuzz -G Ninja \
  -DCMAKE_C_COMPILER=clang \
  -DJNET_BUILD_FUZZERS=ON
cmake --build build-fuzz
```

CI: `.github/workflows/fuzz.yml`.

На Linux CI собирает минимальный liboqs (`ML-KEM-768` + `ML-DSA-65`) и
проверяет гибридный режим. Windows/macOS job'ы используют классический
совместимый режим, если системный OpenSSL ещё не умеет PQ.

## Структура

```text
include/jnet/        публичные заголовки
src/jnet/            ядро: статусы, маршрут, крипто-реестр
src/route/           Ironwood
src/session/         PFS-сессии
src/link/            шифрование линка
src/transport/       TCP/UDP/QUIC
src/discovery/       LAN discovery (UDP-маячок)
src/attach/          JATTACH, grants, relay
src/exit/            JEXIT
src/node/            узел и его API
src/api/             локальный HTTP/Unix API (без HTML-фронтенда)
src/reactor/         reactor
src/io/              completion backends
src/tun/             TUN
src/netstack/        lwIP + SOCKS
src/sim/             модель маршрутизации
tools/               программы + jnet_config/jnet_scenario (Lua)
tests/               тесты
fuzz/                fuzz-цели
docs/                документация
third_party/lua/     вендоренный Lua 5.4.7
```

## Стиль

- C17, без C++;
- ошибки — отрицательные `jnet_status`;
- явные лимиты;
- callbacks синхронные;
- не блокировать reactor;
- новые публичные функции — с `JNET_API` и комментарием;
- без самодельной криптографии.

## Перед коммитом

1. `./tools/build-linux.sh`;
2. Windows `check-full`, если менялся код под Windows;
3. сборка с `-Werror`;
4. тест на новое поведение;
5. обновить `docs/guide/`, если изменился пользовательский сценарий.

## Отладка

- `JNET_RTRACE=1` — таймлайн маршрутов;
- `JNET_PROFILE=1` — счётчики по слоям;
- `jnetctl metrics` — метрики;
- `jnetctl peers` — соседи и RTT.

## Лицензия

Новый код принимается под LGPL-3.0-or-later. Не добавляйте код с
несовместимой лицензией.
