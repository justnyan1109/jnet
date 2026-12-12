# Разработка

## Сборка

Репозиторий использует git-сабмодули `third_party/lwip`,
`third_party/wintun` и `third_party/ironwood`. После клонирования:

```sh
git submodule update --init --recursive
```

```sh
./tools/build-linux.sh
```

Скрипт собирает `build-linux` и запускает тесты.

Windows:

```powershell
$env:PATH = "C:\msys64\mingw64\bin;$env:PATH"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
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

Быстрый набор содержит 48 тестов, полный — 60.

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
- `fuzz_json` — JSON-конфиг;
- `fuzz_node_channel` — channel/path/stream/receipt.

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
src/transport/       TCP
src/node/            узел и его API
src/reactor/         reactor
src/io/              completion backends
src/tun/             TUN
src/netstack/        lwIP + SOCKS
tools/               программы
tests/               тесты
fuzz/                fuzz-цели
docs/                документация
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
