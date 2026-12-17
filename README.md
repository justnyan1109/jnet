# jnet

jnet — модульная библиотека на C17 для оверлейных сетей. Узлы соединяются
обычными TCP-соединениями, строят карту сети, находят маршруты и держат
сквозные шифрованные сессии. Приложение работает через C API и не зависит
от TUN, SOCKS или системной маршрутизации.

Библиотека рассчитана на федеративные мессенджеры, распределённые
приложения и сервисные сети, которым нужен собственный транспорт поверх
обычного интернета.

## Назначение

jnet решает три задачи:

- **связность** — узел адресуется по криптографическому идентификатору, а
  не по IP-адресу;
- **маршрутизация** — сеть сама строит карту и находит путь через
  промежуточные узлы;
- **защита данных** — линки и сквозные сессии шифруются, ключи обновляются.

jnet не является готовым мессенджером, VPN или системой анонимности. Это
транспортный слой, на котором такие системы можно строить.

## Ключевые свойства

### Гибридная пост-квантовая криптография

По умолчанию используется гибридная схема:

| Назначение | Алгоритм |
|---|---|
| KEM для линков и сессий | X25519 + ML-KEM-768 |
| Подпись identity | Ed25519 + ML-DSA-65 |
| AEAD | ChaCha20-Poly1305 |
| Hash / KDF | SHA-256 / HKDF-SHA256 |

Классическая и пост-квантовая части используются вместе. Отключение PQ
возможно только явно, через `JNET_CRYPTO=classic`, и предназначено для
отладки и старых окружений.

Для работы гибридного режима нужен OpenSSL 3.5+ либо сборка с liboqs.

### Сменная маршрутизация

Алгоритм маршрутизации подключается через `jnet_route_algo_ops`. В
репозитории есть:

- компактный Ironwood — основной режим;
- полный Ironwood — подробный режим для проверок и исследований;
- эталонное дерево с flood/Bloom/DHT-lookup — для тестов и сравнения.

Маршрутизацию можно заменить, не меняя API узла.

### Модульные провайдеры и транспорт

- криптопровайдеры: OpenSSL, liboqs, libsodium;
- `jnet_transport_ops`: TCP по умолчанию, reliable UDP, QUIC и TLS 1.3
  outer transport как опции;
- TCP через `poll`, IOCP или `io_uring`;
- аллокатор и event loop задаются приложением;
- TUN и userspace TCP/IP — опциональные инструменты, а не обязательная
  часть библиотеки.

### Прикладной API

Поверх узла доступны:

- каналы — небольшие сообщения с номером канала;
- потоки — надёжная последовательность байт со скользящим окном;
- явный маршрут — список узлов, через которые нужно отправить данные;
- карта сети — идентификаторы, координаты, parent/root, задержки и роли;
- подтверждения доставки для каналов и явных путей;
- необязательный cover traffic и задержка перед следующим hop'ом.

Стратегические планы и риски: [docs/roadmap.md](docs/roadmap.md).
Политика ABI: [docs/abi.md](docs/abi.md).

## Что уже работает

- идентичность узла и адрес `jnet:<hex>`;
- TCP-линки с взаимной аутентификацией;
- Ironwood: координаты, Bloom-фильтры, поиск пути, события карты;
- сквозные сессии с PFS, ratchet, replay window и rekey;
- каналы и надёжные потоки через несколько промежуточных узлов;
- SACK, congestion control, RTT/RTO и pacing для потоков;
- TCP, reliable UDP, QUIC и TLS 1.3 outer transport через общий
  `jnet_transport_ops`;
- подтверждения доставки;
- Lua-конфиг (песочница, `jnet config gen` / `jnet -genconf`) и локальный
  HTTP/Unix API без HTML-фронтенда;
- `jnet -c scenario.lua` — несколько инстансов/сервисов in-process через
  `libjnet` (identity, SOCKS, API, discovery, общий event loop);
- локальный поиск пиров в LAN по UDP-маячку (`--discover`);
- `/v1/routes`, `/v1/streams`, транспортные и потоковые метрики;
- отдельная live-симуляция `jnet sim`/`jnet-sim` с авто-подхватом списка
  инстансов, добавлением пиров и трафиком в байтах;
- exit-узел с allow/deny-списками и общим секретом;
- `jnet`, `jnet-stack`, `jnet-sim`, `jnet-attach`, `jnet-socks`, `jnet-mesh`;
- `jnet stun` для discovery внешнего адреса;
- Python-клиент локального API.

Проект находится в стадии `0.3.4`. Формат провода и публичный API
могут меняться до стабилизации.

## Сборка

### Зависимости

`third_party/lwip` и `third_party/wintun` — это git-сабмодули; Lua 5.4.7
вендорен в `third_party/lua`. Клонируйте репозиторий рекурсивно:

```sh
git clone --recursive <repo> jnet
cd jnet
```

Если репозиторий уже склонирован без сабмодулей:

```sh
git submodule update --init --recursive
```

### Linux / WSL

```sh
sudo apt update
sudo apt install build-essential cmake ninja-build libssl-dev pkg-config \
  libngtcp2-dev libngtcp2-crypto-ossl-dev
./tools/build-linux.sh
```

Готовый `jnet` появится в `build-linux/` (TCP/UDP/QUIC/TLS, TUN и
userspace netstack). По умолчанию скрипт собирает только основной бинарник,
без тестов и лишних утилит:

```sh
JNET_BUILD_TESTS=ON ./tools/build-linux.sh   # плюс тесты и ctest
JNET_BUILD_EXTRAS=1 ./tools/build-linux.sh   # плюс jnet-daemon, jnet-stack, jnetctl, ...
```

Каталог `build-linux` можно удалить и пересобрать в любой момент.

### Windows

Нужны MSYS2 (MinGW64), CMake, Ninja и OpenSSL:

```powershell
$env:PATH = "C:\msys64\mingw64\bin;$env:PATH"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

Для TUN нужен официальный `wintun.dll` с [wintun.net](https://www.wintun.net/).
В репозитории DLL нет: положите её рядом с `jnet.exe` или передайте
путь при сборке:

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release `
  -DJNET_WINTUN_DLL=C:\path\to\wintun.dll
```

Для работы без TUN используйте `jnet-stack`.

## Быстрый старт

`jnet tun` поднимает TUN-узел (нужен root или `CAP_NET_ADMIN`):

```sh
sudo ./build-linux/jnet tun --listen 7500 --tun jnet0 --mtu 65000 \
  --id /tmp/jnet.id --api-http 127.0.0.1:7600 --api-token change-me
```

Проверка:

```sh
./build-linux/jnet ctl --http 127.0.0.1:7600 --token change-me status
curl -s http://127.0.0.1:7600/v1/status
```

`jnet stack` (userspace TCP/IP и локальный SOCKS5 без root) и остальные
утилиты доступны в сборке с `JNET_BUILD_EXTRAS=1`.

Live-симуляция реальной сети запускается из Lua-сценария: `jnet.sim{ listen =
"127.0.0.1:7600", web_root = "docs/sim" }` или `sim = true` в декларативном
конфиге (либо отдельным `jnet sim` / `jnet-sim`) и открыть
`http://127.0.0.1:7600`; список инстансов из `jnet -c config.lua`
подхватывается автоматически через `jnet-instances.json`.

Конфиг и сценарий запуска в Lua:

```sh
./build-linux/jnet config gen /tmp/jnet.lua   # полный шаблон с комментариями
./build-linux/jnet config check --config /tmp/jnet.lua
./build-linux/jnet -c examples/jnet-scenario.lua --seconds 30
```

## Использование как библиотеки

Для приложения удобнее `jnet_app`: он сам создаёт reactor, узел, listener и
bootstrap-пиры, а приложению оставляет callbacks и свой цикл.

```c
#include <jnet/jnet.h>

jnet_crypto_init();
jnet_net_init();

jnet_identity_config idcfg = jnet_identity_config_default();
jnet_identity id;
jnet_identity_generate(&id, &idcfg);

jnet_app_config cfg = jnet_app_config_default(&id);
cfg.listen = 1;
cfg.on_channel_message = on_channel_message;
cfg.ctx = app;

jnet_app *app = NULL;
jnet_app_create(&cfg, &app);

for (;;) {
    jnet_app_poll(app, now_ms(), 8);
}
```

Если нужен ручной контроль, используйте `jnet_node` напрямую:
`jnet_node_tick()` плюс `jnet_reactor_run_once()`.

Отправка сообщения:

```c
jnet_app_send(app, &peer_id, 7, data, len);
```

Приём задаётся callback'ом:

```c
cfg.on_channel_message = on_channel_message;
cfg.ctx = app;
```

Надёжная доставка:

```c
uint64_t msg_id;
jnet_app_send_tracked(app, &peer_id, 7, data, len,
                      &msg_id, on_delivery, app);
```

Надёжный поток:

```c
jnet_node_stream *stream = NULL;
jnet_app_stream_open(app, &peer_id, &stream);
jnet_node_stream_send(stream, data, len, &sent);
jnet_node_stream_recv(stream, buf, sizeof(buf), &got);
```

Карта сети:

```c
jnet_map_entry map[64];
size_t count = jnet_app_map_snapshot(app, map, 64);
```

Полное описание API: [`docs/guide/c-api.md`](docs/guide/c-api.md).
Интеграция мессенджера: [`docs/guide/messenger.md`](docs/guide/messenger.md).

## Инструменты

| Программа | Назначение |
|---|---|
| `jnet` | универсальный CLI: `tun`, `stack`, `sim`, `socks`, `ctl`, `identity`, `route`, `-c scenario.lua` |
| `jnet-stack` | userspace TCP/IP + SOCKS5 без root |
| `jnetctl` | клиент локального API |
| `jnet-sim` | интерактивная/live-визуализация маршрутизации |
| `jnet-attach` | companion gateway для classic/ESP attachment |
| `jnet-mesh` | демонстрационная mesh-сеть |
| `jnet-node` | минимальный пример узла |
| `jnet-socks` | SOCKS-путь для совместимости |
| `tools/jnet-portbridge.py` | TCP/UDP мост IPv4↔IPv6 для старых игр поверх jnet |

## Документация

- [`docs/guide/getting-started.md`](docs/guide/getting-started.md) — запуск;
- [`docs/guide/concepts.md`](docs/guide/concepts.md) — устройство сети;
- [`docs/guide/c-api.md`](docs/guide/c-api.md) — API для приложений;
- [`docs/guide/configuration.md`](docs/guide/configuration.md) — Lua-конфиг;
- [`docs/guide/scenario.md`](docs/guide/scenario.md) — Lua-сценарий `jnet -c`
  и несколько инстансов;
- [`docs/guide/api.md`](docs/guide/api.md) — HTTP/Unix API, метрики и live-симуляция;
- [`docs/sim/README.md`](docs/sim/README.md) — `jnet-sim` и live-режим;
- [`docs/guide/exit.md`](docs/guide/exit.md) — exit-узлы;
- [`docs/guide/privacy.md`](docs/guide/privacy.md) — что защищено, что видно;
- [`docs/guide/troubleshooting.md`](docs/guide/troubleshooting.md) — диагностика;
- [`docs/guide/development.md`](docs/guide/development.md) — сборка и тесты;
- [`docs/architecture.md`](docs/architecture.md) — слои и компоненты;
- [`docs/security.md`](docs/security.md) — модель угроз и ограничения;
- [`docs/plan-0.4.md`](docs/plan-0.4.md) — актуальный план развития.

## Ограничения

- проект экспериментальный и не проходил внешний аудит;
- формат провода и API могут меняться;
- jnet не заменяет Tor и не скрывает факт связи от глобального наблюдателя;
- cover traffic и задержка — примитивы, а не полноценный mixnet;
- маршрутные подписи остаются Ed25519, PQ-стойкость заявлена для payload;
- Windows TUN требует Wintun и прав администратора;
- федеративный мессенджер — отдельный проект `junq-messenger`.

## Релизы

Готовые архивы публикуются в GitHub Releases:

- Linux x86_64;
- Windows x86_64.

В каждом архиве — `jnet`, `jnet-daemon`, `jnet-stack`, `jnet-sim`, `jnet-attach`,
`jnetctl`, `jnet-mesh`, `jnet-node`, `jnet-socks`, примеры, документация и
лицензии. Windows-архив не содержит `wintun.dll`: её нужно скачать с
wintun.net.

## Лицензия

jnet распространяется по GNU Lesser General Public License v3.0 or later.

- [`LICENSE`](LICENSE) — LGPLv3;
- [`COPYING`](COPYING) — GPLv3 (текст, на который ссылается LGPLv3).

Сторонние компоненты сохраняют свои лицензии:

- `src/route/ironwood/` — MPL-2.0 (текст лицензии и copyright в каталоге);
- `third_party/lwip/` — лицензия lwIP;
- `third_party/wintun/` — GPLv2/MIT для исходников; `wintun.dll` с
  wintun.net распространяется по отдельной лицензии;
- `third_party/lua/` — Lua 5.4.7, MIT.
