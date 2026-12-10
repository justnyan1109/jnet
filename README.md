# jnet

jnet — экспериментальная оверлейная сеть и библиотека на C17. Узлы
соединяются обычными TCP-соединениями, строят карту сети, находят маршруты
друг до друга и могут держать сквозные шифрованные сессии.

Проще говоря: это «сеть поверх сети». Приложение может отправлять данные
другому узлу по его идентификатору, не зная, через сколько промежуточных
узлов пройдёт пакет.

Проект вдохновлён Yggdrasil, но не совместим с ним по проводу или адресам.
Это самостоятельная реализация.

## Что уже работает

- идентичность узла и адрес `jnet:<hex>`;
- TCP-соединения между узлами;
- маршрутизация через несколько промежуточных узлов;
- сквозные шифрованные сессии с прямой секретностью;
- передача небольших сообщений по каналам;
- надёжный поток данных, похожий на TCP;
- карта сети: узлы, координаты, задержки, роли;
- JSON-конфиг и локальный HTTP/Unix API;
- панель `jnet Access`;
- exit-узел с allow/deny-списками и общим секретом;
- необязательный фоновый трафик между узлами;
- задержка перед следующим узлом маршрута;
- явный маршрут из списка узлов;
- подтверждения доставки;
- локальные роли узлов в карте сети.

Проект ещё не production-ready. Формат провода и API могут меняться.

## Быстрый старт

### Linux или WSL

```sh
sudo apt update
sudo apt install build-essential cmake ninja-build libssl-dev pkg-config

git clone <repo> jnet
cd jnet
./tools/build-linux.sh
```

Готовые программы появятся в `build-linux/`.

### Windows

Нужны MSYS2, MinGW64, CMake, Ninja и OpenSSL:

```powershell
$env:PATH = "C:\msys64\mingw64\bin;$env:PATH"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

Для TUN на Windows нужен Wintun и запуск от администратора. Для работы без
TUN используйте `jnet-stack`.

## Первый запуск без root

`jnet-stack` поднимает TCP/IP внутри процесса и даёт локальный SOCKS5.
Это самый простой способ попробовать сеть.

```sh
./build-linux/jnet-stack --listen 7500 --id /tmp/jnet.id \
  --api-http 127.0.0.1:7600 --seconds 0
```

Проверить, что узел жив:

```sh
./build-linux/jnet ctl --http 127.0.0.1:7600 status
curl -s http://127.0.0.1:7600/
```

В браузере `http://127.0.0.1:7600/` открывается панель `jnet Access`.

## Обычный TUN

TUN нужен, если приложения должны ходить в сеть как в обычную IPv6-сеть.
На Linux требуются права root или `CAP_NET_ADMIN`.

```sh
sudo ./build-linux/jnet access --config examples/jnet-access.json
```

Пример конфига лежит в `examples/jnet-access.json`. В нём задаются:

- файл идентичности;
- порт для входящих соединений;
- начальные соседи;
- имя TUN-интерфейса;
- адрес и порт локального API.

## Конфиг

Один JSON-файл подходит для `jnet-tun` и `jnet-stack`:

```json
{
  "identity": "/var/lib/jnet/jnet.id",
  "listen": 7500,
  "peers": ["203.0.113.10:7500"],
  "seconds": 0,
  "tun": { "name": "jnet0", "mtu": 65000 },
  "api": { "http": "127.0.0.1:7600", "token": "change-me" }
}
```

`seconds: 0` означает «работать, пока не остановят».

Подробно: [`docs/guide/configuration.md`](docs/guide/configuration.md).

## API

Локальный API отдаёт JSON и метрики:

```sh
jnet ctl status
jnet ctl peers
jnet ctl metrics
curl -s http://127.0.0.1:7600/metrics
```

Управление:

```sh
jnet ctl add-peer 203.0.113.10:7500
jnet ctl close-session <node-id>
```

API слушает только loopback. Если задан токен, его нужно передавать в
`Authorization: Bearer ...`.

Подробно: [`docs/guide/api.md`](docs/guide/api.md).

## Библиотека

`jnet` можно использовать как C-библиотеку, без TUN и SOCKS.

Основные понятия:

- **узел** — один процесс/участник сети;
- **сосед** — узел, с которым есть прямое TCP-соединение;
- **сессия** — сквозное шифрованное соединение с другим узлом;
- **канал** — небольшое сообщение с номером канала;
- **поток** — надёжная последовательность байт, похожая на TCP;
- **карта** — известные узлы, их координаты и задержки;
- **путь** — явный список узлов, через которые нужно отправить данные.

Пример отправки сообщения:

```c
jnet_node_send_channel(node, &peer_id, 7, data, len);
```

Приём:

```c
config.on_channel_message = my_channel_callback;
```

Надёжный поток:

```c
jnet_node_stream *s;
jnet_node_stream_open(node, &peer_id, &s);
jnet_node_stream_send(s, data, len, &sent);
jnet_node_stream_recv(s, buf, sizeof(buf), &got);
```

Карта:

```c
jnet_map_entry map[64];
size_t n = jnet_node_map_snapshot(node, map, 64);
```

Полное описание: [`docs/guide/c-api.md`](docs/guide/c-api.md).

## Инструменты

| Программа | Назначение |
|---|---|
| `jnet` | единая команда-запускалка |
| `jnet-tun` | обычный TUN-узел |
| `jnet-stack` | userspace TCP/IP + SOCKS5, без root |
| `jnetctl` | клиент локального API |
| `jnet-mesh` | демонстрационная mesh-сеть |
| `jnet-node` | маленький пример узла |
| `jnet-socks` | старый SOCKS-путь |

Примеры:

```sh
jnet tun --config examples/jnet-tun.json
jnet stack --config examples/jnet-stack.json
jnet access --config examples/jnet-access.json
jnet ctl status
```

## Где читать дальше

- [`docs/guide/`](docs/guide/) — понятное руководство;
- [`docs/guide/getting-started.md`](docs/guide/getting-started.md) — запуск;
- [`docs/guide/concepts.md`](docs/guide/concepts.md) — как устроена сеть;
- [`docs/guide/c-api.md`](docs/guide/c-api.md) — API для приложений;
- [`docs/guide/configuration.md`](docs/guide/configuration.md) — JSON-конфиг;
- [`docs/guide/api.md`](docs/guide/api.md) — HTTP/Unix API и метрики;
- [`docs/guide/exit.md`](docs/guide/exit.md) — exit-узлы и доступ;
- [`docs/guide/privacy.md`](docs/guide/privacy.md) — что видно, что скрыто;
- [`docs/guide/troubleshooting.md`](docs/guide/troubleshooting.md) — если не работает;
- [`docs/architecture.md`](docs/architecture.md) — как устроен jnet;
- [`docs/security.md`](docs/security.md) — безопасность и ограничения;
- [`docs/README.md`](docs/README.md) — карта документации.

## Ограничения

- это не production-сеть и не замена Tor;
- анонимность ограничена: cover traffic и явный путь помогают, но
  полноценного mixnet нет;
- формат провода пока экспериментальный;
- Windows TUN требует Wintun и прав администратора;
- multi-core и очень большие сети отдельно не оптимизировались;
- федеративный мессенджер — отдельный проект `junq-messenger`.

## Лицензия

jnet распространяется по GNU Lesser General Public License v3.0 or later.

- [`LICENSE`](LICENSE) — LGPLv3;
- [`COPYING`](COPYING) — GPLv3 (текст, на который ссылается LGPLv3).

Если вы используете jnet как библиотеку, ваша программа может оставаться
на своей лицензии, но изменения в самом jnet и статическая/динамическая
линковка регулируются LGPLv3.

### Исключения

- `src/route/ironwood/` и `third_party/ironwood/` — Mozilla Public
  License 2.0, эти файлы не перелицензируются в LGPL;
- `third_party/lwip/` — собственная лицензия lwIP;
- остальные сторонние компоненты сохраняют свои лицензии.

## Разработка

```sh
./tools/build-linux.sh
```

Скрипт собирает все инструменты и запускает тесты.
Подробности: [`docs/guide/development.md`](docs/guide/development.md).
