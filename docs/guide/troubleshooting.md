# Если что-то не работает

## `jnet-stack` не запускается

Проверьте:

```sh
./build-linux/jnet-stack --help
```

Частые причины:

- занят порт `--listen`;
- неверный путь к `--id`;
- на Windows нет нужных DLL;
- для TUN нужен Wintun/root, но `jnet-stack` TUN не использует.

## `jnet` пишет `tun open failed`

Нужны права `root`/`CAP_NET_ADMIN`. Для `jnet tun`:

```sh
sudo ./build-linux/jnet tun --listen 7500 --tun jnet0
```

Для Lua-сценария `jnet -c` с блоком `tun`:

```sh
sudo -E ./build-linux/jnet -c config.lua
```

`-E` сохраняет переменные окружения (например, `JNET_PASSPHRASE`). Для
`install_routes = true` также нужна утилита `ip` и права на изменение
маршрутов.

На Windows:

- запустить от администратора;
- проверить наличие `wintun.dll` рядом с `jnet.exe`;
- попробовать имя интерфейса `jnet`.

## Ошибка конфига (`config: ...`)

Конфиг теперь Lua, а не JSON:

```sh
jnet config check --config /etc/jnet/jnet.lua
```

Типичные ошибки:

- старый `.json`-файл — переведите на Lua (`jnet config gen` даёт образец);
- в песочнице нет `os`, `io`, `package`, `debug`, `require`, `load*`;
  для env используйте `jnet.env("NAME")`;
- в `instances` проверьте поля первого инстанса; для полной проверки
  нескольких инстансов запустите `jnet -c config.lua --seconds 1`;
- discovery включается `discovery = true`/`--discover`, выключается
  `discovery = false`/`--no-discover`.

## Live-симуляция не видит инстансы

- `jnet -c config.lua` пишет `jnet-instances.json` в текущий каталог (или
  путь из `--instances-file` / `JNET_INSTANCES_FILE`);
- в инстансах должен быть настроен HTTP API (`api = { http =
  "127.0.0.1:PORT" }`) — только такие попадают в реестр;
- встроенная симуляция включается в сценарии (`jnet.sim{ listen = ...,
  web_root = ... }` или `sim = true`); отдельный `jnet sim
  --instances-file PATH` должен запускаться из того же каталога или с тем же
  путём и слушать другой порт, чем встроенная;
- проверьте, что `web_root` указывает на каталог `docs/sim` (по умолчанию
  относительно текущего каталога);
- `GET /` у API инстанса теперь 404: HTML-фронтенда у API нет, live-карта —
  встроенный сервер симуляции или отдельный `jnet-sim`.

## Нет соседей

Проверьте:

```sh
jnetctl peers
```

Если пусто:

- оба узла слушают/подключаются к правильному `host:port`;
- фаервол не блокирует порт;
- `listen` не равен `0`;
- на удалённой стороне есть маршрут до вашего адреса.

## `JNET_ERR_NO_ROUTE`

Маршрут ещё не найден. Подождите 1–2 секунды и повторите.

```c
if (jnet_node_has_route(node, &dst)) {
    /* можно отправлять */
}
```

Если маршрута нет долго:

- проверьте, что узлы видят друг друга через соседей;
- проверьте карту: `jnetctl peers`;
- проверьте, что используется одна версия протокола.

## Сообщение не доходит

- канал не гарантирует доставку;
- используйте `jnet_node_send_channel_tracked()`, чтобы получить подтверждение;
- для больших данных используйте поток;
- проверьте `JNET_ERR_TIMEOUT`.

## API не отвечает

```sh
curl -v http://127.0.0.1:7600/v1/health
```

Проверьте:

- процесс запущен с `--api-http`;
- порт не занят;
- если задан токен — передан `Authorization: Bearer ...` (токен требуется для
  всех endpoint'ов, включая `/`);
- Unix socket существует и доступен;
- `GET /` возвращает 404/401 по замыслу — HTML-фронтенда у API нет,
  используйте `/v1/*` и отдельный `jnet sim`.

## Windows: `wintun.dll` не найден

В репозитории DLL больше нет. Скачайте официальный архив с
[wintun.net](https://www.wintun.net/) и положите `wintun.dll` рядом с
исполняемым файлом или укажите путь в `PATH`. Архитектура DLL должна
совпадать с программой.

При сборке можно сразу передать путь:

```powershell
cmake -S . -B build -G Ninja -DJNET_WINTUN_DLL=C:\path\to\wintun.dll
```

## Тесты падают

Сначала пересоберите всё:

```sh
./tools/build-linux.sh
```

Если падает только один тест, запустите его отдельно:

```sh
ctest --test-dir build-linux -R 'node_stream' --output-on-failure
```

Если CMake не находит `third_party/lwip`, `third_party/wintun` или
`third_party/ironwood`:

```sh
git submodule update --init --recursive
```

Тесты, чувствительные к времени, помечены `RUN_SERIAL`. На перегруженной
машине они могут быть медленнее.

## Где смотреть диагностику

- `JNET_RTRACE=1` — таймлайн маршрутов;
- `JNET_PROFILE=1` — счётчики по слоям;
- `jnetctl metrics` — метрики;
- `jnetctl peers` — соседи и RTT.

Подробно: [`development.md`](development.md), [`api.md`](api.md).
