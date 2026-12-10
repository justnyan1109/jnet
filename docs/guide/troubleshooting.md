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

## `jnet-tun` пишет `tun open failed`

Нужны права:

```sh
sudo ./build-linux/jnet-tun --listen 7500 --tun jnet0
```

На Windows:

- запустить от администратора;
- проверить наличие `wintun.dll` рядом с `jnet-tun.exe`;
- попробовать имя интерфейса `jnet`.

## Нет соседей

Проверьте:

```sh
jnet ctl peers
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
- проверьте карту: `jnet ctl peers`;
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
- если задан токен — передан `Authorization: Bearer ...`;
- Unix socket существует и доступен.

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
- `jnet ctl metrics` — метрики;
- `jnet ctl peers` — соседи и RTT.

Подробно: [`development.md`](development.md), [`api.md`](api.md).
