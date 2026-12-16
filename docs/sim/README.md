# jnet-sim

Интерактивная лаборатория маршрутизации: HTML-карта, живые пакеты, параметры
сети и консоль. Работает как отдельный процесс с маленьким HTTP-сервером на
loopback.

## Запуск

```sh
cmake --build build --target jnet-sim
./build/jnet-sim --listen 127.0.0.1:7600 --web-root docs/sim
```

Открыть:

```text
http://127.0.0.1:7600
```

Live-режим (read-only карта реального узла):

```text
http://127.0.0.1:7600/?live=http://127.0.0.1:7601
```

Если запущен сценарий `jnet -c config.lua`, он пишет список инстансов с HTTP
API в `jnet-instances.json` (или путь из `--instances-file` /
`JNET_INSTANCES_FILE`). `jnet-sim` читает его через `GET /api/live` и
автоматически включает live-режим со всеми инстансами; ручной `?live=`
остаётся для совместимости. Запуск: `jnet sim --instances-file PATH`.

Параметры:

```text
--nodes N        начальное число узлов
--algo NAME      ironwood | full | tree
--tick MS        тик симуляции
--latency MS     задержка новых линков
--loss PPM       потери в ppm
--speed PCT      скорость симуляции
--web-root DIR   каталог со статикой
--instances-file PATH  файл со списком live-инстансов
```

## Что умеет

- добавлять узлы и соединять их в link mode;
- перетаскивать узлы и смотреть inspector;
- выделять несколько узлов через Ctrl/Cmd/Shift-click;
- удалять узлы и линки через Delete или правое меню;
- выбирать source/destination для ping и сообщений;
- показывать пакеты разными цветами по типу кадра;
- подсвечивать root дерева;
- менять loss, jitter, duplicate, latency и скорость на лету;
- переключать ironwood compact / ironwood full / tree;
- выбирать crypto-профиль: classic / hybrid / paranoid;
- ping selected / random / all и auto traffic;
- converge и reset топологии;
- консоль только с маршрутными событиями, без спама пакетов;
- live API: карта из `/v1/map` и `/v1/peers` реального узла;
- live API автоматически подхватывает список инстансов из `jnet-instances.json`
  (его пишет `jnet -c config.lua`), без ручного ввода URL;
- в live-режиме ping и сообщения уходят через `/v1/ping` и `/v1/send`;
- источник всегда — локальный узел, его нельзя перевыбрать;
- в live-режиме можно добавить пира (`POST /v1/peers`) для выбранного
  инстанса;
- список пиров в live-режиме показывает трафик в байтах (`B`/`KB`/`MB`/`GB`),
  состояние соединения (link up/down, session, transport, rtt) и
  alive/dead;
- crypto/routing/transport показываются как текст, без изменения.

Crypto-профиль в симуляции меняет **задержку и overhead** пакета, а не выполняет
реальную криптографию: маршрутизация в `jnet_sim` работает с уже
сформированными кадрами. Реальные ключи и AEAD проверяются в тестах и в
`jnet-node`.

## API

```text
GET  /api/live          # список live-инстансов из jnet-instances.json
GET  /api/state
GET  /api/events?since=N
POST /api/node          {"algo":"ironwood"}
POST /api/link          {"a":0,"b":1,"latency_ms":5,"loss_ppm":0}
POST /api/link_down     {"id":1}
POST /api/link_delete   {"id":1}
POST /api/node_delete   {"index":3}
POST /api/send          {"from":0,"to":1,"payload":"hello"}
POST /api/ping          {"from":0,"to":1}
POST /api/params        {"loss_ppm":0,"jitter_ms":0,"speed_pct":100}
POST /api/reset         {"nodes":6,"algo":"ironwood","crypto":"hybrid"}
POST /api/recompute
POST /api/converge
```

## Ограничения

- это модель маршрутизации, а не реальный UDP/TCP;
- в live-режиме карта строится по первому live-инстансу, события и список
  пиров собираются со всех live-инстансов;
- live API показывает карту и direct-линки; packet-события узла доступны
  через `/v1/events` (link up/down, send/deliver/lookup).
- в live-режиме нельзя менять loss/latency/speed/map, но можно добавлять
  пиров выбранному инстансу;
- верхние счётчики live-режима показывают трафик в байтах (`traffic` и
  `delivered`), а не число пакетов;
- события хранятся в кольцевом буфере на 4096 записей.
