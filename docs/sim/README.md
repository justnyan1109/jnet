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

Параметры:

```text
--nodes N        начальное число узлов
--algo NAME      ironwood | full | tree
--tick MS        тик симуляции
--latency MS     задержка новых линков
--loss PPM       потери в ppm
--speed PCT      скорость симуляции
--web-root DIR   каталог со статикой
```

## Что умеет

- добавлять узлы и соединять их в link mode;
- перетаскивать узлы и смотреть inspector;
- показывать пакеты, доставку, потери, duplicate и lookup;
- менять loss, jitter, duplicate, latency и скорость на лету;
- переключать ironwood compact / ironwood full / tree;
- выбирать crypto-профиль: classic / hybrid / paranoid;
- ping selected / random / all и auto traffic;
- converge и reset топологии;
- консоль с событиями и статистикой.

Crypto-профиль в симуляции меняет **задержку и overhead** пакета, а не выполняет
реальную криптографию: маршрутизация в `jnet_sim` работает с уже
сформированными кадрами. Реальные ключи и AEAD проверяются в тестах и в
`jnet-node`.

## API

```text
GET  /api/state
GET  /api/events?since=N
POST /api/node          {"algo":"ironwood"}
POST /api/link          {"a":0,"b":1,"latency_ms":5,"loss_ppm":0}
POST /api/link_down     {"id":1}
POST /api/send          {"from":0,"to":1,"payload":"hello"}
POST /api/ping          {"from":0,"to":1}
POST /api/params        {"loss_ppm":0,"jitter_ms":0,"speed_pct":100}
POST /api/reset         {"nodes":6,"algo":"ironwood","crypto":"hybrid"}
POST /api/converge
```

## Ограничения

- это модель маршрутизации, а не реальный UDP/TCP;
- карта реальной сети пока не подключена к основному API;
- события хранятся в кольцевом буфере на 4096 записей.
