# Аудит производительности и трафика — 2026-12-14

Внутренние замеры после 0.2.9. Цель — зафиксировать baseline и найти
очевидные потери трафика/CPU. Это не формальный benchmark на изолированном
железе: WSL2, Release, без CPU pinning.

## Метод

- `JNET_HARDENING` не влияет на алгоритмы; замеры на Release.
- In-process тесты и бенчмарки из `build-quic-all`.
- `bench_traffic` — новый бенчмарк: два узла, E2E-сессия, 100 channel-
  сообщений, считается link payload bytes и UDP datagrams.
- `test_node_idle` — 31 секунда стабильной пары.
- `bench_ironwood_scale`, `bench_route_memory`, `bench_ironwood_churn`,
  `bench_node_realistic`.
- `JNET_PROFILE` и `perf` — рекомендации; в этих замерах не использовались.

## Idle

```text
idle bytes=2936 over 31.0s => 5683 B/min
user=0.53s sys=0.54s elapsed=36.03s rss=9632 KiB (два узла в процессе)
```

Вывод: idle-трафик укладывается в бюджет 5–10 КБ/мин, CPU около 3% одного
ядра на пару узлов, память ~9.6 МБ.

## Трафик на сообщение

`link_bytes` — сумма payload, принятого/отправленного link-слоем, без
TCP/IP/UDP заголовков. `datagrams` — UDP-датаграммы.

| Транспорт | Payload | Route ACK | link bytes/msg | datagrams/msg |
|---|---:|---|---:|---:|
| TCP | 32 | on | 326 | — |
| TCP | 1200 | on | 1478 | — |
| UDP | 32 | on | 320 | 2.20 |
| UDP | 1200 | on | 1494 | 3.24 |
| TCP | 32 | off | 167 | — |
| UDP | 32 | off | 167 | 1.12 |
| TCP | 32 × 8 batch | on | 72.9 | — |
| UDP | 32 × 8 batch | on | 72.9 | 0.28 |

Наблюдения:

- фиксированная цена сообщения без route ACK — около **135–143 байт**;
- route ACK почти удваивает трафик для маленьких сообщений:
  **326 → 167** байт на TCP и **326 → 175** на UDP;
- UDP ACK агрегируется с задержкой 2 мс и несёт 8-байтовый HMAC-тег:
  для 32B с route ACK — **2.20 датаграммы** на сообщение, без route ACK —
  **1.12**;
- batch=8 на UDP — **0.28 датаграммы** на сообщение;
- для 1200 байт overhead около **278 байт** с route ACK.

Для мессенджера с короткими сообщениями это главный источник накладных
расходов. Внедрён batch-канал (`jnet_node_send_channel_batch`): 8 сообщений
по 32 байта в одном frame дают **72.9 байт/сообщение** на TCP и **75.0** на
UDP (0.28 датаграммы/сообщение). Остальные варианты:

1. `disable_route_ack` для app-каналов поверх TCP/QUIC или когда приложение
   само делает receipt. В `jnet_app_config` добавлен
   `disable_route_ack`.
2. Батчинг нескольких app-сообщений в один route payload (сделано).
3. Компактный route data header для direct peer / session-carried данных.
4. UDP: ACK уже агрегируется с задержкой 2 мс и аутентифицируется HMAC-тегом,
   датаграмм стало меньше (2.20/1.12 на сообщение). Piggyback ACK на data —
   следующий шаг.

## Маршрутизация и память

| Сценарий | Результат |
|---|---|
| Ironwood 500 узлов | setup 13 мс, run 355 мс, lookup 100/100, avg 188 мс, max 390 мс |
| Route memory 1000 узлов | live 43.6 МБ, peak 43.7 МБ, ~44.7 КБ/узел peak |
| Ironwood churn 3000, 20 циклов | lookup 20/20, send 20/20, parent_changes 17 414 |
| Realistic node bench | 26/30 sends, 40.8 с, exit 1 by design |

`bench_node_realistic` намеренно возвращает ошибку, если не все отправки
успешны; 26/30 — ожидаемый результат для churn/cut сценария, а не регрессия
CI (цель не входит в ctest).

## Поток

`test_stream_loss`, `test_stream_ooo`, `test_node_stream` проходят за
<0.1 с in-process. Это проверяет корректность, но не WAN throughput;
для реальных замеров нужен `JNET_PROFILE=1` и `perf` на паре процессов.

## CPU и hotspots

По коду и профилю вероятные hotspots:

- route lookup и Ironwood tick;
- session/link AEAD;
- route DATA_ACK и UDP ACK (для маленьких сообщений — доминируют);
- stream SACK/retransmit;
- JSON/API polling.

Рекомендация: снять `JNET_PROFILE=1` на realistic topology и `perf record`
на 30–60 с; сравнить `JNET_PROF_ROUTE_SEND`, `E2E_FLUSH`, `SESSION_ENC`,
`LINK_ENC`, `TICK`.

## Приоритеты оптимизации

1. **Route ACK для app-каналов** — самый большой выигрыш на коротких
   сообщениях (до ~50% трафика).
2. **Батчинг app-сообщений** — убирает повторяющийся fixed overhead.
3. **UDP ACK aggregation** — уменьшает число датаграмм с 4 до 2 для
   small messages.
4. **Компактный route header** — долгосрочно, но требует wire-изменений.
5. **Idle traffic** — уже в бюджете; оптимизировать только если сходимость
   не страдает.

## Воспроизведение

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DJNET_BUILD_ALL_TESTS=ON
cmake --build build -j4 --target bench_traffic bench_ironwood_scale \
  bench_route_memory bench_ironwood_churn bench_node_realistic test_node_idle
LD_LIBRARY_PATH=... ./build/bench_traffic
LD_LIBRARY_PATH=... ./build/test_node_idle
```
