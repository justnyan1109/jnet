# Производительность и оптимизация

Документ фиксирует методику измерений, бюджеты и известные hotspots. Цель —
не оптимизировать вслепую, а держать измеримые границы для транспорта,
маршрутизации и памяти.

## Бюджеты

| Метрика | Бюджет | Где проверяется |
|---|---|---|
| idle-трафик двух стабильных нод | 5–10 КБ/мин | `test_node_idle`, ручной soak |
| stream при 1–5% потерь | без зависаний, разумный throughput | `stream_loss`, `stream_ooo` |
| RTT 100–300 мс | stream не деградирует до таймаутов | `stream_loss` |
| маршрутизация | 100 / 500 / 1000 / 8000 узлов | `sim_*`, `bench_ironwood_scale` |
| память route state | линейная, без утечек | `bench_route_memory` |
| `node.c` | < 60 КБ | `wc -c src/node/node.c` |
| UDP burst | без потерь и counter gap | `node_udp`, `node_udp_loss` |

## Бенчмарки

Собрать:

```sh
cmake -S . -B build-rel -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DJNET_BUILD_ALL_TESTS=ON
cmake --build build-rel -j4 --target \
  bench_ironwood_scale bench_ironwood_churn \
  bench_node_realistic bench_route_memory
```

Запуск:

```sh
./build-rel/bench_ironwood_scale
./build-rel/bench_ironwood_churn
./build-rel/bench_node_realistic
./build-rel/bench_route_memory
```

Тесты с метриками:

```sh
ctest --test-dir build-rel -R 'sim_|stream_|node_idle|node_udp' \
  --output-on-failure -V
```

## Встроенный profiler

`JNET_PROFILE=1` включает счётчики по слоям: tick, route send, E2E,
fragmentation, session/link encrypt/decrypt, netstack, TUN, reactor, loop.

```sh
JNET_PROFILE=1 ./build-rel/jnet-stack ...
```

`jnet_profile_dump()` печатает таблицу вызовов, байт и наносекунд. Профайлер
выключен по умолчанию и не должен использоваться в production-замерах
throughput.

## Внешний профайлинг

```sh
cmake -S . -B build-prof -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build-prof -j4 --target jnet-daemon

perf record -g ./build-prof/jnet-daemon --config /tmp/jnet.json
perf report
```

Для Windows: ETW/WPA или Visual Studio profiler. Для аллокаций — ASan или
`heaptrack`/`valgrind --tool=massif`.

## Baseline 0.2.9

Замеры на WSL2, Release, без CPU pinning. Это ориентир для сравнения, а не
абсолютный SLA.

| Сценарий | Результат |
|---|---|
| Ironwood 500 узлов | setup 13 мс, run 355 мс, lookup 100/100, avg 188 мс, max 390 мс |
| Route memory 1000 узлов | live 43.6 МБ, peak 43.7 МБ, ~44.7 КБ/узел peak |
| Ironwood churn 3000 узлов, 20 циклов | lookup 20/20, send 20/20, parent_changes 17 414 |
| Realistic node bench | 26/30 sends, 41.4 с (включая timeout/retry сценарии) |

`bench_node_realistic` намеренно гоняет разрезы и восстановление; отдельные
timeout/no-route — часть сценария, а не обязательно регрессия. Для сравнения
фиксируйте одну и ту же машину и сборку.

## Известные hotspots

- `jnet_node_tick` и route tick на большом числе узлов;
- Ironwood lookup и Bloom-фильтры;
- AEAD session/link encrypt/decrypt;
- stream retransmit/SACK при потерях;
- UDP reassembly и SACK bitmap;
- TUN/netstack path для L3-трафика;
- JSON/API при частом polling.

## Что уже оптимизировано

- `node_e2e_flush` компактит ring одним проходом, а не сдвигом на каждом
  удалении;
- stream SACK/out-of-order и pacing;
- UDP window in flight + SACK вместо одного сообщения на RTT;
- bounded key cache и candidate table;
- `jnet_node_poll()` без лишнего reactor wakeup;
- map events с шагом 500 мс вместо постоянного polling;
- release hardening не меняет алгоритмы.

## Правила оптимизации

1. Сначала измерить и записать baseline.
2. Менять одну вещь за раз.
3. Сохранять поведение и проходить `ctest` 3 раза на Linux/Windows.
4. Не ухудшать idle-трафик и память ради microbenchmark.
5. Для сетевых изменений добавлять regression-тест.
6. Не оптимизировать crypto вручную: только проверенные провайдеры.
7. Проверять на release-сборке, не только Debug.

## Что пока не оптимизируем

- UDP congestion control/pacing — UDP остаётся для control/small-link;
- полный ICE — отдельный этап;
- zero-copy TUN — требует платформенного профиля;
- многопоточный node — модель «один узел — один event loop».
