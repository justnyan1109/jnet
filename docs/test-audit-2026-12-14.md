# Аудит тестов — 2026-12-14

Цель — убрать дубли, найти устаревшее и закрыть дыры после аудита
безопасности и оптимизаций.

## Инвентарь

```text
всего CTest-тестов: 80
fast (без slow):    67
slow:               sim_star, sim_50, sim_random, sim_ironwood,
                    sim_lookup_scale, sim_coords, node_idle,
                    node_path, node_cover, node_multihop,
                    node_multihop_full, tcp_parity
RUN_SERIAL:         node, node_app, node_stream, node_udp,
                    node_udp_loss, node_route_limit, node_path,
                    node_cover, node_multihop, node_multihop_full
```

## Что выглядит дублем, но им не является

- `node_multihop` / `node_multihop_full` — один бинарник, разные backend'ы
  (`JNET_BACKEND_FULL`); оставить.
- `node_udp` / `node_udp_loss` — один бинарник, второй включает 1% потерь;
  оставить.
- `sync`/`node`/`node_app` — разные слои: raw node, app facade, batch.
  Пересечение по channel callback'ам намеренное.
- `node_punch` / `node_auto_punch` — manual vs auto signaling; разные пути.

## Устаревшее / требует обновления

Явно устаревших тестов не найдено: всё компилируется и использует текущий
API. Устарели не тесты, а **счётчики в документации** — обновлены в
roadmap/performance.

## Дыры в покрытии

Добавлено в этом цикле:

- `node_batch` — batch parsing, truncated/nested/too-many items;
- `node_nat_limit`, `node_key_limit`, `node_route_limit` — rate limits;
- `node_udp_loss` — 1% потерь;
- `test_link` — UDP ACK HMAC tag (verify и tamper);
- `test_wire` — huge TLV length overflow;
- `test_json` — strict endpoint ports;
- `test_api_security` — CORS allowlist, 401 без токена, loopback origin;
- `test_app_config` — `disable_route_ack`/`delivery_timeout_ms` и
  валидация `jnet_app_send_batch`;
- `test_session_resync` — gap 200/1024 восстанавливается, 1200
  отклоняется;
- `test_node_nat_pairs` — direct pair FAILED, relay только после этого,
  состояния и метрики пар;
- `test_cli_parse` — пустая строка, знак, хвостовой мусор, overflow и
  границы диапазонов;
- `test_identity_file` (Windows) — DACL защищён и содержит ровно один ACE
  текущего пользователя;
- `test_node_nat_parse` — truncated/overlong/mismatched candidate payloads,
  port 0, неизвестная версия и один валидный кандидат;
- `test_attach` — JATTACH в обе стороны, signed grant, отказ по подписи/
  возрасту/отсутствию grant, bulk через окно;
- `test_attach_bridge` — ESP→peer→jnet stream→echo и обратное направление
  через настоящие jnet-стримы;
- `test_exit` — JEXIT header с target/grant, roundtrip и malformed;
- `test_attach_socket` — JATTACH ↔ реальный loopback TCP echo, dial и
  двусторонняя передача;
- `fuzz_ack` — ACK-поля, SACK-битмап и cumulative/out-of-order bookkeeping;
  HMAC-проверка отдельно покрыта `test_link`.

Осталось: длинный 24h-прогон fuzzers в CI.

## Флейки и сериализация

- `node_route_limit`: проверка `info.id.bytes[0] != 0` заменена на
  `!jnet_node_id_is_zero()`; первый байт id законно может быть нулевым
  (нашлось на ASan-прогоне).
- `node_udp` исторически флейкал; после link counter fix и SACK — 10/10.
- `node_punch`, `node_auto_punch`, `node_relay`, `node_nat_pairs` переведены
  в параллельный запуск (ephemeral ports и отдельные процессы);
  `-j8` × 3 прогона — 63/63.
- Serial оставлен для timing/rate-тестов: `node_idle`, `node_udp`,
  `node_route_limit`, `node_stream`.
- `node_idle` — 31 с, важен для бюджета трафика; оставить в slow.

## Рекомендации

1. Параллелить безопасные node-тесты, оставить serial только для timing.
2. Пересчитывать test counts в docs при изменении набора.
