# Аудит тестов — 2026-12-14

Цель — убрать дубли, найти устаревшее и закрыть дыры после аудита
безопасности и оптимизаций.

## Инвентарь

```text
всего CTest-тестов: 70
fast (без slow):    55
slow:               sim_star, sim_50, sim_random, sim_ironwood,
                    sim_lookup_scale, sim_coords, node_idle,
                    node_path, node_cover, node_multihop,
                    node_multihop_full, tcp_parity
RUN_SERIAL:         node, node_app, node_stream, node_udp,
                    node_udp_loss, node_route_limit, node_punch,
                    node_auto_punch, node_relay, node_path, node_cover,
                    node_multihop, node_multihop_full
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
- `test_json` — strict endpoint ports.

Осталось добавить:

1. `test_api_security`: CORS allowlist и constant-time token на живом API
   (сейчас проверено вручную curl).
2. `test_app_config`: `disable_route_ack` и `delivery_timeout_ms`
   пробрасываются в `jnet_node_get_settings`.
3. `test_session_resync`: gap > 1024 отклоняется, gap <= 1024
   восстанавливается.
4. Fuzz ACK: отдельная цель для `udp_handle_ack`/HMAC tag.
5. Windows DACL: проверить, что чужой SID не имеет доступа (нужен Windows
   API-тест, не только сохранение identity).
6. `jnet_app_send_batch` oversize/NO_ROUTE поведение.

## Флейки и сериализация

- `node_route_limit` уже исправлен: ждёт peer в `list_peers`.
- `node_udp` исторически флейкал; после link counter fix и SACK — 10/10.
- Многие node-тесты `RUN_SERIAL` без явной причины. Кандидаты на
  параллельный запуск (ephemeral ports): `node_punch`, `node_auto_punch`,
  `node_relay`, `node_nat_limit`, `node_key_limit`, `node_batch`.
  Оставить serial для timing-тестов (`node_idle`, `node_udp`,
  `node_route_limit`, `node_stream`).
- `node_idle` — 31 с, важен для бюджета трафика; оставить в slow.

## Рекомендации

1. Добавить `test_api_security` и `test_app_config`.
2. Ввести CTest-helper в CMake, чтобы убрать 10–15 строк boilerplate на тест.
3. Параллелить безопасные node-тесты, оставить serial только для timing.
4. Добавить fuzz ACK tag.
5. Пересчитывать test counts в docs при изменении набора.
