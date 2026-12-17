# C API

jnet — библиотека, а не готовая программа. Приложение само создаёт reactor,
идентичность и узел, а затем вызывает `jnet_node_tick()` из своего цикла.

## Минимальная схема

```c
#include <jnet/jnet.h>

jnet_crypto_init();
jnet_net_init();

jnet_identity id;
jnet_identity_config idcfg = jnet_identity_config_default();
jnet_identity_generate(&id, &idcfg); /* или загрузить из файла */

jnet_reactor_config rc = jnet_reactor_config_default();
jnet_reactor *reactor = NULL;
jnet_reactor_create(&rc, &reactor);

jnet_node_config cfg = jnet_node_config_default(&id);
cfg.reactor = reactor;

jnet_node *node = NULL;
jnet_node_create(&cfg, &node);

/* основной цикл */
for (;;) {
    jnet_node_poll(node, now_ms(), 8);
}
```

`jnet_node_poll()` делает tick узла и несколько неблокирующих итераций
reactor. Если цикл уже есть, можно вызывать `jnet_node_tick()` и
`jnet_reactor_run_once()` вручную.

В реальном приложении `now_ms()` — это ваши монотонные миллисекунды.
Callbacks вызываются синхронно. Ответ из callback можно отправлять сразу:
`jnet_node_send()` и `jnet_node_send_channel()` поставят payload в очередь и
отправят его на ближайшем tick. Нельзя повторно входить только в
`jnet_node_tick()`/`jnet_node_poll()`.

## Фасад приложения

Если не нужен ручной контроль над reactor'ом, используйте `jnet_app`. Он
создаёт reactor, узел, listener и bootstrap-линки, а приложению оставляет
только свой state и callbacks:

```c
jnet_app_config cfg = jnet_app_config_default(&identity);
cfg.listen = 1;
cfg.on_channel_message = on_channel;
cfg.map_flags = JNET_MAP_FLAG_FEDERATION;
cfg.ctx = app;

jnet_app *app = NULL;
jnet_app_create(&cfg, &app);

/* основной цикл */
jnet_app_poll(app, now_ms(), 8);

jnet_app_destroy(app);
```

Кроме обычных каналов есть явный путь и поток:

```c
jnet_node_id path[2] = { relay_id, destination_id };
jnet_app_send_path(app, path, 2, APP_CHANNEL, data, len);

jnet_node_stream *stream = NULL;
jnet_app_stream_open(app, &peer, &stream);
```

`jnet_app_node()` возвращает внутренний `jnet_node *` для статистики,
сессий и остальных продвинутых сценариев.

## Отправка сообщения

```c
jnet_node_send_channel(node, &peer_id, 1, data, len);
```

Приём:

```c
static void on_channel(void *ctx, const jnet_node_id *src,
                       jnet_channel channel,
                       const uint8_t *data, size_t len)
{
    /* обработать data */
}

cfg.on_channel_message = on_channel;
cfg.ctx = app;
```

Если данных нет:

```c
jnet_node_send_channel(...) == JNET_ERR_NO_ROUTE
```

Это значит «маршрут ещё неизвестен, повторите позже».

Проверить заранее:

```c
if (jnet_node_has_route(node, &peer_id)) {
    /* можно отправлять */
}
```

## Надёжная доставка сообщения

```c
uint64_t msg_id;
jnet_node_send_channel_tracked(
    node, &peer_id, 1, data, len,
    &msg_id, on_delivery, app);
```

`on_delivery` получит:

- `JNET_OK` — получатель подтвердил доставку;
- `JNET_ERR_TIMEOUT` — подтверждение не пришло за 5 секунд.

Подтверждение отправляется отдельным служебным сообщением.

Несколько коротких сообщений можно отправить одним frame:

```c
jnet_channel_msg msgs[8];
/* msgs[i].channel, msgs[i].data, msgs[i].len */
jnet_node_send_channel_batch(node, &peer_id, msgs, 8);
```

Получатель по-прежнему получает отдельный `on_channel_message` на каждое
сообщение. Это сильно снижает overhead route/link заголовков для маленьких
payload'ов.

## Поток

```c
jnet_node_stream *stream = NULL;
jnet_node_stream_open(node, &peer_id, &stream);
```

На принимающей стороне:

```c
static void on_stream_open(void *ctx, const jnet_node_id *peer,
                           jnet_node_stream *stream)
{
    jnet_node_stream_accept(stream);
}

cfg.on_stream_open = on_stream_open;
```

Отправка и приём:

```c
size_t sent = 0;
jnet_node_stream_send(stream, data, len, &sent);

uint8_t buf[8192];
size_t got = 0;
jnet_node_stream_recv(stream, buf, sizeof(buf), &got);
```

Состояния:

- `SYN_SENT` — открывается;
- `OPEN` — можно работать;
- `CLOSING` — закрывается;
- `CLOSED` — закрыт;
- `RESET` — сброшен.

Диагностика потока:

```c
jnet_node_stream_stats stats = jnet_node_stream_get_stats(stream);
```

Доступны `cwnd`, `ssthresh`, `rwnd`, `srtt_ms`, `rto_ms`, число
retransmit/SACK и размер очереди out-of-order.

Поток нужно освободить:

```c
jnet_node_stream_free(stream);
```

## Явный маршрут

```c
jnet_node_id path[2] = { relay_id, destination_id };
jnet_node_send_path(node, path, 2, 7, data, len);
```

С гарантией доставки:

```c
uint64_t msg_id;
jnet_node_send_path_tracked(
    node, path, 2, 7, data, len,
    &msg_id, on_delivery, app);
```

Промежуточные узлы пересылают данные дальше по списку. Финальный узел
получает сообщение с исходным отправителем в `src`.

## Карта

```c
jnet_map_entry map[64];
size_t n = jnet_node_map_snapshot(node, map, 64);

for (size_t i = 0; i < n; ++i) {
    /* map[i].id, map[i].coords, map[i].latency_ms, map[i].flags */
}
```

События:

```c
cfg.on_map_event = on_map_event;
```

События: `ADDED`, `REMOVED`, `COORDS_CHANGED`, `PARENT_CHANGED`,
`UPDATED`.

## Роли узлов

Локально можно пометить узел:

```c
jnet_node_set_map_flags(node, &id,
    JNET_MAP_FLAG_FEDERATION | JNET_MAP_FLAG_RELAY);
```

Это метаданные приложения. jnet не проверяет их по сети.

## Транспорт

Прямые линки идут через `jnet_transport_ops`. Сейчас реализован TCP-адаптер:

```c
const jnet_transport_ops *ops = jnet_transport_tcp();
jnet_transport_conn *conn = NULL;

jnet_transport_connect(ops, &config, &conn);
jnet_transport_send(conn, data, len);
```

`jnet_transport_default()` возвращает TCP. Исходящий handle после разрыва
остаётся живым и переподключается; входящий закрывается вместе с соединением.
`jnet_transport_is_reconnecting()` различает эти случаи.

`jnet_node_stun()` discover'ит внешний адрес **самого UDP-listener'а** узла,
а не отдельного временного сокета. Это важно для будущего hole punching и для
ручного проброса порта.

Если у узла уже есть UDP-listener, новые исходящие UDP-линки используют его
сокет (`jnet_transport_listener_connect`), поэтому STUN-mapping и прямой линк
сохраняют один и тот же внешний порт.

Найденный адрес можно передать соседу через overlay:

```c
jnet_node_send_candidate(node, &peer, external_ip, external_port);
jnet_node_punch_peer(node, &peer, peer_ip, peer_port);
```

Для нескольких адресов есть `jnet_node_send_candidate_ex()` с типом
(`HOST`/`SRFLX`/`RELAY`) и priority: меньшее значение лучше. `auto_punch`
держит лучший кандидат на соседа.

Обе стороны вызывают `jnet_node_punch_peer()` со своим кандидатом соседа.
Каждая отправляет punch-probe с listener-сокета; узел с меньшим `node_id`
дополнительно открывает исходящий линк. Это рабочий manual hole-punch flow.
Parallel direct probing и relay fallback уже есть; полного ICE пока нет.

Состояние NAT на peer можно спросить для UI:

```c
jnet_node_nat_state state = jnet_node_nat_peer_state(node, &peer);
/* JNET_NAT_IDLE / CHECKING / CONNECTED / RELAY / FAILED */

jnet_node_candidate_info pairs[16];
size_t n = jnet_node_candidate_list(node, pairs, 16);
/* pairs[i].state: WAITING / CHECKING / FAILED / SUCCEEDED */
```

`jnet_transport_udp()` — message-oriented UDP-адаптер: шифрует кадры через
`jnet_link`, режет их на датаграммы, собирает обратно, подтверждает и
retransmit'ит потерянные сообщения. Держит окно сообщений в полёте, ACK
несёт SACK bitmap. Порядок сообщений сохраняется. UDP подходит для
control/small-link трафика; большие потоки лучше пускать через TCP/QUIC.

Счётчики транспорта:

```c
jnet_transport_stats stats;
jnet_transport_get_stats(conn, &stats);
```

Для TCP счётчики нулевые, для UDP — датаграммы, retransmit, дубли и dropped.

Встроенный QUIC-провайдер доступен через:

```c
const jnet_transport_ops *ops = jnet_transport_quic();
int built = jnet_transport_has_quic();
```

Он собирается автоматически при наличии ngtcp2 и OpenSSL 3.5+
(`JNET_QUIC=AUTO`). Внешний провайдер того же kind регистрируется при старте:

```c
jnet_transport_register(my_quic_ops);
```

и имеет приоритет над встроенным. TCP и UDP переопределить нельзя.

TLS 1.3 outer transport доступен отдельным провайдером:

```c
const jnet_transport_ops *ops = jnet_transport_tls();
int built = jnet_transport_has_tls();
```

Он собирается при наличии OpenSSL с `libssl` (`JNET_TLS=AUTO`) и несёт
кадры `jnet_link` внутри TLS 1.3; снаружи трафик выглядит как обычный TLS.
SNI, ALPN и сертификат задаются переменными `JNET_TLS_SNI`,
`JNET_TLS_ALPN`, `JNET_TLS_CERT`, `JNET_TLS_KEY`, `JNET_TLS_FALLBACK`
(подробнее — [transport.md](transport.md)).

## Custom transports

Если приложение само владеет сокетами или шифрованием, расшифрованные
payload'ы можно подать в узел напрямую:

```c
jnet_node_channel_input(node, &src, channel, data, len);
jnet_node_app_input(node, &src, data, len);
jnet_node_route_input(node, link_id, data, len);
```

Это экспериментальные ingress-функции для embedded-адаптеров, тестов и
fuzzing. `route_input` подаёт именно route-кадр, а не ciphertext линка.

## Лимиты

Мягкие лимиты выключены по умолчанию (`0`):

```c
cfg.rate_limit_candidate_pps = 20;
cfg.rate_limit_key_pps = 20;
cfg.rate_limit_lookup_pps = 50;
cfg.rate_limit_announce_pps = 100;
```

Счётчики:

```c
jnet_node_rate_stats rs = jnet_node_get_rate_stats(node);
/* candidates/keys/lookups/announces: seen и dropped */
```

## Ошибки

Все ошибки — отрицательные числа:

- `JNET_ERR_INVALID` — неверные аргументы;
- `JNET_ERR_NOMEM` — нет памяти;
- `JNET_ERR_FULL` — очередь заполнена;
- `JNET_ERR_AGAIN` — повторите позже;
- `JNET_ERR_TIMEOUT` — истекло время;
- `JNET_ERR_NO_ROUTE` — маршрут неизвестен;
- `JNET_ERR_LIMIT` — превышен размер.

Проверяйте `jnet_status_str()` для человекочитаемого текста.

## Приложение-мессенджер

Минимальный набор для мессенджера — это channel-датаграммы поверх E2E
сессий, карта сети и route readiness:

```c
/* 1. Отправить сообщение: сессия откроется автоматически. */
jnet_app_send_tracked(app, &peer, APP_CHANNEL_MESSAGE,
                      data, len, &msg_id, on_delivery, app);

/* 2. Ответить из on_channel_message можно сразу. */
static void on_channel(void *ctx, const jnet_node_id *src,
                       jnet_channel channel,
                       const uint8_t *data, size_t len)
{
    jnet_app_send(app, src, APP_CHANNEL_REPLY, reply, reply_len);
}

/* 3. Карта и роли для UI. */
jnet_map_entry map[64];
size_t n = jnet_app_map_snapshot(app, map, 64);

/* 4. Проверка готовности маршрута. */
if (jnet_app_has_route(app, &peer)) { /* можно отправлять */ }
```

Рекомендации:

- включённые E2E-сессии (по умолчанию) дают шифрование и доставку через
  несколько hop'ов; каналы приложения не должны сами шифровать payload;
- для сообщений с подтверждением используйте
  `jnet_node_send_channel_tracked()`: callback получит `JNET_OK` или
  `JNET_ERR_TIMEOUT`;
- большие вложения передавайте через `jnet_node_stream_*`, а не дробите
  вручную;
- `jnet_node_poll()` удобен для клиента, `jnet_node_tick()` — когда reactor
  уже встроен в чужой цикл.

Полный рабочий пример двух узлов: `tests/test_node_app.c`. Он проверяет
сессии, ответ из callback, tracked receipt, карту и маршрут.

## Что важно помнить

- один узел — один event loop;
- callbacks синхронные;
- нельзя вызывать `jnet_node_tick()`/`jnet_node_poll()` из callback;
- ответ из callback ставится в очередь и уходит на следующем tick;
- `jnet_node_destroy()` освобождает узлы, сессии и потоки;
- приложение владеет reactor, identity и сетевым backend'ом.
