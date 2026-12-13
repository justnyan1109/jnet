# Приложение поверх jnet

jnet не является мессенджером, но даёт приложению всё, что нужно для него:
адресацию по `node_id`, сквозные сессии, каналы, потоки, явные пути, карту
сети и маршрутную готовность. Этот документ показывает, как собрать из этого
транспорт мессенджера.

## Слои

```text
приложение (контакты, диалоги, история)
    │  свой конверт: message_id, тип, TTL, подпись
    ▼
jnet_app        каналы / потоки / пути, карта, poll
    │
jnet_node       сессии, маршрутизация, линки, ключи
    │
TCP / UDP / QUIC
```

jnet не хранит контакты, диалоги и офлайн-сообщения. Это состояние
приложения. jnet отвечает за адресацию, доставку и шифрование канала.

## Идентичность и адрес

`node_id` — это и есть адрес узла в сети. Для мессенджера удобно хранить
`node_id` контакта рядом с его публичными ключами:

```c
jnet_node_id contact_id;
uint8_t sig_pk[JNET_SIG_MAX_PUBLIC_KEY];
size_t sig_pk_len = sizeof(sig_pk);

jnet_node_key_lookup(jnet_app_node(app), &contact_id,
                     sig_pk, &sig_pk_len, NULL, NULL);
```

`jnet_node_key_lookup()` возвращает ключи из key-каталога, которые узел уже
получил по gossip. Ключи не являются заменой проверки личности: приложение
само решает, доверять ли контакту.

## Запуск

```c
jnet_app_config cfg = jnet_app_config_default(&identity);
cfg.listen = 1;
cfg.on_channel_message = on_channel;
cfg.on_peer = on_peer;
cfg.on_map_event = on_map_event;
cfg.map_flags = JNET_MAP_FLAG_CLIENT;
cfg.ctx = app;

jnet_app *app = NULL;
jnet_app_create(&cfg, &app);
```

Bootstrap-пиры задаются в `cfg.peers` или добавляются позже через
`jnet_app_node()` и `jnet_node_connect()`.

## Сообщение

Приложение определяет свой конверт. Минимально достаточно:

```text
version u8 | type u8 | message_id u64 | created_ms u64 | payload
```

Отправка:

```c
uint64_t message_id;
jnet_app_send_tracked(app, &contact_id, APP_CHANNEL_MESSAGE,
                      envelope, envelope_len, &message_id,
                      on_delivery, app);
```

`on_delivery` получит `JNET_OK` или `JNET_ERR_TIMEOUT`. Таймаут означает, что
получатель не подтвердил приём; приложение решает, повторять ли отправку.
Окно можно настроить под WAN:

```c
cfg.delivery_timeout_ms = 15000;
```

Приём:

```c
static void on_channel(void *ctx, const jnet_node_id *src,
                       jnet_channel channel,
                       const uint8_t *data, size_t len)
{
    if (channel != APP_CHANNEL_MESSAGE) {
        return;
    }
    /* разобрать конверт, сохранить сообщение, показать в UI */
}
```

Ответ можно отправлять прямо из callback: `jnet_app_send()` поставит его в
очередь, и он уйдёт на ближайшем `jnet_app_poll()`.

Короткие сообщения лучше отправлять batch'ем, иначе route/link headers
доминируют в трафике:

```c
jnet_channel_msg msgs[8];
jnet_app_send_batch(app, &contact_id, msgs, 8);
```

## Сессии

Каналы идут поверх E2E-сессий. Сессия открывается автоматически при первой
отправке. Если нужен явный контроль:

```c
jnet_node_session_open(jnet_app_node(app), &contact_id);
int up = jnet_node_session_is_established(jnet_app_node(app), &contact_id);
```

Пока сессия не установлена, `jnet_app_send()` может вернуть
`JNET_ERR_NO_ROUTE` или поставить сообщение в очередь. Для мессенджера
удобно показывать статус «connecting» и повторять отправку.

## Вложения

Для файлов и больших payload'ов используйте поток:

```c
jnet_node_stream *stream = NULL;
jnet_app_stream_open(app, &contact_id, &stream);

size_t sent = 0;
jnet_node_stream_send(stream, data, len, &sent);
```

На принимающей стороне нужен `cfg.on_stream_open`; после `accept()` данные
читаются через `jnet_node_stream_recv()`. Поток имеет окно, SACK,
retransmit и idle timeout.

## Явный путь

Для onion/source route:

```c
jnet_node_id path[3] = { relay1, relay2, recipient };
jnet_app_send_path(app, path, 3, APP_CHANNEL_CELL, cell, cell_len);
```

Важно: `send_path()` передаёт payload как есть, без E2E-сессии. Слои
шифрования и аутентификацию onion-ячейки делает приложение.

## Карта и маршрут

```c
jnet_map_entry map[128];
size_t n = jnet_app_map_snapshot(app, map, 128);

if (jnet_app_has_route(app, &contact_id)) {
    /* можно отправлять без ожидания lookup */
}
```

Флаги (`JNET_MAP_FLAG_CLIENT`, `FEDERATION`, `RELAY`, `STORAGE`, `BEACON`) —
локальная аннотация приложения. jnet не проверяет их по сети. Если роли
приходят из подписанного descriptor'а, приложение сначала проверяет
подпись, затем вызывает `jnet_node_set_map_flags()`.

## Цикл

```c
for (;;) {
    jnet_app_poll(app, now_ms(), 8);
    /* свой таймер: retry, TTL, UI */
}
```

`jnet_app_poll()` делает tick узла и несколько неблокирующих итераций
reactor. Если reactor уже встроен в чужой цикл, используйте
`jnet_app_node()` и `jnet_node_tick()` напрямую.

## Чего jnet не делает

- не хранит контакты и историю;
- не делает store-and-forward и blind storage;
- не выбирает onion-маршруты;
- не проверяет PoW и federation descriptors;
- не гарантирует доставку после `JNET_ERR_TIMEOUT`.

Эти задачи остаются в приложении. jnet даёт транспорт, адресацию, карту и
криптографические примитивы.

## Референс

Рабочий пример двух приложений: `tests/test_node_app.c`. Он проверяет
сессии, каналы, ответ из callback, tracked receipt, карту, route readiness и
one-hop path.
