# Транспорт

jnet не привязан к TCP на уровне узла. Прямые линки создаются через
`jnet_transport_ops`.

## Встроенные транспорты

```text
tcp  — дефолт
udp  — reliable message-транспорт с фрагментацией и ACK
quic — QUIC v1 через ngtcp2 (если собран)
```

Выбор:

```lua
return {
  transport = "quic", -- tcp | udp | quic
}
```

или:

```sh
jnet stack --transport quic
```

## Сборка QUIC

QUIC-провайдер включён автоматически, если найдены `libngtcp2` и
`libngtcp2_crypto_ossl` (pkg-config) и OpenSSL 3.5+:

```sh
cmake -S . -B build -DJNET_QUIC=ON
```

`JNET_QUIC` принимает `AUTO` (по умолчанию), `ON` и `OFF`.

```c
jnet_transport_has_quic();   /* 1, если провайдер собран */
jnet_transport_quic();       /* ops или NULL */
```

Внешний провайдер, зарегистрированный через `jnet_transport_register()`,
по-прежнему имеет приоритет над встроенным QUIC.

На Linux нужны `libngtcp2-dev` и `libngtcp2-crypto-ossl-dev`; на Windows —
пакет `mingw-w64-x86_64-ngtcp2`. На macOS QUIC пока не валидирован: CMake
оставляет его выключенным (`JNET_QUIC=AUTO`), а `JNET_QUIC=ON` завершается
ошибкой.

## QUIC

QUIC-адаптер:

- использует TLS 1.3 и ALPN `jnet1`;
- держит один двунаправленный stream на соединение;
- упаковывает сообщения в 4-байтовый length-prefix;
- полагается на congestion control, retransmit и ordering самого QUIC;
- выполняет jnet link handshake поверх QUIC, поэтому peer authentication
  остаётся end-to-end;
- переподключается после разрыва исходящего линка.

TLS-сертификат listener’а генерируется эфемерно; доверие к узлу
устанавливается jnet link handshake, а не X.509.

## Интерфейс

Основные типы:

```c
const jnet_transport_ops *ops = jnet_transport_tcp();
jnet_transport_listener *listener = NULL;
jnet_transport_conn *conn = NULL;
```

`jnet_transport_ops` описывает:

- `listen`/`listener_destroy`;
- `connect`/`conn_destroy`;
- `send`/`keepalive`;
- peer id, epoch и публичные ключи;
- reconnect-поведение;
- listener STUN/connect/punch;
- счётчики.

Исходящий handle после разрыва остаётся живым и переподключается. Входящий
handle закрывается вместе с соединением.

## Внешний провайдер

Приложение может зарегистрировать свой транспорт:

```c
jnet_transport_register(my_quic_ops);
```

После регистрации:

```c
jnet_transport_ops_for(JNET_TRANSPORT_QUIC) == my_quic_ops
```

Требования:

- `abi_version == JNET_TRANSPORT_ABI_VERSION`;
- уникальные `name` и `kind`;
- TCP/UDP переопределить нельзя;
- регистрация выполняется до создания узлов.

Так можно подключать альтернативный QUIC или другой транспорт отдельной
библиотекой. Встроенный QUIC использует тот же интерфейс и не требует
изменений в ядре.

## UDP

UDP-адаптер:

- режет сообщения на датаграммы;
- собирает их обратно;
- держит в полёте окно сообщений;
- подтверждает и retransmit’ит, ACK агрегируется и несёт SACK bitmap и
  8-байтовый HMAC-тег link-ключа;
- подавляет дубли;
- сохраняет порядок;
- не делает congestion control/pacing: окно фиксировано, поэтому большие
  потоки лучше пускать через TCP или QUIC;
- использует listener-сокет для исходящих линков, если listener уже создан.

## Метрики

```text
GET /v1/transport
GET /v1/peers
GET /v1/candidates
GET /metrics
```

`/metrics` содержит:

- `jnet_transport_*`;
- `jnet_nat_*`;
- `jnet_peer_*`.

## STUN и punch

```c
jnet_node_stun(node, server, port, timeout, ip, cap, &mapped_port);
jnet_node_send_candidate(node, &peer, ip, port);
jnet_node_punch_peer(node, &peer, peer_ip, peer_port);
```

STUN даёт внешний адрес listener’а, candidate signaling передаёт его соседу,
punch открывает mapping. Полноценного ICE пока нет.
