# Транспорт

jnet не привязан к TCP на уровне узла. Прямые линки создаются через
`jnet_transport_ops`.

## Встроенные транспорты

```text
tcp  — дефолт
udp  — reliable message-транспорт с фрагментацией и ACK
```

Выбор:

```json
{
  "transport": "udp"
}
```

или:

```sh
jnet stack --transport udp
```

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

Так QUIC можно подключать отдельной библиотекой, не добавляя зависимость в
дефолтную сборку jnet.

## UDP

UDP-адаптер:

- режет сообщения на датаграммы;
- собирает их обратно;
- подтверждает и retransmit’ит;
- подавляет дубли;
- сохраняет порядок;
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
