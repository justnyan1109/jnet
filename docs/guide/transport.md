# Транспорт

jnet не привязан к TCP на уровне узла. Прямые линки создаются через
`jnet_transport_ops`.

## Встроенные транспорты

```text
tcp  — дефолт
udp  — reliable message-транспорт с фрагментацией и ACK
quic — QUIC v1 через ngtcp2 (если собран)
tls  — TLS 1.3 outer transport через OpenSSL (если собран)
```

Выбор:

```lua
return {
  transport = "tls", -- tcp | udp | quic | tls
}
```

или:

```sh
jnet stack --transport tls
```

## TLS outer transport

TLS-провайдер (`JNET_TLS=AUTO` по умолчанию) собирается, когда доступен
OpenSSL с `libssl`. Это отдельный модуль `src/transport/transport_tls.c`;
существующий TCP-транспорт остаётся по умолчанию и не меняется.

Что делает провайдер:

- поднимает настоящий TLS 1.3 поверх TCP (OpenSSL), поэтому пассивный DPI
  видит обычный TLS ClientHello/ServerHello и зашифрованные application data
  вместо сигнатуры `JN` и PQ handshake в открытом виде;
- переносит кадры `jnet_link` внутри TLS; link handshake по-прежнему
  выполняется поверх TLS и аутентифицирует peer по PQ-ключам end-to-end;
- на клиенте отправляет настраиваемый SNI и ALPN, по умолчанию
  `www.cloudflare.com` и `h2,http/1.1`;
- на сервере после TLS handshake отличает jnet-клиент (первый байт `JN`)
  от обычного HTTP-клиента; для второго отдаёт заглушку и закрывает
  соединение, не создавая jnet-линк (HTTP/1.1 200 для negotiated
  `http/1.1`, пустые SETTINGS + GOAWAY для negotiated `h2`);
- переподключается после разрыва исходящего линка и поддерживает keepalive,
  idle/handshake timeout, rekey и несколько одновременных входящих линков.

Настройка через окружение (читается при создании listener/подключения):

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `JNET_TLS_SNI` | `www.cloudflare.com` | SNI в ClientHello и CN эфемерного сертификата |
| `JNET_TLS_ALPN` | `h2,http/1.1` | список ALPN через запятую |
| `JNET_TLS_CERT` | нет | путь к PEM-сертификату сервера |
| `JNET_TLS_KEY` | нет | путь к PEM-ключу сервера |
| `JNET_TLS_FALLBACK` | `1` | отдавать HTTP-заглушку не-jnet TLS-клиентам (`0` — закрывать) |

Если `JNET_TLS_CERT`/`JNET_TLS_KEY` не заданы, listener генерирует
эфемерный самоподписанный ECDSA P-256 сертификат. Для защиты от active
probing имеет смысл указать настоящий сертификат/ключ для домена из SNI и
держать на том же порту обычный сайт-заглушку.

```c
jnet_transport_has_tls();   /* 1, если TLS-провайдер собран */
jnet_transport_tls();       /* ops или NULL */
```

Ограничения:

- TLS защищает только TCP-линки этого провайдера; UDP-транспорт, LAN
  discovery (`JNETDISC`) и QUIC-провайдер он не маскирует;
- X.509-сертификат peer'а не проверяется: аутентификация делается jnet link
  handshake внутри TLS (как и в QUIC-адаптере);
- link handshake выполняется внутри TLS, поэтому handshake тяжелее, чем у
  голого TCP, на один TLS handshake;
- провайдер не заменяет прикладной HTTPS-сервер: заглушка отвечает только
  на первый HTTP-запрос после TLS и закрывает соединение.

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
