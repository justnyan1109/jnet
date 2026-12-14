# NAT и прямые линки

jnet строит прямые линки между узлами. Он не заменяет NAT и не обходит его
автоматически.

## TCP

Исходящее TCP-соединение работает через обычный NAT: узел подключается к
доступному `host:port` соседа.

Входящие соединения требуют:

- публичного адреса или проброса порта;
- разрешения в firewall;
- чтобы `listen` был задан в конфиге.

После установки соединения NAT-таблица поддерживается keepalive линка.

## UDP

UDP-транспорт (`"transport": "udp"`) работает как reliable message-транспорт
поверх UDP:

- исходящий узел создаёт NAT-mapping и шлёт HELLO;
- входящий узел должен быть доступен по `host:port`;
- heartbeat и retransmit поддерживают mapping, пока узел работает.

Проброс порта нужен так же, как для TCP.

## STUN

Внешний адрес можно узнать через STUN:

```sh
jnet stun --server stun.cloudflare.com:3478
```

```text
mapped=95.26.100.193:47782
```

Для UDP-узла можно узнать mapping именно listener-сокета:

```sh
jnet stack --listen 7500 --transport udp \
  --stun-server stun.cloudflare.com:3478
```

```text
listen=7500
external=95.26.100.193:48626
```

Имя сервера резолвится в IPv4. Это discovery: адрес можно передать соседу
через `jnet_node_send_candidate()`, но автоматического hole punching пока нет.

Если UDP-listener уже создан, последующие исходящие UDP-линки используют его
сокет. Поэтому STUN-mapping относится и к новым прямым подключениям, а не
только к входящим.

Кандидаты могут иметь тип `HOST`, `SRFLX` или `RELAY` и priority. Каждый
кандидат образует пару (локальный listener, удалённый адрес) со своим
состоянием: `WAITING` → `CHECKING` → `FAILED`, либо `SUCCEEDED`, когда линк
поднялся. Direct-пары проверяются параллельно; relay-пара не трогается, пока
есть активная direct-пара. Direct кандидаты всегда приоритетнее RELAY, даже
если у relay численно меньший priority.

Пара получает до 3 попыток с интервалом 3 с; после исчерпания или истечения
per-pair deadline она переходит в `FAILED`. Когда все direct-пары для соседа
провалились, выбирается relay с лучшим рангом, и узел подключается к нему как
к обычному соседу; дальше трафик идёт через overlay-маршрутизацию. Это
детерминированный fallback: relay не используется, пока direct-проверка
продолжается.

Если включён `auto_punch`, узел сам вызывает `jnet_node_punch_peer()` при
получении candidate и отсутствии прямого линка. CLI:

```sh
jnet stack --transport udp --listen 7500 \
  --auto-punch --stun-server stun.cloudflare.com:3478
```

`auto_punch` посылает probe сразу по всем свежим direct-кандидатам соседа, но
исходящий линк открывает только к лучшему. Это параллельная проверка mapping'ов
с последовательным connect.

`jnet_node_punch_peer()` посылает probe с listener-сокета и использует
`node_id` для выбора роли: меньший id открывает исходящий линк, больший ждёт
входящий. Если оба узла обменялись кандидатами и вызвали функцию, можно
получить прямой UDP-линк через NAT.

Это не полный ICE: нет TURN, checklist foundation/pair priority как в RFC 8445
и нет local candidate table (локальная сторона — listener узла). Но pair state
machine, таймауты, parallel direct probing, priority/rank и relay fallback уже
работают.

Для UI и диагностики есть состояние на peer и подробный список пар:

```c
jnet_node_nat_state state = jnet_node_nat_peer_state(node, &peer);
/* IDLE, CHECKING, CONNECTED, RELAY или FAILED */

jnet_node_candidate_info pairs[16];
size_t n = jnet_node_candidate_list(node, pairs, 16);
/* pairs[i].state, attempts, deadline_ms */
```

Метрики: `jnet_node_get_nat_stats()` содержит `pairs_started`,
`pairs_succeeded`, `pairs_failed` и `relay_fallbacks`.

## Чего пока нет

- TURN;
- одновременного TCP и UDP listener на одном порту;
- гарантированного traversal для symmetric NAT;
- полного ICE checklist с foundation и ролями controlling/controlled.

Пока для узлов за симметричным NAT нужен доступный relay или проброс порта.
Hole punching запланирован отдельным этапом и не входит в текущий транспортный
слой.

## Практическая схема

1. Держите хотя бы один узел с публичным адресом.
2. Остальные подключаются к нему исходящими линками.
3. Для прямой связи между двумя NAT-узлами используйте port forwarding.
4. Не открывайте API наружу: API слушает loopback.
