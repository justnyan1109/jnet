# Changelog

## Unreleased

- transport: отдельный TLS 1.3 outer transport (`JNET_TRANSPORT_TLS`,
  `jnet_transport_tls()`, `jnet_transport_has_tls()`) на OpenSSL с
  memory-BIO неблокирующим I/O, настраиваемыми SNI/ALPN, эфемерным или
  файловым сертификатом, HTTP-заглушкой для active probing и
  переподключением исходящих линков; сборка `JNET_TLS=AUTO|ON|OFF`,
  CLI/конфиг `transport = "tls"` и тесты `test_tls`.
- build: удалён неиспользуемый Go-сабмодуль `third_party/ironwood` (C-порт
  `src/route/ironwood/` остаётся под MPL-2.0); `tools/build-linux.sh` по
  умолчанию собирает только основной `jnet` со всеми транспортами, тесты и
  дополнительные утилиты включаются через `JNET_BUILD_TESTS=ON` и
  `JNET_BUILD_EXTRAS=1`;
- tools: `tools/jnet-portbridge.py` — TCP/UDP мост IPv4↔IPv6 для старых
  IPv4-only игр поверх jnet (v4-клиент → jnet-хост и jnet-хост → v4-сервер).

## 0.3.4 — 2026-12-16

- TUN: общий data plane вынесен в `tools/jnet_tun_plane.c/.h` для `jnet-tun`
  и `jnet -c` — map/exit-auth/ACL/очередь записи/дренаж теперь в одном месте,
  удалено ~430 строк дублирования.

## 0.3.3 — 2026-12-16

- Lua: кастомный allocator с лимитом памяти 16 MiB для конфига и 32 MiB для
  сценария, ошибки allocation возвращаются как Lua error без падения;
- API: `api.token` обязателен при включённом `api.http`/`api.unix`
  (`jnet_api_create` отклоняет пустой токен; tools/config check сообщают
  понятную ошибку);
- attach: учёт активности и idle timeout `JNET_ATTACH_IDLE_MS` для
  `OPENING`/`OPEN` с отправкой RESET;
- NAT candidates: retry-интервал 1 с меньше таймаута пары, поэтому попытки
  действительно повторяются до `NODE_CANDIDATE_MAX_ATTEMPTS`.

## 0.3.2 — 2026-12-16

- TUN: `jnet_tun_config.no_configure` учитывается Linux-бэкендом, ошибки
  `SIOCSIFMTU`/`SIOC*IFFLAGS` возвращаются как ошибка открытия, MTU
  проверяется (`1280..JNET_SESSION_MAX_PAYLOAD`); очередь записи пакетов
  при `JNET_ERR_AGAIN` в `jnet-tun` и `jnet -c`, Linux TUN больше не
  дренируется дважды за итерацию, Wintun опрашивается чаще;
- tools: `jnet tun`/`jnet-stack` по умолчанию работают до остановки
  (`seconds=0`), обрабатывают SIGINT/SIGTERM с очисткой маршрутов/TUN;
  `jnet config check` проверяет все инстансы в `instances`;
- Session: потерянный `RATCHET_ACK` больше не блокирует сессию — INIT
  повторяется по таймеру, responder кеширует ACK и переотправляет его на
  дубликат INIT; ошибки ratchet не переводят установленную сессию в ERROR;
- NODE fragmentation: проверка magic/version/выравнивания/точного размера
  чанка, перекрывающиеся и обрезанные фрагменты отбрасываются;
- delivery/path: TRACK origin обязан совпадать с аутентифицированным peer,
  RECEIPT принимается только от ожидаемого dst, PATH отклоняет дубли self
  в маршруте и origin=self;
- streams: OOO-сегменты сливаются по непокрытым интервалам без дублей;
  FIN отправляется только после ACK всех данных, получатель ждёт закрытия
  дыр перед FIN_ACK; добавлены таймауты SYN_SENT/OPENING и RST при idle;
  частичные/завышенные ACK и rwnd ограничиваются;
- control: ответы `JCTL` ставятся в очередь и переотправляются при
  транзиентных ошибках вместо потери/перезаписи.

## 0.3.1 — 2026-12-16

- CI/build: исправлен warning `format-truncation` в `src/node/node.c`
  (Debug/Windows `-Werror`);
- netstack: входящий IPv6 source обязан совпадать с аутентифицированным
  отправителем, конфликтующие записи map отклоняются, TX-буфер перенесён из
  стека в heap;
- SOCKS5: success-ответ отдаётся только после установления соединения,
  ошибки connect возвращают код 5, добавлен таймаут handshake/connect;
- API: регистронезависимый разбор заголовков, проверка `Host` (защита от DNS
  rebinding), строгий `Content-Length`, `Content-Type: application/json` для
  POST, исправлен разбор Origin с приватным IPv4-префиксом;
- Lua: `jnet.env` отдаёт только переменные `JNET_*`; в сценарии добавлен
  лимит инструкций; таблицы конфига читаются без `__index`-метаметодов;
  пути identity и `sim.web_root` в сценарии должны быть относительными;
  sim-серверы проверяют `Host`, `Origin` и `Content-Type`;
- locator flood: retry-пакеты больше не отбрасываются seen-cache;
- UDP: ACK/SACK отклоняются за пределами окна, проверяется точный размер
  фрагментов и дальность seq, полностью собранные сегменты истекают по TTL,
  реализованы idle timeout и keepalive-кадр;
- jnet-sim: при переполнении JSON-ответа возвращается 500 вместо обрезанного
  JSON.

## 0.3.0 — 2026-12-16

- Аудит всего проекта (`docs/audit-2026-12-16.md`); релиз 0.3.0:
- compose KEM decapsulation проверяет `*ss_len` (overflow/limit);
- QUIC inbound close/таймауты проходят через `quic_fail`/`on_close`,
  замкнутые inbound-соединения освобождаются из timer;
- TCP: outbound `peer_id` (`tcp_client` branch), без double close сокета при
  ошибке создания conn;
- Ironwood/full: `ANNOUNCE` sender должен совпадать с peer линка; `root_seq`
  при становлении root не перетирается; stale parent исключается из
  recompute; `announce_seq` сбрасывается на `LINK_UP`;
- `node_has_peer_link()` учитывает `link->up`, `packet_class` копируется в
  `jnet_node_event_list`, `node_path_delay` без division-by-zero;
- `route_tree`: 32-bit overflow при разборе frame, утечка bloom при ошибке
  locator create, освобождение просроченного pending-data;
- `sim.c`: duplicate-пакет копируется после полной инициализации, link id
  монотонный;
- API: POST с неразрешённым `Origin` → 403; Unix-сокет `0600` и не удаляет
  не-сокет; live-UI экранирует данные API; sim-серверы без wildcard CORS;
- Config: пустой `exit_secret` не включает exit-auth; `--exit-secret`
  проверяет пустоту/длину; ошибки декларативного сценария ловятся `pcall`;
- Release/CI: версия 0.3.0; release workflow проверяет тег == версия сборки,
  licenses (Lua/ed25519/Ironwood/OpenSSL/ngtcp2/liboqs), все MinGW DLL через
  `ldd`, наличие `docs/sim`; CI job `tools`; hardening применяется к ядру;
  fuzz инструментирует `libjnet`; Lua не собирается без tools/tests;
  `cmake --install` ставит `jnet-attach`; `.gitignore` для identity/registry/
  ключей; Python `remove-peer` и `[IPv6]:PORT`; fix `tun-selftest.sh`.
- Lua-конфиг вместо JSON: вендорен Lua 5.4.7, песочница без
  `os/io/package/debug/require/load*`, `jnet.env`, лимит инструкций, BOM;
- `jnet config gen` / `jnet -genconf` — аннотированный шаблон с дефолтами,
  диапазонами, командами и форматом `instances`; `jnet tun/stack --config`
  понимают `instances` (берут первый инстанс);
- `jnet -c config.lua [--seconds N]` — in-process сценарий через `libjnet`:
  `jnet.identity`, `jnet.instance`, несколько инстансов, SOCKS/API/discovery,
  методы `listen/connect/socks`, общий event loop;
- multi-netstack для lwIP: один `lwip_init`, маршрутизация по source IPv6;
  `JNET_BUILD_NETSTACK=ON` по умолчанию;
- API очищен от встроенного HTML-фронтенда (`/`/`/ui` — 404, токен нужен для
  всех endpoint'ов);
- live-симуляция реальной сети запускается из Lua-сценария: `jnet.sim{...}` /
  `jnet.sim()` и поля `sim = true` / `sim = { listen, web_root }` в
  декларативном конфиге; сервер симуляции работает в том же процессе и
  event loop, отдаёт статику и `GET /api/live`;
- `jnet -c` пишет реестр `jnet-instances.json`, `jnet-sim` (отдельный процесс)
  читает его через `/api/live` и сам включает live-режим; в UI добавлены
  добавление пира и список пиров с трафиком в байтах (`B/KB/MB/GB`),
  состоянием соединения и alive/dead; в live-UI показываются IPv6-адреса
  своего узла, узлов карты и пиров, а alive/dead считается по состоянию
  линка (`up`), а не по абсолютной метке `last_rx_ms`; `/v1/peers` отдаёт
  `remote_ip`/`remote_port`/`inbound` реального endpoint прямого соединения
  (и live-UI показывает его в списке пиров и inspector);
- дедупликация прямых линков: при одновременном взаимном connect/discovery
  на пира остаётся один активный link; узлы, известные только через gossip
  (`JNET_MAP_FLAG_KNOWN`), в live-UI помечаются `known` и не рисуются
  подключёнными к локальному узлу;
- удаление пира из live-UI и API: `POST /v1/peers/remove` (`peer` или
  `host`+`port`, опциональный `block` для inbound), кнопка `remove` в списке
  пиров;
- `jnet -c` теперь поднимает TUN, если в инстансе задан `tun.enabled = true`
  или `install_routes = true`/`exit*`/`map`/`map4` в блоке `tun`
  (`name`, `mtu`, `install_routes`, `exit*`, `map`/`map4`): открытие TUN,
  маршруты через `ip`, обмен IPv6/IPv4-пакетами и exit-ACL/auth как в
  `jnet-tun`; нужны `root`/`CAP_NET_ADMIN` (в WSL — `sudo -E`); входящий
  E2E-трафик сценария теперь доставляется через `on_session_message` в TUN и
  userspace-netstack (ICMPv6/ping через TUN работает);
- ошибки создания декларативных инстансов в `jnet -c` теперь ловятся
  защищённым `lua_pcall` и печатаются как `scenario: ...`, без Lua panic;
- discovery: отправка beacon'ов на subnet-broadcast интерфейсов,
  `--no-discover`/`discovery = false`, примеры на Lua;
- `JNET_HARDENING=ON`: stack protector, FORTIFY, RELRO/NOW, NX stack,
  MSVC `/GS` и CFG; release workflow собирает с ним;
- API-токен сравнивается constant-time, CORS разрешает только loopback и
  private-range origins;
- security audit fixes: wire TLV length overflow, identity temp-file mode,
  Argon2 ceiling, strict endpoint ports, size-arithmetic hardening,
  Windows identity DACL, session resync cap;
- `jnet_app_config.disable_route_ack` для app-каналов;
- `jnet_node_send_channel_batch()` / `jnet_app_send_batch()` и channel
  `BATCH`: 8 сообщений по 32 байта в одном frame дают 72.9 B/msg на TCP и
  UDP (0.28 датаграммы/сообщение);
- UDP ACK агрегируется с задержкой 2 мс и аутентифицируется 8-байтовым
  HMAC-тегом под link-ключом; ACK без тега отбрасывается (wire-изменение,
  UDP peer'ы обновляются вместе);
- `bench_traffic` и `docs/performance-audit-2026-12-14.md` — замеры трафика;
- `docs/security-audit-report-2026-12-14.md` — findings и открытые риски;
- candidate-pair state machine: `WAITING/CHECKING/FAILED/SUCCEEDED`,
  per-pair deadline, `JNET_NAT_FAILED` и метрики
  `pairs_{started,succeeded,failed}`; relay запускается детерминированно
  только после исчерпания direct-пар;
- strict CLI parsing через `tools/cli_parse.h` во всех tools: пустая
  строка, знак, хвостовой мусор и выход за диапазон отклоняются;
- `node.c` разложен на `node_config`, `node_getters`, `node_ingress`,
  `node_lifecycle`, `node_route`, `node_tick` (860 строк вместо 1443);
- `api.c` разложен на `api_http`, `api_state`, `api_metrics`,
  `api_control` и `api_internal.h`;
- CMake test helper `jnet_add_test` вместо 10–15 строк boilerplate на тест;
- новые тесты `api_security`, `app_config`, `session_resync`,
  `node_nat_pairs`, `node_nat_parse`, `cli_parse`;
- fuzz-цель `fuzz_ack` для ACK/SACK bookkeeping;
- `-DJNET_MCU=ON`: reduced-профиль для микроконтроллеров (8 линков,
  4 сессии, 4 КБ handshake, 2 КБ payload, classic crypto, урезанные
  fragment/stream/event буферы); `jnet_node` ~116 КБ, CI job `mcu-profile`;
- `jnet_attach`: мультиплексированные stream'ы поверх одного link для
  ESP↔полноценный peer, Ed25519 signed grant на вход в LAN, окно на поток;
  `test_attach` проверяет оба направления, отказ по подписи/возрасту и
  bulk-передачу;
- `jnet_attach_bridge` связывает JATTACH-поток с jnet stream; parity-split
  stream id, чтобы обе стороны могли открывать потоки одновременно;
  `test_attach_bridge` проходит ESP→peer→jnet и jnet→peer→ESP;
- `jnet_exit` header с target и проброшенным signed grant (`test_exit`);
- `jnet-attach` host daemon: full jnet node + classic attach listener,
  JEXIT→JATTACH для jnet→LAN и `--allow-tcp` для ESP→LAN→TCP;
- `jnet_attach_socket`: JATTACH ↔ TCP relay (dial/adopt), пригодный для
  ESP lwIP и SOCKS; `test_attach_socket` проходит через loopback echo;
- `JNET_CRYPTO_MBEDTLS`: classic backend для ESP/MCU (X25519, Ed25519,
  ChaCha20-Poly1305, SHA-256, HKDF; Ed25519 из vendored ref10);
  `test_mbedtls_crypto` проверяет handshake и данные;
- `examples/esp32-hello` — минимальный ESP-IDF smoke-project для
  ESP32-C6-DevKit-N8;
- общий token bucket `node_rate.c`, `node_channel.c`; аудиты
  `test-audit-2026-12-14.md` и `architecture-audit-2026-12-14.md`;
- `SECURITY.md`, `docs/security-audit.md`, `docs/dependencies.md` и
  `docs/performance.md` — политика раскрытия, scope аудита, зависимости,
  методика замеров и baseline 0.2.9;
- `rate_limit.lookup_pps` и `rate_limit.announce_pps` — мягкие лимиты
  Ironwood lookup/announce на линк;
- `jnet_node_route_input()` для custom transports и fuzzing;
- метрики `jnet_route_{lookups,announces}_{seen,dropped}_total`.

## 0.2.9 — 2026-12-14

- UDP-адаптер держит в полёте всё окно сообщений, а не только самое старое:
  пропускная способность больше не ограничена одним RTT на сообщение;
- UDP ACK несёт additive 32-bit SACK bitmap: полученные вне порядка
  сообщения не переотправляются;
- порядок доставки сохраняется: получатель собирает out-of-order и отдаёт
  сообщения по sequence;
- мягкий лимит `rate_limit.candidate_pps` на входящие NAT candidates и
  счётчик `candidates_dropped`;
- QUIC burst soak: 32 channel-сообщения без потерь и перестановок;
- `jnet_node_nat_peer_state()` — IDLE/CHECKING/CONNECTED/RELAY для UI;
- `rate_limit.key_pps` и `jnet_node_get_rate_stats()`;
- `jnet_node_app_input()` для custom transports и fuzzing;
- метрики `jnet_nat_candidates_{seen,sent,dropped}_total` и
  `jnet_key_records_{seen,dropped}_total`.

## 0.2.8 — 2026-12-13

- `node.c` разбит на модули: `node_nat`, `node_stream`, `node_delivery`,
  `node_session`, `node_policy`, `node_map`, `node_link`, `node_control`,
  `node_event` и общий `node_internal.h`; `node.c` уменьшился с ~5.6k до
  ~1.5k строк;
- `jnet_app` — фасад приложения: reactor, узел, listener, bootstrap-пиры,
  callbacks, poll, каналы, явные пути, потоки, карта и route readiness;
- исправлен разрыв link-счётчика в UDP-адаптере: кадр больше не
  шифруется, если его нельзя поставить в очередь, поэтому peer не рвёт
  линк с `JNET_ERR_PROTOCOL` под нагрузкой;
- `candidates_sent`/`candidates_seen` в NAT-статистике;
- `delivery_timeout_ms` в node/app/config — настраиваемый таймаут receipt
  для tracked channel;
- `jnet_node_poll()` — tick узла плюс неблокирующие итерации reactor;
- ответ из `on_message`/`on_channel_message` больше не требует собственной
  очереди: payload ставится в очередь и уходит на следующем tick;
- live-панель `jnet-sim` поддерживает Bearer-токены для отдельных API
  (`base#token`, в URL параметре — `%23`);
- `tests/test_node_app.c` — пример интеграции приложения-мессенджера:
  сессии, каналы, ответ из callback, receipt, карта и маршрут;
- `docs/guide/c-api.md` дополнен разделом про приложение-мессенджер;
- `docs/guide/messenger.md` — слои, конверт, сессии, вложения, пути, карта
  и границы ответственности приложения.

## 0.2.7 — 2026-12-13

- `jnet-sim`: интерактивная HTML-карта симуляции с пакетами и консолью;
- multi-select, удаление узлов/линков и контекстное меню в `jnet-sim`;
- выбор source/destination для ping и сообщений;
- цвета пакетов по типу кадра и подсветка root дерева;
- live API режим для `/v1/map`, `/v1/peers`, `/v1/ping` и `/v1/send`;
- в live-режиме источник фиксирован на локальном узле и подсвечен;
- crypto/routing/transport в live-режиме показываются как текст;
- sim event callback, node/link introspection, remove API и crypto-профили;
- `JNET_ABI_VERSION`, `jnet_abi_version()` и `jnet_abi_policy()`;
- `jnet_node_config.struct_size` и проверка размера в `jnet_node_create()`;
- встроенный QUIC-транспорт на ngtcp2;
- `jnet_transport_quic()` / `jnet_transport_has_quic()`;
- `--transport quic` и JSON `"transport": "quic"`;
- CMake-опция `JNET_QUIC=AUTO|ON|OFF`, по умолчанию `AUTO`;
- QUIC собирается автоматически при наличии ngtcp2 и OpenSSL 3.5+;
- fuzz-цель `fuzz_stun` с corpus seed;
- `fuzz_node_channel` периодически направляет вход в candidate parser;
- fuzz CI собирает и прогоняет новые цели.

## 0.2.6 — 2026-12-13

- direct candidates всегда приоритетнее RELAY;
- relay используется только когда direct-путь недоступен;
- `auto_punch` виден в `/v1/config`;
- руководство `docs/guide/transport.md`;
- Windows CI/release retry для транзиентных тестов.

## 0.2.5 — 2026-12-13

- `GET /v1/transport` и `jnetctl transport`;
- `jnet_node_get_transport_summary()`;
- сводные счётчики транспорта по всем линкам.

## 0.2.4 — 2026-12-13

- параллельные punch-probes по всем direct-кандидатам;
- NAT-счётчики: candidates, punch attempts, relay fallbacks;
- метрики `jnet_nat_*_total`;
- стабилизация `node_udp` под нагрузкой.

## 0.2.3 — 2026-12-13

- `/v1/candidates` и `jnet_node_candidate_list()`;
- RELAY-кандидаты подключают узел к relay как fallback;
- `node_relay` regression с тремя UDP-узлами;
- `node_auto_punch` дополнительно проверяет очередь кандидатов;
- тесты: 50 быстрых, 62 полных.

## 0.2.2 — 2026-12-13

- `auto_punch`: автоматический `punch_peer` по входящему candidate;
- несколько кандидатов на соседа с типом, priority и retry;
- `--auto-punch` для `jnet-stack` и `jnet-tun`;
- `node_auto_punch` regression на двух UDP-listener'ах;
- тесты: 49 быстрых, 61 полный.

## 0.2.1 — 2026-12-13

### NAT и транспорт

- STUN discovery для реального UDP-listener'а (`--stun-server`);
- `jnet_node_stun()` и `jnet_transport_listener_stun()`;
- внешние candidate-адреса через `jnet_node_send_candidate()`;
- исходящие UDP-линки через listener-сокет;
- `jnet_node_punch()` и `jnet_node_punch_peer()` для manual hole punching;
- transport ABI 5.

### Тесты

- mock STUN server для listener mapping;
- `node_punch` с двумя UDP-listener'ами без предварительного линка;
- UDP stress: 60 КиБ, burst, потери, дубли, reorder и задержка.

## 0.2.0 — 2026-12-13

### Конфиг и identity

- полный JSON-конфиг и `jnet config check/show`;
- `transport`, `heartbeat_interval_ms`, `max_streams`, `max_keys`,
  `key_ttl_ms`, `blocklist_file`;
- `jnet identity rotate` с backup и восстановлением при ошибке;
- opt-in сохранение blocklist и revocations между рестартами.

### Маршрутизация

- установка/удаление host-маршрута через Linux `ip` и Windows `netsh`;
- снимок route cache, `/v1/routes` и route-метрики;
- лёгкий heartbeat без Bloom, полный announce раз в 30 с;
- idle-трафик стабильной пары около 5.7 КБ/мин;
- настраиваемый key cache и масштабные тесты до 8000 узлов.

### Поток

- SACK и out-of-order reassembly;
- выборочный retransmit, cwnd/rwnd, RTT/RTO и pacing;
- буферы 128 КиБ и `jnet_node_stream_get_stats()`;
- `/v1/streams` и stream-метрики;
- тесты out-of-order, 5% потерь и multi-hop 16 КиБ.

### Криптография

- ML-DSA-65 verify KAT из NIST ACVP;
- runtime self-tests и `jnet crypto check`;
- понятная ошибка при отсутствии ML-DSA/OpenSSL/liboqs.

### Транспорт

- `jnet_transport_ops` с TCP-адаптером;
- reliable UDP-адаптер: фрагментация, ACK/retransmit, порядок, reconnect;
- выбор `transport: "tcp" | "udp"`;
- счётчики транспорта в `/v1/peers` и `/metrics`;
- STUN binding client и `jnet stun`.

### Тесты

- 46 быстрых тестов, 58 в полном наборе;
- ASAN-прогоны identity, policy, transport и UDP stream;
- idle-traffic regression.

## 0.1.0-dev — 2026-12-11

Первый публичный снимок. API и формат провода ещё могут меняться.

### Сборка

- `third_party/lwip`, `third_party/wintun` и `third_party/ironwood` —
  официальные git-сабмодули;
- клонирование: `git clone --recursive`;
- `wintun.dll` не входит в репозиторий: скачивается с wintun.net и
  передаётся через `-DJNET_WINTUN_DLL=...`.

### Сеть и маршрутизация

- идентичность узла и адрес `jnet:<hex>`;
- TCP-линки с аутентификацией соседей;
- Ironwood: дерево, координаты, Bloom-фильтры, поиск пути;
- карта сети и события `ADDED` / `REMOVED` / `COORDS` / `PARENT` /
  `UPDATED`;
- `jnet_node_has_route()` и `JNET_ERR_NO_ROUTE`;
- явный маршрут через список узлов.

### Криптография

- гибридный KEM `X25519 + ML-KEM-768`;
- подписи `Ed25519 + ML-DSA-65`;
- сквозные сессии с PFS, ratchet, replay window и rekey;
- защита identity-файла Argon2id + ChaCha20-Poly1305;
- провайдеры OpenSSL, liboqs и libsodium;
- backend-independent гибридный KEM для совместимости.

### API приложения

- каналы с номерами;
- надёжные потоки со скользящим окном;
- подтверждения доставки для каналов и явных путей;
- cover traffic между соседями;
- задержка перед следующим hop'ом;
- отложенная отправка;
- локальные роли узлов в карте.

### Инструменты

- JSON-конфиг;
- локальный HTTP/Unix API и Prometheus-метрики;
- `jnetctl` и панель `jnet Access`;
- `jnet`, `jnet-stack`, `jnet-socks`, `jnet-mesh`;
- exit-узел с allow/deny-списками и общим секретом;
- Python-клиент локального API.

### Тесты

- unit, integration и simulation-тесты;
- multi-hop, stream, path, receipts и cover traffic;
- fuzz-цели для wire, route, link, Ironwood, session, JSON и
  channel/path/stream/receipt.

### Документация и лицензия

- документация сокращена до руководства, описания устройства и модели
  безопасности;
- старые отчёты, замеры и исследовательские заметки удалены;
- лицензия изменена с MIT на LGPL-3.0-or-later.
