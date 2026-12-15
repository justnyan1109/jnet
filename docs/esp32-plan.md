# ESP32-C6: node + exit/proxy

Черновик трека для `ESP32-C6-DevKit-N8` (RISC-V, 320 КБ SRAM, 8 МБ flash,
Wi-Fi 6, USB Serial/JTAG). Цель — полноценная jnet-нода **без TUN**, которая
умеет:

- держать TCP-линки с обычными узлами и участвовать в маршрутизации;
- работать exit-нодой: принимать jnet-стримы и ходить в LAN/интернет через
  lwIP;
- работать прокси в обе стороны: LAN-клиент → ESP32 (SOCKS5) → jnet exit,
  либо удалённый клиент → jnet → ESP32 → локальная сеть.

## Почему текущая сборка не влезает

Замер на x86_64 с текущими дефолтами:

```text
sizeof(jnet_node)      2 040 648   ~1.95 МиБ
links (64)               362 496   node_link 5 664 Б
sessions (16)            526 208   node_session 32 888 Б
e2e (128)                  8 192
deliveries (32)            2 304
```

Причины:

- `node_session` хранит два handshake-буфера по
  `JNET_SESSION_MAX_HANDSHAKE` (16 КБ) — 32 КБ на слот;
- `node_link` хранит `peer_sig_pk` и `peer_pq_pk` по
  `JNET_SIG_MAX_PUBLIC_KEY` (2 592 Б) — больше 5 КБ на линк;
- `jnet_session` внутри тоже содержит PQ-ключи и replay window;
- stream-буферы по 128 КБ TX + 128 КБ RX на поток;
- массивы `links[64]`, `sessions[16]`, `e2e[128]` статические.

Для 320 КБ SRAM нужен отдельный compile-time профиль, а не runtime-настройка.

## Совместимость с текущей сетью

`JNET_MCU` из M1 **не совместим с дефолтной PQ-сетью**:

- `link_suite_matches()` требует точного совпадения `kem`, `sig`, `pq_sig`,
  `aead`, `hash`, `kdf`; ESP предлагает X25519 + Ed25519, а сеть по
  умолчанию — hybrid X25519+ML-KEM-768 и Ed25519+ML-DSA-65;
- `link_verify()` требует PQ-подпись, если у локального узла включён
  PQ-identity; ESP её не присылает;
- session handshake проверяет suite так же строго;
- маршрутные подписи в Ironwood — Ed25519, поэтому routing сам по себе не
  мешает classic-узлу.

Ключевой момент: одного флага `classic` недостаточно. PQ-узел должен
доказать ESP свой PQ-identity, иначе ESP не может связать Ed25519-ключ
линка с каноническим PQ node id. Без проверки ML-DSA подписи ESP может
быть обманут заявленным чужим id. Поэтому есть два честных пути.

### A. ESP остаётся полностью classic

ESP линкуется только с classic-узлом или gateway:

- gateway — обычный узел с classic-линком к ESP и PQ-линками в сеть;
- ESP не является прямым PQ-peer'ом, но остаётся полноценной jnet-нодой
  в своём classic-сегменте;
- core/wire можно не менять, кроме явного `classic` режима у gateway.

### B. Прямой ESP-узел в PQ-сети

Нужны изменения на стороне сети и минимум PQ на ESP:

1. `allow_classic_links` — явная политика на линк/peer, по умолчанию off.
2. Разделить suite: KEM/AEAD/hash/kdf общие, а `sig`/`pq_sig` — это
   identity отправителя. Сейчас `link_suite_matches()` и
   `session_suite_matches()` ошибочно требуют равенства identity-алгоритмов
   обеих сторон; проверять подпись нужно по алгоритмам из HELLO, а не по
   локальной identity.
3. Разрешить classic KEM (X25519) для помеченных линков; PQ-identity
   остаётся у обычного узла.
4. Согласовать `max_session_payload`/`max_frag` в HELLO и ограничивать
   отправку под лимиты ESP.
5. На ESP добавить **только ML-DSA verify** (не keygen/sign и не ML-KEM),
   чтобы проверять PQ-identity собеседника. Handshake вырастет до ~8 КБ,
   сессий останется 1–2; KEM и собственная identity — classic.

Вариант 5 — единственный способ прямой совместимости без gateway.
Он сложнее, чем «флаг», но существенно меньше полного PQ-порта: нужен
один verify-примитив и буферы под PQ-подпись.

Рекомендация: начать с A (gateway) как рабочего минимума; если нужен
именно прямой ESP-узел — делать B поэтапно: suite decoupling + лимиты,
затем ML-DSA verify на ESP.

## Профиль `JNET_MCU`

Предлагаемые границы (числа стартовые, дальше подбираем по карте памяти):

| Параметр | Сейчас | MCU |
|---|---:|---:|
| `JNET_NODE_MAX_LINKS` | 64 | 8 |
| `NODE_MAX_SESSIONS` | 16 | 4 |
| `JNET_SESSION_MAX_HANDSHAKE` | 16 КБ | 4 КБ |
| `JNET_SIG_MAX_PUBLIC_KEY` | 2 592 | 32 (Ed25519) |
| `JNET_SIG_MAX_SECRET_KEY` | 4 896 | 64 |
| `JNET_KEM_MAX_*` | 1568/3168 | 32/64 (X25519) |
| stream TX/RX | 128 КБ | 8–16 КБ |
| stream segments | 32 | 8 |
| `NODE_MAX_E2E` | 128 | 16 |
| `NODE_MAX_DELIVERIES` | 32 | 8 |
| `NODE_MAX_CANDIDATES` | 8 | 4 |
| `NODE_MAX_KEYS` | 64 | 16 |

Ожидаемая оценка:

```text
jnet_node (classic, 8 links, 4 sessions)   ~60–90 КБ
lwIP + Wi-Fi + FreeRTOS                   ~100–140 КБ
crypto (mbedTLS) + app buffers             ~30–50 КБ
stream buffers (1–2 потока)                ~16–32 КБ
```

Итого ~220–300 КБ — впритык, поэтому нужен реальный замер на железе и
отдельный режим с одним потоком/двумя сессиями.

## Что добавить в core

1. `JNET_MCU` (CMake option / define) — уменьшает статические массивы,
   отключает QUIC, TUN, netstack, CLI, HTTP API, full Ironwood, cover и
   лишние метрики.
2. `JNET_CLASSIC_ONLY` — фиксирует X25519 + Ed25519 + ChaCha20-Poly1305 и
   уменьшает `*_MAX_*` ключи до классических размеров. PQ-профиль остаётся
   для обычных сборок.
3. Вынести размеры буферов и лимиты в `#ifndef`, чтобы ESP-IDF component
   мог их переопределить до включения заголовков.
4. Порт crypto: mbedTLS backend (`X25519`, `Ed25519`, `ChaCha20-Poly1305`,
   `SHA-256`, `HKDF-SHA256`). Проверить наличие Ed25519 в текущем ESP-IDF;
   если нет — libsodium/ed25519-donna как fallback.
5. Порт identity: хранение в NVS, без Argon2-файла. Нужен API
   `jnet_identity_export/import` или platform storage callback.
6. Порт времени/энтропии: `esp_timer`, `esp_random`/mbedTLS CTR_DRBG.
7. Оставить `jnet_app` фасадом: `jnet_app_create`, `jnet_app_poll`,
   `jnet_app_send`, каналы, стримы. Для MCU полезен `jnet_app_poll` из
   отдельной FreeRTOS-задачи.
8. Вынести exit-логику из `tools/jnet-socks.c` в переиспользуемый
   `src/exit/exit.c`:
   - парсинг JPRX-заголовка;
   - connect к target через platform callback;
   - двусторонний relay с ограниченными буферами;
   - опциональный SOCKS5 listener для LAN.

## Companion attachment: ESP + полноценный peer

Более простой и безопасный вариант, чем ESP как полноценная нода:

```text
LAN client --SOCKS5--> ESP --JATTACH(link)--> full jnet peer --jnet--> exit/peers
remote jnet peer --jnet stream--> full jnet peer --JATTACH--> ESP --TCP--> LAN
```

ESP не входит в map/DHT и не имеет PQ identity. Он подключается к
полноценному peer'у отдельным **attachment-линком**:

- link handshake classic X25519/Ed25519, отдельная identity только для
  attachment (не identity mesh-ноды);
- поверх link — мультиплексированный протокол `JATTACH`:
  `OPEN/DATA/ACK/CLOSE/RESET`, stream_id, адрес назначения, окно;
- обе стороны могут открывать stream'ы, поэтому один протокол покрывает
  оба сценария.

### LAN → jnet

ESP принимает SOCKS5 от локальных клиентов, открывает JATTACH-stream к
peer'у с target `host:port`. Peer решает:

- target — jnet overlay/node id → открывает jnet stream напрямую;
- target — интернет → открывает jnet stream к настроенному exit-узлу и
  отправляет JPRX-заголовок;
- дальше байты идут между SOCKS5-клиентом и jnet-стримом.

### jnet → LAN

Удалённый jnet-клиент открывает stream к peer'у на его exit-сервис и
передаёт target. Peer открывает JATTACH-stream к ESP, ESP dial'ит
`host:port` через lwIP и ретранслирует байты. Доступ к этому exit-сервису
ограничивается allowlist'ом peer'ов.

### Аутентификация и доступ

По умолчанию — **deny all**. Открытого exit в LAN быть не должно.

1. **Attachment-линк.** ESP и полноценный peer используют отдельные
   classic-identity, привязанные друг к другу (pinned public keys в NVS).
   После провижининга смена ключа требует явного re-pair, TOFU нет.

2. **LAN → jnet (SOCKS5 на ESP).** SOCKS5 username/password или token,
   проверка на ESP; опционально bind только на нужный интерфейс и
   allowlist клиентов. Без успешной аутентификации — `407`.

3. **jnet → LAN (вход во внутреннюю сеть).** Недостаточно доверять
   полноценному peer'у: ESP проверяет авторизацию сам.

   Удалённый jnet-клиент подписывает запрос своим Ed25519-ключом:

   ```text
   subject   = jnet node id / Ed25519 public key
   exit_id   = идентификатор LAN- exit на ESP
   target    = host:port
   nonce     = случайный
   timestamp = unix ms
   signature = Ed25519(subject || exit_id || target || nonce || timestamp)
   ```

   Peer передаёт этот grant в JATTACH `OPEN`. ESP проверяет:

   - `subject` есть в allowlist (или подпись admin-ключа на grant);
   - подпись Ed25519;
   - timestamp в окне, nonce не повторялся (небольшой replay-cache);
   - target проходит ACL: разрешённые CIDR/порты, запрет loopback/
     link-local/metadata-адресов;
   - лимиты: max streams на subject, байты/секунду, idle timeout.

   Только после этого ESP делает TCP dial в LAN. Даже скомпрометированный
   peer не может открыть произвольный доступ без валидного grant.

4. **Провижининг.** Ключи и allowlist загружаются через USB serial/NVS
   (или защищённый setup-AP). Дефолтных паролей/токенов нет; пустой
   allowlist означает полный запрет.

5. **Аудит.** ESP пишет в serial/syslog: subject, target, решение
   allow/deny, причину. Peer логирует тот же grant id.

### Что это даёт

- оригинальная PQ-сеть не меняется: peer остаётся обычной нодой;
- ESP не нужны routing, map, DHT, session с произвольными peer'ами;
- не нужен ML-DSA verify и PQ-фоллбэк;
- attachment identity и mesh identity разделены;
- ESP можно оставить на classic link и малых буферах.

### Состав

- `src/attach/attach.c` + `include/jnet/attach.h` — JATTACH mux,
  flow control, stream lifecycle — **сделано**;
- Ed25519 signed grant (`jnet_attach_grant_sign/verify`) — **сделано**;
- `test_attach` — оба направления, отказ по подписи/возрасту/отсутствию
  grant, bulk через окно — **сделано**;
- `jnet_attach_bridge` — JATTACH ↔ jnet stream, parity stream id —
  **сделано**;
- `test_attach_bridge` — ESP→peer→jnet stream→echo и обратное направление —
  **сделано**;
- `jnet_exit` header + `test_exit` — **сделано**;
- `jnet-attach` host daemon: full node + classic attach listener, JEXIT →
  JATTACH, `--allow-tcp` для ESP→LAN→TCP — **сделано**;
- `jnet_attach_socket` (JATTACH ↔ TCP dial/adopt) + host loopback test —
  **сделано**;
- `JNET_CRYPTO_MBEDTLS` classic provider (X25519, Ed25519 ref10,
  ChaCha20-Poly1305, SHA-256, HKDF) + host link test — **сделано**;
- `examples/esp32-hello` и `ports/jnet_esp` scaffold — **сделано**;
- ESP-IDF component: link + JATTACH + lwIP TCP dial — **собирается**;
- status LED: Wi-Fi/attach/error + TX/RX pulses, яркость 10% (настраивается);
- USB Serial/JTAG console: `wifi`/`peer`/`brightness`/`allow`/`show` в NVS —
  **сделано**;
- attach-link на железе: ESP ↔ `jnet-attach`, handshake classic, 64 КБ стек
  задачи, link-лимиты MCU (4 КБ handshake / 2 КБ payload) — **работает**;
- согласование `max_payload` в HELLO/ACCEPT (v2) и нарезка в
  `jnet_tcp_conn_send` — **сделано**, есть тест;
- SNTP после DHCP (`ntp <server>` в консоли), inbound grant'ы требуют
  синхронизированные часы — **сделано**;
- SOCKS5 listener (`LAN → jnet`) поверх JATTACH, IPv4 CONNECT — **сделано**;
- SOCKS5 auth (RFC 1929 username/password, `socks auth ...`) — **сделано**;
- SOCKS5 домены: ESP передаёт имя, peer резолвит (ATYP=3) — **сделано**;
- replay-cache grant'ов персистентный (NVS) — **сделано**;
- производительность: окно JATTACH 16 КБ, тик 1000 Гц, Wi-Fi PS off,
  батчинг relay — **~310 КиБ/с**, 4 параллельные SSH-сессии;
- устойчивость: неблокирующий connect (таймаут 5 с, retry 2 с), keepalive
  раз в 30 с, heartbeat + авто-ребут через LED-задачу при зависании >60 с,
  статистика в `show` (link/connects/loops/frames) — **сделано**;
- проверено на железе: `ssh` через ESP до OrangePi (`192.168.10.1`) и до
  VPS (`82.146.48.65:1489`) — **работает**, в том числе с включённой
  аутентификацией;
- grant'ы `jnet → LAN`: привязка к target/port, allowlist Ed25519-ключей
  в NVS (`grant add/list/del/clear`), replay-cache на 32 записи — **код
  готов**, проверка на плате после переподключения;
- NVS-шифрование (flash encryption/eFuse) — дальше, требует явного решения.

## Режимы

### Нода

- Wi-Fi STA;
- 1–4 TCP-линка к известным peer'ам;
- compact Ironwood, sessions, channels;
- map/lookup по возможности, но без тяжёлых DHT-операций;
- статус через `jnet_node_get_settings`/`jnet_node_transport_summary`.

### Exit

- то же плюс приём JPRX-стримов;
- dial в LAN/интернет через lwIP;
- allowlist/denylist портов и адресов;
- без TUN и без системного routing.

### Прокси в обе стороны

- LAN-клиент → SOCKS5 на ESP32 → jnet → удалённый exit;
- удалённый клиент → jnet → ESP32 exit → локальный target;
- TUN не нужен: TCP-трафик терминируется в lwIP.

## План работ

### M1. Host-профиль — сделано

- добавлен `-DJNET_MCU=ON`: 8 линков, 4 сессии, 4 КБ handshake, 2 КБ
  session payload, уменьшенные fragment/stream/e2e/event буферы;
- MCU-профиль по умолчанию использует classic X25519/Ed25519;
- обязательное условие: `NODE_FRAG_CHUNK >= JNET_SESSION_MAX_PAYLOAD + 32`,
  иначе один зашифрованный session frame не влезает в route packet;
- замер: `sizeof(jnet_node) = 118 456`, `node_session = 8 312`,
  `node_link = 5 664`;
- на host проходят `mcu_sizes`, `session`, `link`, `tcp`, `node`,
  `node_app`, `node_udp`;
- CI job `mcu-profile` собирает и запускает этот набор.

Дальше: `JNET_CLASSIC_ONLY` для уменьшения `node_link`/`jnet_session`
(сейчас в них ещё лежат PQ-размеры) и порт mbedTLS.

### M2. ESP-IDF component

- `ports/jnet_esp/` с `CMakeLists.txt`, `idf_component.yml`, Kconfig;
- Wi-Fi STA + lwIP;
- identity в NVS;
- один TCP-линк до VPS и ping/channel.

### M3. Полная нода

- 2–4 линка, map, compact Ironwood;
- sessions и каналы;
- устойчивость к переподключению и нехватке памяти.

### M4. Exit/proxy

- JPRX exit на lwIP;
- SOCKS5 listener;
- PC → ESP32 → VPS и VPS → ESP32 → LAN.

### M5. Тюнинг

- карта памяти, фрагментация heap, размеры буферов;
- трафик/idle и питание;
- документация и пример прошивки.

## Железо и окружение

Плата уже видна в Windows:

```text
USB VID/PID 303A:1001
USB Serial/JTAG: COM6
```

Это нативный USB ESP32-C6. Для прошивки обычно достаточно COM6; BOOT
нужен только если auto-reset не сработает. Сборку удобно делать в WSL с
ESP-IDF, прошивку — из Windows (`esptool`) или через `usbipd` в WSL.

## Риски

- Ed25519 в mbedTLS/ESP-IDF может требовать дополнительной конфигурации;
- 320 КБ SRAM и фрагментация heap;
- handshake-буферы и stream-буферы — главные пожиратели памяти;
- lwIP TCP-буферы и число сокетов;
- flash wear при хранении identity/состояния;
- Wi-Fi power-save влияет на RTT и таймауты.

## Следующий этап: автопоиск начальных пиров

После завершения ESP-порта — автоматический поиск bootstrap-пиров
в локальной сети: LAN broadcast/multicast discovery (UDP-маячок с
node id, версией и портом), ответ от полноценного peer'а и подключение
без ручного ввода адреса. План оформить отдельно.
