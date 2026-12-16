# Подготовка к аудиту безопасности

Документ фиксирует границы, активы, поверхности входа и известные риски
перед внешним аудитом. Внутренний обзор кода и исправленные findings:
[security-audit-report-2026-12-14.md](security-audit-report-2026-12-14.md).
Внешняя проверка ещё не проводилась.

## Статус

```text
версия: 0.3.4
политика ABI: experimental-before-1.0
внешний аудит: не проводился
```

## Что входит в scope

- `jnet_link` — установление линка и AEAD-кадры;
- `jnet_session` — E2E handshake, PFS ratchet, replay window;
- `jnet_route` и Ironwood (`route_iw`, `iw_wire`);
- `jnet_node` — сессии, каналы, потоки, delivery, policy;
- транспорты TCP/UDP/QUIC;
- identity-файл и Argon2id;
- локальный HTTP/Unix API;
- парсеры Lua-конфига (sandbox), wire, route, JSON API;
- rate limits и bounded queues.

## Что не входит

- TUN/SOCKS и системный роутинг;
- приложение-мессенджер и его протокол;
- федерации, blind storage, PoW;
- анонимность и защита от глобального наблюдателя;
- аппаратные ключи/HSM;
- macOS TUN.

## Активы

| Актив | Цель |
|---|---|
| приватный ключ identity | конфиденциальность, целостность |
| сессионные ключи | прямая секретность, целостность payload |
| link-ключи | аутентификация соседа, целостность кадров |
| routing state | корректность маршрутов, защита от подмены |
| key directory | доверие к публичным ключам |
| API token | доступ к локальному управлению |
| доступность узла | устойчивость к flood и malformed input |

## Границы доверия

```text
[ local app ] --API(loopback)--> [ jnet node ]
                                      |
                                      | link AEAD
                                      v
                                 [ direct peer ]
                                      |
                                      | route frames
                                      v
                                 [ relay / network ]
                                      |
                                      | session AEAD
                                      v
                                 [ destination node ]
```

- Локальное приложение считается доверенным, но API всё равно проверяет
  токен.
- Прямой сосед аутентифицирован, но может быть вредоносным.
- Relay видит маршрутную информацию и шифротекст, но не payload.
- Получатель доверенный только в рамках своей identity.

## Криптография

| Назначение | Алгоритм | Провайдер |
|---|---|---|
| KEM link/session | X25519 + ML-KEM-768 | OpenSSL / liboqs / composed |
| Подпись identity | Ed25519 + ML-DSA-65 | OpenSSL / liboqs |
| AEAD | ChaCha20-Poly1305 | OpenSSL / libsodium |
| Hash | SHA-256 | OpenSSL |
| KDF | HKDF-SHA256 | OpenSSL |
| Identity file | Argon2id + ChaCha20-Poly1305 | OpenSSL |
| Routing signatures | Ed25519 | OpenSSL |

Известное ограничение: маршрутные подписи не PQ-стойкие, потому что
ML-DSA-65 слишком велик для компактных route-кадров. Payload остаётся
PQ-стойким за счёт сессии.

## Поверхности входа

| Поверхность | Парсер | Защита |
|---|---|---|
| link handshake/data | `src/link/link.c` | AEAD, counter, version |
| session handshake/data | `src/session/session.c` | AEAD, replay window, ratchet |
| Ironwood wire | `src/route/ironwood/iw_wire.c` | bounds, varint limits, fuzz |
| UDP datagrams | `src/transport/transport_udp.c` | bounds, reassembly slots, SACK |
| QUIC | `src/transport/transport_quic.c` | ngtcp2, TLS 1.3 |
| JSON parser (API/requests) | `src/util/json.c` | depth/size limits, fuzz |
| Lua-конфиг/сценарий | `tools/jnet_config.c`, `tools/jnet_scenario.c` | sandbox без os/io/package/debug, лимит инструкций/размера, BOM |
| HTTP API | `src/api/api.c` | loopback, token, CORS allowlist, size limits |
| identity file | `src/session/identity_file.c` | Argon2id, atomic write |
| node ingress | `jnet_node_*_input()` | explicit experimental API |

## Существующие меры

- AEAD на link и session;
- монотонные counter'ы и replay window;
- подписанные announce/router info;
- bounded key cache, candidate table, TX/RX queues;
- soft rate limits: candidate, key, lookup, announce;
- blocklist и self-revocation;
- constant-time сравнение API-токена;
- CORS разрешает только loopback и private-range origins, публичные
  источники не получают `Access-Control-Allow-Origin`;
- zeroization ключей и промежуточных буферов;
- ASan/UBSan CI;
- fuzz-цели: wire, route, link, Ironwood, session, JSON, node channel, STUN;
- hardening-флаги релизной сборки: stack protector, FORTIFY, RELRO/NOW,
  NX stack (Linux), `/GS` и CFG (MSVC); отдельный CI job собирает и тестирует
  `JNET_HARDENING=ON`;
- воспроизводимые CMake-флаги и версии зависимостей.

## Известные риски

1. **UDP ACK не аутентифицирован.** Conn_id виден на проводе; on-path
   наблюдатель может инжектить ACK. Это ограничение текущего UDP-адаптера.
2. **Нет congestion control/pacing в UDP.** Окно фиксировано; flood может
   ухудшить линк. Для больших потоков — TCP/QUIC.
3. **Нет полного ICE.** Symmetric NAT требует relay или проброса порта.
4. **Маршрутные подписи Ed25519.** Нет PQ-стойкости для routing metadata.
5. **Нет глобального отзыва.** Компрометация identity без отзыва оставляет
   старый `node_id` валидным.
6. **Sybil.** jnet не решает проблему создания identity; это задача
   федерации/приложения.
7. **Metadata.** Размеры, время и участники связи видны соседям/relay.
8. **Локальный API.** Защищён loopback и токеном, но не TLS.
9. **Pre-1.0 ABI.** Публичные структуры могут меняться; `struct_size`
   защищает только config-структуры.
10. **HSM отсутствует.** Ключи находятся в памяти процесса.

## Что проверить аудитору

- корректность hybrid KEM combiner и domain separation;
- отсутствие nonce reuse в link/session/rekey;
- обработку replay/old counter и ratchet edge cases;
- bounds и integer overflow во всех парсерах;
- поведение при malformed/truncated route и Ironwood кадрах;
- подпись и проверку router info / announce;
- identity-файл: KDF-параметры, atomic save, права, обработку ошибок;
- API: постоянное время сравнения токена, CORS-политика, размеры запросов,
  отсутствие секретов в логах;
- UDP reassembly/SACK: память, переполнение, spoofed ACK;
- QUIC: конфигурация TLS, проверку сертификатов/ключей;
- rate limits: обход, starvation, влияние на легитимный трафик;
- zeroization и обработку ошибок crypto;
- hardening и release flags.

## Воспроизводимость

```sh
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DJNET_BUILD_ALL_TESTS=ON \
  -DJNET_CRYPTO_OPENSSL=ON \
  -DJNET_WARNINGS_AS_ERRORS=ON \
  -DJNET_HARDENING=ON
cmake --build build -j4
ctest --test-dir build --output-on-failure -j4
```

Или через пресет:

```sh
cmake --preset hardening
cmake --build --preset hardening
ctest --preset hardening
```

Зависимости и лицензии: OpenSSL, liboqs (опционально), libsodium
(опционально), ngtcp2 (опционально), lwIP, Ironwood, wintun. Версии
фиксируются CI и release workflow. Полный список — [dependencies.md](dependencies.md).

## Как сообщать

См. `SECURITY.md` в корне репозитория. Не открывайте публичный issue до
исправления.
