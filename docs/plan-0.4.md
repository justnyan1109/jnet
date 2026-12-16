# План 0.4: Lua-конфиг/сценарии, API, live-симуляция и публичные пиры

План развития после ревизии 2026-12-15/16. Главный принцип: **C остаётся в
data plane, Lua — в control plane**.

> Ревизия 2026-12-16: результаты полного аудита, исправления релиза 0.3.0 и
> уточнённый порядок работ — в [audit-2026-12-16.md](audit-2026-12-16.md). Lua не вызывается на пути
пакета/кадра, не участвует в crypto/link/session/route/stream/attach/exit
forwarding и не попадает на ESP/MCU.

## Сделано (2026-12-16)

- Вендорен Lua 5.4.7 (`third_party/lua`), Lua-конфиг вместо JSON:
  песочница (без `os/io/package/debug/require/load*`), `jnet.env`, лимит
  инструкций, поддержка BOM, генерация/проверка/показ конфига.
- `jnet config gen` / `jnet -genconf` пишет аннотированный Lua-конфиг в
  формате `return { seconds = 0, instances = { node1 = { ... } } }` и
  поддерживает map/массив/глобальные `a = {...}`/`instances = {...}`.
- `jnet -c config.lua [--seconds N]` — in-process сценарий через `libjnet`:
  `jnet.identity`, `jnet.instance`, `listen/connect/socks`, несколько
  инстансов в одном процессе, общий reactor/event loop, SOCKS/API/discovery;
  сценарии пишут реестр `jnet-instances.json` для live-симуляции.
- Live-симуляция реальной сети запускается из Lua-сценария: `jnet.sim{...}` /
  `jnet.sim()` и поля `sim = true` / `sim = { listen, web_root }` (в том числе
  глобальный `sim = ...`); сервер симуляции работает в том же процессе и
  event loop, отдаёт статику и `GET /api/live`.
- Multi-netstack: один `lwip_init`, маршрутизация lwIP по source IPv6;
  `JNET_BUILD_NETSTACK=ON` по умолчанию.
- `jnet tun`/`jnet stack --config` понимают `instances` (берут первый инстанс)
  и плоский формат.
- API очищен от HTML-фронтенда: только JSON/метрики/POST-команды; live-симуляция
  (`jnet-sim`/`jnet sim`) запускается отдельно, автоматически читает реестр
  инстансов через `GET /api/live`, умеет добавлять пира (`POST /v1/peers`),
  показывает трафик в байтах и список пиров (alive/dead, link/session,
  transport, RTT, ↑/↓ байты).
- Discovery v1 (`--discover`/`discovery = true`/`--no-discover`), grants на ESP,
  JATTACH/JEXIT, `jnet config gen`, Lua-сценарии — в `main`.

Отклонено/убрано: отдельный `jnet-lua`-лаунчер и Lua-модули `rules/doctor`
(CLI и запуск демонов остаются в C; Lua — конфиг и сценарий через libjnet).

## 1. Стабильность и закрытие функциональных дыр

1. **`jnet grant issue|verify|show` + e2e `jnet → LAN`**: утилита выпуска
   Ed25519-грантов (issuer key, срок, права), тест через `jnet_attach_bridge`,
   документация для ESP companion.
2. **Конфиг**:
   - `jnet config check` — рекурсивная проверка всех `instances`, строгие
     предупреждения о неизвестных полях/`--strict`;
   - общий `tools/jnet_runtime` для `jnet-stack`/`jnet-tun`/`jnet-attach`
     вместо дублирования загрузки конфига/CLI/lifecycle;
   - `--config` для `jnet-attach`, при необходимости профили конфига;
   - осознанное поведение `crypto.mode` для уже существующей identity
     (предупреждение/документация).
3. **Discovery v2**:
   - конфиг-объект (`port`, `interval_ms`, `ttl_ms`, `dest`/интерфейсы);
   - периодическое обновление списка интерфейсов и subnet-broadcast;
   - callback истечения/удаления пира, rate limit и jitter входящих beacon'ов;
   - IPv6 link-local multicast (опционально);
   - ESP companion использует beacon для автопоиска peer'а.
4. **Диагностика/UX**: `jnet status`/`doctor`, уровни и JSON-логи, reload
   безопасно изменяемых полей конфига.
5. **CI/тесты**: 32-bit job, длинный fuzz (`wire`, `route`, `session`,
   `ironwood`, `json`, `ack`, `stun`), multi-process throughput/latency
   harness, soak.

## 2. Публичные пиры (`jnet-public-peers` + `src/peers`)

Цель — как `yggdrasil-network/public-peers`, но с автоматическим выбором
ближайших/живых пиров.

- Отдельный репозиторий с JSON-манифестом (не Lua):
  `schema`, `updated`, `peers[]` (`host`, `port`, `transport`, `region`,
  `country`, `city`, `operator`, `contact`, `node_id?`, `features`), CI-валидатор,
  PR-гайд, detached-подпись maintainer-ключа (`peers.json.sig`), зеркала/self-host.
- Модуль `src/peers` (C, без TLS/HTTP в ядре): парсер/валидатор манифеста,
  кандидаты, пробер TCP-connect + jnet-handshake RTT с ограниченной
  параллельностью/timeout/jitter; скоринг EWMA RTT + success rate + штрафы,
  cooldown/backoff/гистерезис; выбор с `max_peers`, регионами, diversity
  (оператор/подсеть/регион), приоритет ручных/LAN-пиров, защита от self-id.
- Секция `public_peers` в Lua-конфиге (enabled, urls/file, refresh, timeouts,
  max_peers, regions, require_signature, trusted_keys).
- HTTPS-fetch, кэш (TTL/ETag), подпись и `jnet peers update|list|probe|test`
  — desktop-слой (libcurl/OpenSSL), не в `libjnet`/ESP; ESP получает список
  через конфиг/companion.
- Тесты: фикстуры манифеста, fake clock/probe, детерминированный выбор,
  failover, отсутствие роста idle-трафика; заметка о privacy (пробы раскрывают
  IP пиру).

## 3. Развитие Lua-сценариев

- Добавить в `jnet -c` in-process сервисы TUN/attach/exit (сейчас есть node +
  netstack/SOCKS/API/discovery).
- Opt-in control-plane хуки: `on_peer`, `on_discovered`, `on_session`,
  выбор/скоринг public peers, policy-события — только на частоте событий,
  с sandbox/лимитами и без per-packet Lua.
- `instances-file`/реестр и live-режим: развивать отображение нескольких
  инстансов, метрики трафика в байтах, действия над пирами.
- При необходимости — общие Lua-модули конфигурации/сценариев, версия API.

## 4. Релиз и эксплуатация

- Внешний аудит по `docs/security-audit.md`, фиксация ABI/wire перед 1.0,
  reproducible builds, signed releases, SBOM.
- Обновление деплоя (ноутбук/OrangePi/VPS): миграция старых JSON-конфигов
  на Lua, systemd-юниты, проверка после рестарта.
- Поддерживать актуальные `docs/guide/` и `docs/dependencies.md` при каждом
  изменении поведения.

## Ближайшие шаги

1. P0: `jnet grant` + e2e `jnet → LAN`; config check для всех `instances` +
   `--strict`; вынос `jnet_runtime`.
2. Discovery v2.
3. Публичные пиры: репозиторий/схема → `src/peers` → fetch/CLI/UI.
4. Lua-сценарии: TUN/attach/exit и control-plane хуки.
5. CI: 32-bit + длинный fuzz + multi-process бенчмарки.
