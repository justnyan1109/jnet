# План 0.4: стабилизация, публичные пиры и Lua-конфиг/сценарии

## Статус 2026-12-16

Сделано и смержено в `main`:

- вендорен Lua 5.4.7; Lua-конфиг вместо JSON (песочница, `jnet.env`, лимит
  инструкций, BOM);
- `jnet config gen` / `jnet -genconf` генерирует аннотированный Lua-конфиг в
  формате `return { instances = { node1 = { ... } } }` (поддержаны map,
  массив, глобальные `a = {...}`/`instances = {...}`);
- `jnet -c config.lua [--seconds N]` — in-process сценарий через `libjnet`:
  `jnet.identity`, `jnet.instance`, методы `listen/connect/socks`, несколько
  инстансов в одном процессе, общий event loop, SOCKS/API/discovery;
- multi-netstack: один `lwip_init`, маршрутизация по source IPv6;
- утилита `jnet` сама разбирает `instances` (первый инстанс) для
  `jnet tun/stack --config`.

Отклонено/убрано: отдельный `jnet-lua`-лаунчер и Lua-модули `rules/doctor`
(высокоуровневые правила и запуск демонов остаются в C/CLI; Lua — конфиг и
сценарий через libjnet).

Дальше (актуальный порядок): P0-фиксы (`jnet config check --strict`,
unknown-field warnings, `jnet_runtime`, `jnet grant` + e2e `jnet → LAN`),
discovery v2, публичные пиры (`jnet-public-peers` + `src/peers`), затем
opt-in Lua-хуки/плагины поверх C API без per-packet Lua.

---

План после ревизии проекта 2026-12-15. Делим работу на две части:

- **Стабильная ветка (`dev` / `main`)** — багфиксы, UX, производительность,
  публичные пиры на C. Всё, что можно катить без риска для ядра.
- **Экспериментальная ветка `exp/lua`** — Lua-лаунчер, Lua-конфиг, правила
  и высокоуровневые модули. Ветка отдельная, с feature-флагом и отдельным
  CI; в `main` попадает только после замеров и проверки безопасности.

Главный принцип: **C остаётся в data plane, Lua — в control plane**.
Lua не вызывается на пути пакета/кадра, не участвует в crypto/link/session/
route/stream/attach/exit forwarding и не попадает на ESP/MCU.

---

## 1. Что показал обзор проекта

Сильные стороны:

- понятные слои `crypto → link → session → route/node → transport`;
- хорошее покрытие тестами: 69 fast, 80 full Linux, 69 Windows, ASan/UBSan,
  fuzz-цели, MCU-профиль;
- свежий аудит безопасности и hardening-сборки;
- рабочий ESP companion, discovery и генератор конфига;
- конфиг уже покрывает маршрутизацию, транспорт, crypto, лимиты и тайминги.

Что стоит поправить/улучшить (конкретика из ревизии):

### P0 — баги и функциональные дыры

1. **`jnet config show` печатает строки без JSON-экранирования.**
   На Windows-путях (`C:\...`) и кавычках вывод становится невалидным JSON.
   Нужен общий JSON-escape helper + тест с `\`, `"`, управляющими символами.
2. **`jnet config check` молча игнорирует неизвестные поля.**
   В плане обещано предупреждение. Добавить warning + `--strict` (ошибка на
   неизвестное поле) и тест.
3. **Дублирование runtime/CLI/конфига в `jnet-stack.c` и `jnet-tun.c`.**
   Пре-скан `--config`, разбор флагов, reactor/node/identity/discovery
   повторяются. У `jnet-attach` вообще нет `--config`. Вынести общий
   `tools/jnet_runtime.{c,h}` (загрузка конфига, CLI-оверрайды, создание
   node/reactor, discovery, lifecycle). Это уменьшит расхождение поведения.
4. **Нет утилиты выпуска grant'ов и сквозного теста `jnet → LAN`.**
   ESP-часть проверена, но цепочка «второй jnet-узел → peer → ESP → LAN»
   не прогонялась. Сделать `jnet grant issue|verify|show` (issuer key,
   подпись Ed25519, срок/права), интеграционный тест через
   `jnet_attach_bridge`/JATTACH и документацию.
5. **Discovery v1 ограничен.**
   - адреса интерфейсов собираются один раз при создании (Wi-Fi roaming /
     смена интерфейса ломает поиск до перезапуска);
   - нет конфиг-объекта (только bool/`--discover`), нельзя задать порт,
     интервал, TTL, интерфейсы, статические адреса;
   - нет callback'а удаления/истечения пира и уведомления при вытеснении
     из таблицы;
   - нет rate limit на входящие beacon'ы и jitter;
   - IPv4 broadcast only, нет IPv6 link-local multicast;
   - ESP companion пока не использует discovery для автопоиска peer'а.
   Сделать `discovery` объектом конфига, периодическое обновление
   интерфейсов, expiry callback, лимит на источник; ESP-интеграцию — позже.
6. **`crypto.mode` влияет только на новую identity и только в stack/tun.**
   Нужно явно задокументировать (существующая identity хранит свой sig_alg)
   и добавить проверку/предупреждение при несовместимости; не забыть
   расширить на другие tools, если они начнут читать конфиг.

### P1 — UX, наблюдаемость, производительность

- **Единый CLI-опыт:** `jnet status`, `jnet doctor` (проверка identity,
  crypto provider, портов, firewall/discovery, API), `--log-level`,
  опциональные JSON-логи. Сейчас есть только набор подкоманд.
- **Профили конфига:** общий JSON содержит ключи tun/stack/attach, часть
  из них игнорируется конкретным демоном. Добавить `scope` у полей,
  валидацию «лишнего» для профиля и `jnet config gen --profile tun|stack`.
- **Reload конфига:** безопасное применение изменяемых полей (peers,
  rate limits, discovery, public peers) без рестарта; неизменяемые поля
  (identity, listen, crypto) требуют рестарта и сообщают об этом.
- **Бенчмарки:** добавить воспроизводимый multi-process harness
  (throughput/latency/idle CPU/RSS) для TCP/UDP/QUIC и Lua-обвязки;
  зафиксировать baseline в `docs/performance.md`.
- **32-bit / длинный fuzz:** открытые пункты из `plan-0.3.md` — job для
  32-bit и 24h fuzz wire/route/session.
- **Windows-установка:** helper для firewall-правил и службы/автозапуска
  (высокоуровнево можно сделать в Lua-модуле, см. раздел 4).

---

## 2. Публичные пиры (отдельный модуль + отдельный репозиторий)

Цель: как `yggdrasil-network/public-peers`, но с автоматическим выбором
ближайших/живых пиров и безопасным fallback'ом.

### 2.1 Репозиторий `jnet-public-peers`

- Отдельный git-репозиторий, формат — валидируемый JSON (не Lua!),
  например `peers.json`:
  ```json
  {
    "schema": 1,
    "updated": "2026-12-15T00:00:00Z",
    "peers": [
      {
        "host": "peer.example.org",
        "port": 7500,
        "transport": "tcp",
        "region": "eu",
        "country": "DE",
        "city": "Nuremberg",
        "operator": "example",
        "contact": "ops@example.org",
        "node_id": "<optional 64-hex>",
        "features": ["tcp", "udp"]
      }
    ]
  }
  ```
- CI репозитория: JSON Schema/скрипт проверки (дубли, порты, имена,
  private IP, длина полей), PR-шаблон/гайд для операторов, периодический
  smoke-probe (TCP connect / jnet handshake) с отчётом, а не жёстким
  блоком PR.
- Подпись манифеста: detached Ed25519/ML-DSA подпись maintainer-ключа
  (`peers.json.sig`), ключ и fingerprint опубликованы в репо/доках.
  HTTPS + подпись; клиент умеет `require_signature` и pin ключей.
- Зеркала/self-host: конфиг допускает несколько URL и локальный файл/кэш;
  репозиторий не является trust anchor — аутентификация всё равно в
  link handshake.

### 2.2 Модуль `src/peers` (C, без TLS/HTTP)

- Парсер/валидатор манифеста, кандидаты с метаданными и статистикой.
- Пробер: ограниченная параллельность, timeout, jitter, backoff;
  метрика — TCP connect RTT + RTT установленного jnet-линка/handshake
  (ICMP не нужен, работает за NAT и без root).
- Скоринг: EWMA RTT + success rate − штраф за неудачи; cooldown;
  гистерезис, чтобы не дёргать лучший пир каждые 30 секунд.
- Выбор: `max_peers`, регионы, разнообразие (лимит на оператора/подсеть/
  регион), приоритет ручных и LAN-пиров; защита от self-node_id;
  опциональная проверка `node_id` из манифеста после handshake.
- Конфиг:
  ```json
  "public_peers": {
    "enabled": true,
    "urls": ["https://..."],
    "file": "",
    "refresh_seconds": 3600,
    "probe_timeout_ms": 1500,
    "probe_interval_seconds": 120,
    "max_peers": 8,
    "regions": [],
    "require_signature": true,
    "trusted_keys": []
  }
  ```
- Сеть/HTTPS — отдельный слой: desktop tool/лаунчер (libcurl или OpenSSL
  HTTPS), кэш с TTL/ETag, оффлайн-файл; `libjnet` и ESP остаются без
  fetcher'а. ESP получает список через конфиг/companion, не качает сам.
- CLI: `jnet peers update|list|probe|test [--json]`.
- Тесты: фикстуры манифеста, fake clock/probe, детерминированный выбор,
  failover при пропаже лучшего пира, отсутствие роста idle-трафика.

---

## 3. Lua: границы и архитектура

### 3.1 Рекомендуемая схема

- **Тонкий C-host лаунчера** `jnet` (или `jnet-lua`): встраивает
  вендоренный Lua 5.4 (не LuaJIT на первом этапе), отдаёт примитивы:
  spawn/process supervision, fs/env, JSON, логирование, сокеты/таймеры,
  version/platform, вызов C-демонов.
- **Скрипты отдельно:** `share/jnet/lua/*.lua` (CLI-команды, help,
  completion, конфиг, doctor, public peers, правила). Меняются без
  пересборки C. C-хост пересобирается редко.
- **C-демоны остаются отдельными бинарниками:** `jnet-daemon`,
  `jnet-stack`, `jnet-attach`, `jnet-socks` + `libjnet`. Они не тянут Lua
  в data plane и запускаются лаунчером или напрямую (systemd/Windows).
- **Два уровня доверия Lua:**
  1. *Лаунчер/CLI* — доверенный пользовательский код, полные возможности
     (запуск процессов, файлы, сеть);
  2. *Конфиг/плагины/правила* — sandbox: без `os.execute`, `io`, `ffi`,
     `package.loadlib`; whitelisted модули, лимиты инструкций/памяти/
     времени, явные capability-разрешения.
- **Feature-флаг:** `JNET_WITH_LUA=ON|OFF`, по умолчанию OFF в core/ESP и
  CI-матрице; отдельная сборка/CI для `exp/lua`. Lua не попадает на MCU.

### 3.2 Конфиг

- **JSON остаётся каноническим форматом** (быстрый парсер, стабильная
  схема, тесты, `config gen`, API, внешние инструменты).
- **Lua-фронтенд:** `config.lua` возвращает таблицу; лаунчер/опциональная
  `libjnetlua` прогоняет её через тот же валидатор и превращает в
  нормализованный JSON. Поддержать `include`, вычисляемые значения,
  доступ к env через явный helper.
- `jnet config check|show|render|gen` понимают `.json` и `.lua`
  (для `.lua` рендер в JSON доступен для отладки).
- Схема/дефолты/диапазоны — единый источник (таблица схемы), чтобы
  генератор, валидатор, `show` и Lua-шаблоны не расходились.
- Демоны принимают Lua-конфиг либо через `libjnetlua` (опционально), либо
  лаунчер рендерит JSON и передаёт демону; для systemd можно оставить
  JSON-конфиг или собрать демон с Lua-фронтендом.

### 3.3 Что можно вынести в Lua

Хорошие кандидаты (control plane, редкие вызовы, нет per-packet пути):

1. **Лаунчер/CLI:** команды, help, completion, `status`, `doctor`,
   управление дочерними демонами, логи, `peers`-команды, обновление.
2. **Конфиг:** шаблоны, include/merge, вычисления, миграции, проверки
   профилей, генерация примеров.
3. **Публичные пиры:** политика скоринга/выбора/разнообразия по таблице
   статистики от C-пробера (сам пробер/таймеры/сеть — в C).
4. **Правила и OS-интеграция:**
   - регистрация TUN (`ip tuntap`, маршруты, Windows wintun/route);
   - firewall/NAT/port-forwarding (nft/iptables/netsh/Windows Firewall);
   - правила портов/адресов/доменов, exit/grant ACL;
   - Lua возвращает **декларативные правила**, C компилирует их в
     массивы/таблицы и применяет в hot path; Lua не вызывается на каждом
     пакете/соединении;
   - OS-команды выполняются через argv-API (без `sh -c` со склейкой
     строк), с dry-run, идемпотентностью, проверкой прав и rollback.
5. **Политики и автоматизация:** auto-connect/discovery policy, выбор
   пиров, лимиты, обработчики событий (`on_peer`, `on_session`,
   `on_grant`, webhooks/уведомления), maintenance-скрипты.
6. **Доп. UI/API-расширения:** дашборд/дополнительные control-endpoints
   как плагин лаунчера; основной HTTP API остаётся в C.

### 3.4 Что обязано остаться в C

- crypto, wire-кодеки, link/session, routing/Ironwood, transports, streams,
  node core, attach/exit/SOCKS relay, netstack/TUN packet loop;
- discovery-цикл, проберы/таймеры/сеть, HTTP API core;
- любые проверки на каждый пакет/кадр/поток; MCU/ESP целиком.

### 3.5 Правила производительности и безопасности

- Ноль Lua-вызовов в data plane; правила/решения компилируются в C-структуры.
- Hook'и — только на control/event частоте, с rate limit и timeout.
- Ошибка плагина отключает плагин, а не демон; ошибка конфига на старте —
  отказ запуска; reload атомарный с rollback.
- Бенчмарки с Lua и без: throughput/latency/idle CPU/RSS не хуже baseline
  (допуск фиксируем в тесте).
- Публичные данные (public-peers JSON) никогда не исполняются как Lua;
  Lua-модули из внешних источников — только sandbox + явное разрешение.

---

## 4. Порядок работ и acceptance

### Этап 0 — стабильность (ветка `dev`)

1. JSON-escape в `config show`, unknown-field warnings/`--strict`, тесты.
2. Вынести `tools/jnet_runtime`, добавить `--config` в `jnet-attach`.
3. `jnet grant issue|verify|show` + сквозной e2e `jnet → LAN`.
4. Discovery: конфиг-объект, refresh интерфейсов, expiry/removal callback,
   rate limit/jitter, тесты; ESP-интеграцию — отдельным шагом.
5. `jnet status`/`doctor`, базовые JSON-логи/уровни.
6. 32-bit CI + 24h fuzz job (если ещё не закрыто).

Acceptance: все тесты зелёные; e2e grant проходит; конфиг проходит
`check --strict`; discovery переживает смену интерфейса/истечение пиров.

### Этап 1 — публичные пиры (ветка `dev`)

1. Репозиторий `jnet-public-peers`: схема, CI-валидатор, PR-гайд, подпись.
2. `src/peers`: парсер, кандидаты, пробер, скоринг, выбор, конфиг, тесты.
3. Fetch-слой desktop + кэш + подпись + `jnet peers` CLI.
4. Документация и security/privacy заметка (пробы раскрывают IP пиру).

Acceptance: оффлайн-фикстуры и fake-probe тесты; live-тест выбирает
самый быстрый из локальных пиров; failover; нет регрессии throughput/idle.

### Этап 2 — Lua-фундамент (ветка `exp/lua`)

1. Вендоренный Lua 5.4 + тонкий C-host `jnet-lua`/`jnet`, загрузка
   `share/jnet/lua`, базовые bindings, `version/help/config`.
2. Lua-конфиг: sandbox, схема, `config check/show/render/gen` для `.lua`.
3. Перенос CLI-лаунчера и части команд из C в Lua-скрипты; C-демоны не
   трогаем; fallback на старый C CLI на время перехода.
4. Модуль OS-правил: TUN/routes/firewall/port rules через декларативные
   таблицы + host spawn (dry-run/rollback), C-компиляция правил для daemon.
5. Плагин политики public peers (скоринг/выбор) поверх C-статистики.

Acceptance: скрипты обновляются без пересборки; e2e тесты лаунчера;
sandbox-тесты (запрет os/io/ffi, лимиты); бенчмарки без регрессии;
сборка без Lua (`JNET_WITH_LUA=OFF`) не меняется.

### Этап 3 — стабилизация эксперимента

- Сравнить производительность/размер/UX с C-версией.
- Проверить Windows/Linux упаковку, systemd/службы, права/rollback.
- Решить, что переносить в `main` (тонкий лаунчер/конфиг/правила), а что
  оставить opt-in экспериментом.

---

## 5. Ветки и CI

- `dev` / `main` — только стабильные C-изменения и public peers C-core.
- `exp/lua` — ветка от `dev` под Lua-лаунчер/конфиг/правила/плагины;
  периодически rebase на `dev`; в `main` не мержится до прохождения
  этапа 3.
- `JNET_WITH_LUA=OFF` по умолчанию; отдельный CI job для Lua-сборки и
  sandbox/бенчмарк-тестов; MCU/ESP сборки без Lua.

## 6. Ближайшие шаги

1. P0-фиксы конфига (`JSON escape`, `--strict`) и `jnet_runtime`.
2. `jnet grant` + e2e `jnet → LAN`.
3. Discovery v2 (конфиг + refresh + callbacks).
4. Публичные пиры: репозиторий/схема → C-модуль → fetch/CLI.
5. Параллельно на `exp/lua`: spike лаунчера + Lua-конфиг на минимальном
   наборе команд, замеры и сравнение.
