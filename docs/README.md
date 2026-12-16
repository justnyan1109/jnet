# Документация jnet

Документация разделена на три части: руководство, устройство и
безопасность. Всё остальное — исходники и тесты.

## Руководство

1. [Быстрый старт](guide/getting-started.md) — собрать и запустить.
2. [Как устроена сеть](guide/concepts.md) — узлы, маршруты, сессии, карта.
3. [C API](guide/c-api.md) — использовать jnet в приложении.
4. [Приложение-мессенджер](guide/messenger.md) — каналы, сессии, карта,
   потоки и явные пути.
5. [Lua-конфиг](guide/configuration.md) — поля, значения, генерация.
6. [Lua-сценарий запуска](guide/scenario.md) — `jnet -c`, несколько
   инстансов in-process, `instances`, SOCKS/API, `jnet.sim`.
7. [API и метрики](guide/api.md) — HTTP/Unix API, `jnetctl`, live-симуляция.
8. [Exit-узлы](guide/exit.md) — доступ в интернет и списки доступа.
9. [Приватность](guide/privacy.md) — что скрыто, что видно.
10. [Если что-то не работает](guide/troubleshooting.md).
11. [Разработка](guide/development.md) — тесты, fuzz, сборка.
12. [jnet-sim](sim/README.md) — интерактивная и live-симуляция.

## Устройство и история

- [architecture.md](architecture.md) — слои, маршрутизация, сессии, API.
- [security.md](security.md) — криптография, модель угроз, ограничения.
- [security-audit.md](security-audit.md) — scope, поверхности входа и чек-лист
  к внешнему аудиту.
- [security-audit-report-2026-12-14.md](security-audit-report-2026-12-14.md) —
  внутренний аудит: findings, fixes и открытые риски.
- [dependencies.md](dependencies.md) — зависимости, лицензии, release-упаковка.
- [performance.md](performance.md) — бюджеты, бенчмарки, profiling.
- [performance-audit-2026-12-14.md](performance-audit-2026-12-14.md) — замеры
  idle-трафика, per-message overhead, памяти и маршрутизации.
- [../SECURITY.md](../SECURITY.md) — как сообщать об уязвимостях.
- [audit-2026-12-16.md](audit-2026-12-16.md) — аудит проекта, находки и план 0.3.x.
- [plan-0.4.md](plan-0.4.md) — актуальный план развития.
- [plan.md](plan.md) — архив плана 0.2.x.
- [plan-0.3.md](plan-0.3.md) — архив плана 0.3.x: трафик, безопасность, NAT.
- [test-audit-2026-12-14.md](test-audit-2026-12-14.md) — инвентарь тестов,
  дубли, дыры и флейки.
- [architecture-audit-2026-12-14.md](architecture-audit-2026-12-14.md) —
  модульность и очередь рефакторинга.
- [esp32-plan.md](esp32-plan.md) — ESP32-C6 как нода и exit/proxy без TUN.

## Правила

- Пользовательские сценарии живут в `guide/`.
- Изменения в API и поведении сопровождаются тестом.
- Значимые решения кратко фиксируются в `architecture.md` или
  `security.md`.
- Старые отчёты, замеры и исследовательские заметки в репозиторий не
  добавляются. Для истории достаточно `CHANGELOG.md`.
