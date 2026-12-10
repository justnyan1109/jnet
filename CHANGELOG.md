# Changelog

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
- `jnet-tun`, `jnet-stack`, `jnet-socks`, `jnet-mesh`;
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
