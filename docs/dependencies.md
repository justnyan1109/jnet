# Зависимости и лицензии

Список для аудита и release-проверки. Версии системных библиотек фиксируются
CI-образом и release workflow, а не lock-файлом.

## Обязательные

| Компонент | Версия | Назначение | Лицензия |
|---|---|---|---|
| C compiler (GCC/Clang/MSVC) | C17 | сборка | системная |
| CMake | >= 3.20 | сборка | BSD-3-Clause |
| OpenSSL | >= 3.0, для ML-KEM/ML-DSA — 3.5+ | crypto backend | Apache-2.0 |
| pthread/ws2_32 | системные | потоки/сокеты | системная |

## Опциональные

| Компонент | Версия | Условие | Лицензия |
|---|---|---|---|
| liboqs | актуальная из CI | `JNET_CRYPTO_LIBOQS=ON` | MIT |
| libsodium | актуальная | `JNET_CRYPTO_LIBSODIUM=ON` | ISC |
| mbedTLS | 3.6+ | `JNET_CRYPTO_MBEDTLS=ON` (ESP/MCU) | Apache-2.0 |
| ngtcp2 + ngtcp2_crypto_ossl | актуальная | QUIC, `JNET_QUIC=AUTO/ON` | MIT |
| liburing | актуальная | `JNET_IO_URING=ON` | LGPL-2.1/MIT |

QUIC не является жёсткой зависимостью: при отсутствии ngtcp2 сборка
продолжается без QUIC, если `JNET_QUIC` не равен `ON`.

## Vendored/third_party

| Компонент | Назначение | Лицензия |
|---|---|---|
| `third_party/lwip` | userspace netstack (submodule) | BSD-3-Clause |
| `third_party/wintun` | Windows TUN (submodule) | GPL-2.0 + prebuilt license |
| `third_party/ed25519` | Ed25519 ref10 для mbedTLS/ESP | zlib |
| `third_party/lua` | Lua 5.4.7 (вендорен) | MIT |

C-порт Ironwood находится в `src/route/ironwood/` и распространяется под
MPL-2.0; текст лицензии и copyright лежат рядом с исходниками. Go-сабмодуль
`third_party/ironwood` не используется сборкой и удалён.

`wintun.dll` не входит в релизный архив: пользователь скачивает его с
официального сайта. Это указано в `WINTUN.txt` пакета.

## Что упаковывается в релиз

- Linux: `jnet*`, `libngtcp2*`, `libssl*`, `libcrypto*`, rpath `$ORIGIN`,
  лицензии зависимостей;
- Windows: `jnet*.exe`, `libcrypto-*.dll`, `libssl-*.dll`, `libngtcp2*.dll`,
  лицензии;
- liboqs в релиз не упаковывается: release использует системный/CI-провайдер.

## Проверка версий

```sh
cmake --version
cc --version
openssl version
pkg-config --modversion libngtcp2 2>/dev/null || true
pkg-config --modversion liboqs 2>/dev/null || true
git submodule status
```

## SBOM

Формального SPDX/CycloneDX SBOM пока нет. Для аудита используйте таблицы
выше и вывод `git submodule status` + `pkg-config --modversion`. Добавление
SBOM-генератора — отдельная задача этапа 1.0.
