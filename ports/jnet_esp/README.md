# jnet ESP32-C6 port

Companion-only port: the ESP is **not** a full jnet node. It speaks classic
X25519/Ed25519 to one full peer over `jnet_tcp`, multiplexes streams with
JATTACH, and exposes:

- SOCKS5 on the LAN for `LAN -> jnet`;
- JATTACH incoming streams for `jnet -> LAN`, dialed through lwIP;
- optional signed JEXIT grants verified before any LAN dial.

It does not include routing, map/DHT, sessions with arbitrary peers, QUIC,
TUN, the HTTP API or the CLI tools.

## Layout

```text
ports/jnet_esp/
  CMakeLists.txt       ESP-IDF component
  Kconfig              compile-time options
  jnet_esp_port.c      time/random/NVS/identity glue
  jnet_esp_socks.c     SOCKS5 server over lwIP
  jnet_esp_attach.c    companion link + JATTACH + relay
```

Core sources compiled into the component are the reduced set:

```text
src/jnet/{status,alloc,secure,crypto,net}.c
src/crypto/mbedtls.c
src/io/io_poll.c
src/reactor/reactor_poll.c
src/link/link.c
src/transport/tcp.c
src/attach/{attach,bridge,socket}.c
src/exit/exit.c
```

`JNET_MCU=1` and `JNET_CRYPTO_MBEDTLS=1` are set by the component.

## Status LED

The on-board WS2812 (GPIO8 on DevKitC/C6-DevKit-N8) shows:

| Colour | Meaning |
|---|---|
| yellow blink | Wi-Fi connecting |
| green | Wi-Fi connected, attachment down |
| cyan | attachment established |
| blue flash | frame sent to the peer |
| green flash | frame received from the peer |
| red | Wi-Fi/attachment error |

`JNET_ESP_LED_ENABLED`, `JNET_ESP_LED_GPIO` control it.

## Status

- host-side JATTACH, JEXIT, bridge, TCP relay and signed grants are tested;
- `examples/esp32-hello` builds and links for ESP32-C6;
- `examples/esp32-attach` builds the reduced component;
- component glue and mbedTLS provider are in place.

## Build

```sh
. "$HOME/esp/esp-idf/export.sh"
idf.py set-target esp32c6
idf.py build
```

The board exposes native USB Serial/JTAG on COM6 under Windows.
