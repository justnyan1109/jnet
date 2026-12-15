# jnet ESP32-C6 port

Companion-only port: the ESP is **not** a full jnet node. It speaks classic
X25519/Ed25519 to one full peer over `jnet_tcp`, multiplexes streams with
JATTACH, and exposes:

- SOCKS5 on the LAN for `LAN -> jnet` (optional user/password, IPv4
  CONNECT only);
- JATTACH incoming streams for `jnet -> LAN`, dialed through lwIP;
- optional signed JEXIT grants verified before any LAN dial.

It does not include routing, map/DHT, sessions with arbitrary peers, QUIC,
TUN, the HTTP API or the CLI tools.

## Layout

```text
ports/jnet_esp/
  CMakeLists.txt       ESP-IDF component
  Kconfig              compile-time defaults
  jnet_esp_port.c      Wi-Fi/lwIP bring-up, NVS identity
  jnet_esp_config.c    runtime settings in NVS
  jnet_esp_console.c   USB Serial/JTAG command console
  jnet_esp_attach.c    companion link + JATTACH + relay
  jnet_esp_grants.c    issuer allowlist + replay cache in NVS
  jnet_esp_socks.c     SOCKS5 listener over JATTACH
  jnet_esp_led.c       WS2812 status LED
```

Core sources compiled into the component are the reduced set:

```text
src/jnet/{status,alloc,secure,crypto}.c
src/crypto/{compose,mbedtls}.c
src/net/net.c
src/io/{io_poll,io_iocp,io_uring}.c
src/util/completion.c
src/trace/trace.c
src/reactor/reactor_poll.c
src/wire/{wire,stream}.c
src/profile/profile.c
src/session/session.c
src/link/link.c
src/transport/{tcp_io,tcp}.c
src/attach/{attach,bridge,socket}.c
src/exit/exit.c
third_party/ed25519/*.c
```

`JNET_MCU=1` and `JNET_CRYPTO_MBEDTLS=1` are set by the component.

## Memory

`JNET_MCU` also shrinks the link layer: 4 KiB handshake, 2 KiB payload and a
2304-byte frame. The host keeps the 16 KiB/67 KiB limits. HELLO and ACCEPT
carry the sender's `max_payload`, so two peers settle on the smaller value
(a 67 KiB host talking to a 2 KiB ESP sends 2 KiB frames) and
`jnet_tcp_conn_send` chunks larger writes. The attach task uses a 64 KiB
stack because the link handshake keeps a `jnet_identity` (~15 KiB) and frame
buffers on the stack; the system event task needs at least 6144 bytes for the
DHCP IP event.

JATTACH streams use a 16 KiB window (16 KiB rx/tx buffers) and the board
runs FreeRTOS at 1000 Hz with Wi-Fi power save disabled. Measured with four
parallel SSH sessions: ~310 KiB/s through the SOCKS relay, ~140 KiB of free
heap while a relay is active.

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

`JNET_ESP_LED_ENABLED`, `JNET_ESP_LED_GPIO` and `JNET_ESP_LED_BRIGHTNESS`
(percent, default 10) control it. Brightness can be changed at runtime.

## Runtime configuration

The native USB Serial/JTAG console (115200 8N1) provides:

| Command | Effect |
|---|---|
| `show` | print the current settings |
| `wifi <ssid> [password]` | save Wi-Fi credentials (reboot to apply) |
| `peer <ipv4> <port>` | save the companion peer (next reconnect) |
| `ntp <server>` | set the SNTP server and restart sync |
| `socks <port>` | set the SOCKS5 listen port (0 disables) |
| `socks auth <user> <pass>` | require SOCKS5 username/password |
| `socks auth off` | disable SOCKS5 authentication |
| `brightness <1-100>` | set LED brightness immediately |
| `allow inbound <on\|off>` | accept `jnet -> LAN` streams |
| `allow tcp <on\|off>` | let inbound streams dial TCP |
| `grant add\|del <hex>` | allowlist/remove an Ed25519 grant issuer |
| `grant list\|clear` | show or clear allowlisted issuers |
| `reboot` | restart the board |

Everything is stored in NVS and survives reflashing; the Kconfig values are
only the initial defaults. The password is kept in plaintext NVS for now, so
NVS encryption is still on the hardening list.

## SOCKS5

`jnet_esp_socks.c` listens on `CONFIG_JNET_ESP_SOCKS_PORT` (default 1080,
`0` disables it). It accepts the greeting (no-auth, or RFC 1929
username/password when configured with `socks auth`) and a CONNECT request
for an IPv4 address or a domain name, opens a JATTACH stream to the peer
with that target and relays bytes both ways. Domain names are resolved by
the peer (ATYP=3); IPv6 is rejected (the jnet socket layer is IPv4-only).

The peer must allow the dial (`jnet-attach --allow-tcp`) until the ESP
requests are forwarded to a real jnet exit node. Example from the LAN:

```sh
JNET_SOCKS_USER=jnet JNET_SOCKS_PASS=secret \
    ssh -o ProxyCommand='python3 tools/socks5pipe.py %h %p' jnet-opi
```

The link uses the poll/readiness reactor on the ESP
(`use_readiness = 1`); the completion `io_poll` path stalled the attach
task after the handshake.

## Resilience

The attach task beats a heartbeat every loop; the LED task reboots the
board if it stalls for more than 60 seconds. Peer connects are
non-blocking with a 5 s deadline and a 2 s retry, so an unreachable peer
never blocks SOCKS or the console. A link keepalive is sent every 30 s
and `show` reports link state, connect count, loop count/age and frame
counters.

## Grants for jnet -> LAN

`jnet_attach_grant_verify()` only checks that a grant is correctly signed
by the key it carries; the grant is self-signed, so it proves nothing on
its own. Before dialing, the ESP now also requires:

- the grant target and port to match the requested stream;
- the signing key to be in the NVS issuer allowlist (up to 8 keys);
- a fresh timestamp and an unseen `(issuer, nonce, timestamp)` triple
  (32-entry replay cache, persisted in NVS so replays are caught across
  reboots).

Provision an issuer from the console with its 64-hex-character Ed25519
public key:

```text
grant add 89975bc4ac3fffe4bf01501d0fde19f54be441bd2de39ccf9d5152cc77c3eb43
grant list
grant del <hex>
grant clear
```

Inbound streams are still disabled unless `allow inbound on` and
`allow tcp on` are set.

## Status

- host-side JATTACH, JEXIT, bridge, TCP relay and signed grants are tested;
- `examples/esp32-hello` builds and links for ESP32-C6;
- `examples/esp32-attach` builds and runs on the ESP32-C6-DevKit-N8: Wi-Fi
  bring-up, NVS identity, status LED, USB console and the peer retry loop are
  verified on hardware (2026-12-14);
- SOCKS5 over JATTACH relays real SSH sessions from the LAN through the
  companion peer (verified against an OrangePi and a VPS), including four
  parallel sessions and domain targets;
- SNTP keeps the grant clock in sync after DHCP;
- grants for `jnet -> LAN` are bound to the target and require an
  allowlisted issuer plus a replay check;
- NVS encryption and a persistent replay cache are still to be
  implemented.

## Build

```sh
. "$HOME/esp/esp-idf/export.sh"
idf.py set-target esp32c6
idf.py build
```

The board exposes native USB Serial/JTAG on COM6 under Windows.
