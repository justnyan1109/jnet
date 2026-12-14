# jnet ESP32-C6 attach example

Builds the companion attachment endpoint:

```sh
. "$HOME/esp/esp-idf/export.sh"
cd examples/esp32-attach
idf.py set-target esp32c6
idf.py menuconfig   # optional: compile-time defaults
idf.py build
```

The component lives at `ports/jnet_esp`; it is added with
`EXTRA_COMPONENT_DIRS` by the example project.

`CONFIG_JNET_ESP_PEER_HOST`/`PORT` and the Wi-Fi credentials are only
defaults: the USB console can rewrite them at runtime (see below).

## USB console

Open the native USB Serial/JTAG port (`COM6` on this board, 115200 8N1) and
type `help`:

```text
show                       print current settings
wifi <ssid> [password]     save Wi-Fi credentials
peer <ipv4> <port>         save the companion peer
ntp <server>               set the SNTP server
socks <port>               SOCKS5 listen port (0 disables)
socks auth <user> <pass>   require SOCKS5 authentication
socks auth off             disable SOCKS5 authentication
brightness <1-100>         set LED brightness now
allow inbound <on|off>     accept jnet -> LAN streams
allow tcp <on|off>         let inbound streams dial TCP
grant add|del <hex>        allowlist an Ed25519 grant issuer
grant list|clear           show or clear issuers
reboot                     restart the board
```

Settings are persisted in NVS, so they survive reflashing. Wi-Fi changes
need `reboot`; peer changes apply on the next reconnect; brightness, SNTP and
the allow flags apply immediately. The console echoes typed characters and
does not require a special terminal. After DHCP the board starts SNTP
(`pool.ntp.org` by default) because JEXIT grants carry Unix timestamps;
inbound streams are refused until the clock looks sane.

`CONFIG_JNET_ESP_PEER_HOST` must be an IPv4 address (lwIP DNS is not used
yet), and `CONFIG_JNET_ESP_PEER_PORT` is the peer's `--attach-listen` port.
Inbound streams are rejected unless both allow flags are on and the JEXIT
grant verifies.

## SOCKS5

The board listens on port 1080 (`socks <port>` in the console, `0` disables)
for LAN clients. With `jnet-attach --allow-tcp` running on the peer, SSH and
other TCP tools can use it directly:

```sh
JNET_SOCKS_USER=jnet JNET_SOCKS_PASS=secret \
    ssh -o ProxyCommand='python3 tools/socks5pipe.py %h %p' user@host
```

`tools/socks5pipe.py` speaks SOCKS5 to `192.168.0.95:1080`, performs the
optional username/password exchange, opens a JATTACH stream to the companion
peer and pipes stdin/stdout. Only numeric IPv4 targets are supported.

The on-board RGB LED reports status:

- yellow blink: Wi-Fi connecting;
- green: Wi-Fi connected;
- cyan: attachment established;
- blue flash: frame sent;
- green flash: frame received;
- red: error.

The GPIO is `CONFIG_JNET_ESP_LED_GPIO` (default 8), the default brightness is
`CONFIG_JNET_ESP_LED_BRIGHTNESS` (10%) and can be disabled with
`CONFIG_JNET_ESP_LED_ENABLED=n`; use `brightness` in the console to change it
without rebuilding.
