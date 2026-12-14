# jnet ESP32-C6 attach example

Builds the companion attachment endpoint:

```sh
. "$HOME/esp/esp-idf/export.sh"
cd examples/esp32-attach
idf.py set-target esp32c6
idf.py menuconfig   # Wi-Fi SSID/password, peer host/port
idf.py build
```

The component lives at `ports/jnet_esp`; it is added with
`EXTRA_COMPONENT_DIRS` by the example project.

Set `CONFIG_JNET_ESP_PEER_HOST` to the full peer's IP (lwIP DNS is not used
yet), and `CONFIG_JNET_ESP_PEER_PORT` to the peer's `--attach-listen` port.
Inbound streams are rejected unless `JNET_ESP_ALLOW_INBOUND` and
`JNET_ESP_ALLOW_TCP` are enabled and carry a valid signed JEXIT grant.

The on-board RGB LED reports status:

- yellow blink: Wi-Fi connecting;
- green: Wi-Fi connected;
- cyan: attachment established;
- blue flash: frame sent;
- green flash: frame received;
- red: error.

The GPIO is `CONFIG_JNET_ESP_LED_GPIO` (default 8) and can be disabled with
`CONFIG_JNET_ESP_LED_ENABLED=n`.
