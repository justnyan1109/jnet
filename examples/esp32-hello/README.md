# jnet ESP32-C6 hello

Minimal ESP-IDF smoke project. It proves the toolchain, target and serial
console before the jnet port is added.

Build from WSL:

```sh
. "$HOME/esp/esp-idf/export.sh"
cd examples/esp32-hello
idf.py set-target esp32c6
idf.py build
```

Flash from Windows (the board exposes native USB Serial/JTAG on COM6):

```powershell
python -m esptool --chip esp32c6 -p COM6 -b 460800 write_flash `
  0x0 build/bootloader/bootloader.bin `
  0x8000 build/partition_table/partition-table.bin `
  0x10000 build/esp32-hello.bin
```

Or use `idf.py -p COM6 flash monitor` if USB is forwarded to WSL.
