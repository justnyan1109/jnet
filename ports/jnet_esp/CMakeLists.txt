set(JNET_ROOT "${CMAKE_CURRENT_LIST_DIR}/../..")

set(JNET_SRCS
    "${JNET_ROOT}/src/jnet/status.c"
    "${JNET_ROOT}/src/jnet/alloc.c"
    "${JNET_ROOT}/src/jnet/secure.c"
    "${JNET_ROOT}/src/jnet/crypto.c"
    "${JNET_ROOT}/src/crypto/compose.c"
    "${JNET_ROOT}/src/crypto/mbedtls.c"
    "${JNET_ROOT}/src/net/net.c"
    "${JNET_ROOT}/src/io/io_poll.c"
    "${JNET_ROOT}/src/io/io_iocp.c"
    "${JNET_ROOT}/src/io/io_uring.c"
    "${JNET_ROOT}/src/util/completion.c"
    "${JNET_ROOT}/src/trace/trace.c"
    "${JNET_ROOT}/src/reactor/reactor_poll.c"
    "${JNET_ROOT}/src/wire/wire.c"
    "${JNET_ROOT}/src/wire/stream.c"
    "${JNET_ROOT}/src/profile/profile.c"
    "${JNET_ROOT}/src/session/session.c"
    "${JNET_ROOT}/src/link/link.c"
    "${JNET_ROOT}/src/transport/tcp_io.c"
    "${JNET_ROOT}/src/transport/tcp.c"
    "${JNET_ROOT}/src/attach/attach.c"
    "${JNET_ROOT}/src/attach/bridge.c"
    "${JNET_ROOT}/src/attach/socket.c"
    "${JNET_ROOT}/src/exit/exit.c"
    "${JNET_ROOT}/third_party/ed25519/add_scalar.c"
    "${JNET_ROOT}/third_party/ed25519/fe.c"
    "${JNET_ROOT}/third_party/ed25519/ge.c"
    "${JNET_ROOT}/third_party/ed25519/key_exchange.c"
    "${JNET_ROOT}/third_party/ed25519/keypair.c"
    "${JNET_ROOT}/third_party/ed25519/sc.c"
    "${JNET_ROOT}/third_party/ed25519/sha512.c"
    "${JNET_ROOT}/third_party/ed25519/sign.c"
    "${JNET_ROOT}/third_party/ed25519/verify.c"
    "jnet_esp_port.c"
    "jnet_esp_attach.c"
    "jnet_esp_config.c"
    "jnet_esp_console.c"
    "jnet_esp_socks.c"
    "jnet_esp_led.c"
    "led_strip_encoder.c"
)

idf_component_register(
    SRCS ${JNET_SRCS}
    INCLUDE_DIRS
        "."
        "${JNET_ROOT}/include"
        "${JNET_ROOT}/third_party/ed25519"
    PRIV_REQUIRES
        mbedtls
        esp_wifi
        esp_event
        esp_netif
        esp_timer
        esp_driver_rmt
        esp_common
        nvs_flash
        lwip
)

target_compile_definitions(${COMPONENT_LIB} PRIVATE
    JNET_MCU=1
    JNET_CRYPTO_MBEDTLS=1
    JNET_ESP32=1
)
