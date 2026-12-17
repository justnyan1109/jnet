cmake_minimum_required(VERSION 3.20)

project(jnet VERSION 0.3.4 LANGUAGES C)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    # Debug builds are not needed for the normal test/bench loop and are
    # several times slower. Explicit -DCMAKE_BUILD_TYPE=Debug still works.
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(JNET_BUILD_TESTS "Build unit and simulation tests" ON)
option(JNET_BUILD_ALL_TESTS "Build extra and slow integration tests" OFF)
option(JNET_USE_CCACHE "Use ccache for C compilations when available" ON)
option(JNET_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(JNET_SANITIZE "Enable ASan/UBSan on GCC/Clang" OFF)
option(JNET_HARDENING "Enable compiler/linker hardening flags" OFF)
option(JNET_CRYPTO_OPENSSL "Build the OpenSSL EVP crypto backend" ON)
option(JNET_CRYPTO_LIBOQS "Build the liboqs post-quantum backend" OFF)
option(JNET_CRYPTO_LIBSODIUM "Build the libsodium classic backend" OFF)
option(JNET_CRYPTO_MBEDTLS "Build the mbedTLS classic backend" OFF)
set(JNET_MBEDTLS_DIR "" CACHE PATH "mbedTLS source/build prefix for host builds")
option(JNET_BUILD_TOOLS "Build demo tools" ON)
option(JNET_BUILD_NETSTACK "Build jnet-stack (userspace lwIP netstack)" ON)
option(JNET_BUILD_FUZZERS "Build libFuzzer targets (Clang)" OFF)
option(JNET_IO_URING "Build the liburing io_uring backend (Linux only)" OFF)
option(JNET_MCU "Build the reduced microcontroller profile" OFF)
if(JNET_MCU)
    add_compile_definitions(JNET_MCU=1)
    set(JNET_QUIC OFF CACHE STRING "QUIC transport (disabled by JNET_MCU)" FORCE)
    set(JNET_TLS OFF CACHE STRING "TLS transport (disabled by JNET_MCU)" FORCE)
    set(JNET_BUILD_NETSTACK OFF CACHE BOOL "netstack (disabled by JNET_MCU)" FORCE)
    set(JNET_IO_URING OFF CACHE BOOL "io_uring (disabled by JNET_MCU)" FORCE)
endif()
set(JNET_QUIC "AUTO" CACHE STRING
    "Build the ngtcp2-based QUIC transport (AUTO, ON, OFF)")
set_property(CACHE JNET_QUIC PROPERTY STRINGS AUTO ON OFF)
set(JNET_TLS "AUTO" CACHE STRING
    "Build the OpenSSL TLS 1.3 outer transport (AUTO, ON, OFF)")
set_property(CACHE JNET_TLS PROPERTY STRINGS AUTO ON OFF)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(JNET_USE_CCACHE AND NOT MSVC)
    find_program(JNET_CCACHE_PROGRAM ccache)
    if(JNET_CCACHE_PROGRAM)
        set(CMAKE_C_COMPILER_LAUNCHER ${JNET_CCACHE_PROGRAM})
    endif()
endif()

# clock_gettime/CLOCK_MONOTONIC are POSIX, not ISO C. glibc hides them under
# -std=c17 unless the feature-test macro is set.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_compile_definitions(_POSIX_C_SOURCE=200809L)
endif()

add_library(jnet
    src/app/app.c
    src/attach/attach.c
    src/attach/bridge.c
    src/attach/socket.c
    src/discovery/discovery.c
    src/exit/exit.c
    src/jnet/abi.c
    src/jnet/status.c
    src/jnet/alloc.c
    src/jnet/address.c
    src/jnet/crypto.c
    src/api/api.c
    src/api/api_http.c
    src/api/api_state.c
    src/api/api_metrics.c
    src/api/api_control.c
    src/util/json.c
    src/crypto/compose.c
    src/jnet/secure.c
    src/jnet/route.c
    src/route/ironwood/iw_wire.c
    src/route/ironwood/iw_bloom.c
    src/route/ironwood/route_iw.c
    src/route/ironwood/route_iw_full.c
    src/route/ironwood/route_iw_mesh.c
    src/route/mesh/route_mesh.c
    src/jnet/route_tree.c
    src/session/session.c
    src/session/identity_file.c
    src/profile/profile.c
    src/trace/trace.c
    src/io/io_poll.c
    src/io/io_iocp.c
    src/io/io_uring.c
    src/link/link.c
    src/locator/flood.c
    src/locator/dht_locator.c
    src/net/net.c
    src/net/stun.c
    src/node/node.c
    src/node/node_nat.c
    src/node/node_stream.c
    src/node/node_delivery.c
    src/node/node_session.c
    src/node/node_policy.c
    src/node/node_map.c
    src/node/node_link.c
    src/node/node_ingress.c
    src/node/node_rate.c
    src/node/node_config.c
    src/node/node_getters.c
    src/node/node_channel.c
    src/node/node_lifecycle.c
    src/node/node_route.c
    src/node/node_tick.c
    src/node/node_control.c
    src/node/node_event.c
    src/sim/sim.c
    src/util/bloom.c
    src/util/completion.c
    src/util/dht.c
    src/util/dht_lookup.c
    src/util/dht_msg.c
    src/transport/tcp.c
    src/transport/tcp_client.c
    src/transport/tcp_io.c
    src/transport/transport.c
    src/transport/transport_tcp.c
    src/transport/transport_udp.c
    src/reactor/reactor_poll.c
    src/wire/wire.c
    src/wire/stream.c
    src/tun/tun.c
)

if(JNET_CRYPTO_MBEDTLS)
    target_sources(jnet PRIVATE
        src/crypto/mbedtls.c
        third_party/ed25519/add_scalar.c
        third_party/ed25519/fe.c
        third_party/ed25519/ge.c
        third_party/ed25519/key_exchange.c
        third_party/ed25519/keypair.c
        third_party/ed25519/sc.c
        third_party/ed25519/sha512.c
        third_party/ed25519/sign.c
        third_party/ed25519/verify.c
    )
    target_include_directories(jnet PRIVATE third_party/ed25519)
    target_compile_definitions(jnet PRIVATE JNET_CRYPTO_MBEDTLS=1)
    if(NOT MSVC)
        set_source_files_properties(
            third_party/ed25519/add_scalar.c
            third_party/ed25519/fe.c
            third_party/ed25519/ge.c
            third_party/ed25519/key_exchange.c
            third_party/ed25519/keypair.c
            third_party/ed25519/sc.c
            third_party/ed25519/sha512.c
            third_party/ed25519/sign.c
            third_party/ed25519/verify.c
            PROPERTIES COMPILE_OPTIONS "-w")
    endif()
    if(JNET_MBEDTLS_DIR)
        target_include_directories(jnet PRIVATE ${JNET_MBEDTLS_DIR}/include)
        if(EXISTS "${JNET_MBEDTLS_DIR}/build-host/library/libmbedcrypto.a")
            target_link_libraries(jnet PRIVATE
                "${JNET_MBEDTLS_DIR}/build-host/library/libmbedcrypto.a"
                "${JNET_MBEDTLS_DIR}/build-host/library/libmbedtls.a")
        else()
            target_link_libraries(jnet PRIVATE mbedcrypto mbedtls)
        endif()
    endif()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_sources(jnet PRIVATE src/tun/tun_linux.c)
    target_sources(jnet PRIVATE src/route_os/route_os_linux.c)
elseif(WIN32)
    target_sources(jnet PRIVATE src/tun/tun_windows.c)
    target_sources(jnet PRIVATE src/route_os/route_os_windows.c)
    target_include_directories(jnet PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/wintun/api
    )
else()
    target_sources(jnet PRIVATE src/tun/tun_stub.c)
    target_sources(jnet PRIVATE src/route_os/route_os_stub.c)
endif()
target_sources(jnet PRIVATE src/route_os/route_os_common.c)

if(WIN32)
    target_link_libraries(jnet PRIVATE ws2_32 advapi32 winmm iphlpapi)
    if(NOT MSVC)
        # wintun.h uses MSVC #pragma warning and GetProcAddress casts trip
        # -Wcast-function-type; both are expected for a runtime-loaded DLL.
        set_source_files_properties(src/tun/tun_windows.c PROPERTIES
            COMPILE_OPTIONS "-Wno-unknown-pragmas;-Wno-cast-function-type")
    endif()
endif()

target_include_directories(jnet
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

if(JNET_CRYPTO_OPENSSL)
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto SSL)
    target_sources(jnet PRIVATE src/crypto/openssl.c)
    target_link_libraries(jnet PRIVATE OpenSSL::Crypto)
    target_compile_definitions(jnet PRIVATE JNET_CRYPTO_OPENSSL=1)
endif()

set(JNET_TLS_BUILT OFF)
if(NOT JNET_TLS STREQUAL "OFF")
    if(NOT JNET_CRYPTO_OPENSSL)
        if(JNET_TLS STREQUAL "ON")
            message(FATAL_ERROR "JNET_TLS requires JNET_CRYPTO_OPENSSL")
        endif()
        message(STATUS "TLS transport: disabled (needs OpenSSL)")
    else()
        target_sources(jnet PRIVATE src/transport/transport_tls.c)
        target_link_libraries(jnet PRIVATE OpenSSL::SSL)
        target_compile_definitions(jnet PRIVATE JNET_HAVE_TLS=1)
        set(JNET_TLS_BUILT ON)
        message(STATUS "TLS transport: enabled (OpenSSL ${OPENSSL_VERSION})")
    endif()
endif()

set(JNET_QUIC_BUILT OFF)
if(APPLE AND NOT JNET_QUIC STREQUAL "OFF")
    if(JNET_QUIC STREQUAL "ON")
        message(FATAL_ERROR
            "QUIC is not validated on macOS yet; use -DJNET_QUIC=OFF")
    endif()
    message(STATUS "QUIC transport: disabled on macOS (not validated)")
elseif(NOT JNET_QUIC STREQUAL "OFF")
    if(NOT JNET_CRYPTO_OPENSSL)
        if(JNET_QUIC STREQUAL "ON")
            message(FATAL_ERROR "JNET_QUIC requires JNET_CRYPTO_OPENSSL")
        endif()
        message(STATUS "QUIC transport: disabled (needs OpenSSL)")
    else()
        find_package(PkgConfig QUIET)
        set(NGTCP2_LINK_TARGET PkgConfig::NGTCP2)
        if(PkgConfig_FOUND)
            pkg_check_modules(NGTCP2 QUIET IMPORTED_TARGET
                libngtcp2 libngtcp2_crypto_ossl)
        endif()
        if(NOT NGTCP2_FOUND)
            find_path(NGTCP2_INCLUDE_DIR NAMES ngtcp2/ngtcp2.h)
            find_library(NGTCP2_LIBRARY NAMES ngtcp2)
            find_library(NGTCP2_CRYPTO_OSSL_LIBRARY NAMES ngtcp2_crypto_ossl)
            if(NGTCP2_INCLUDE_DIR AND NGTCP2_LIBRARY AND
               NGTCP2_CRYPTO_OSSL_LIBRARY)
                add_library(jnet_ngtcp2 INTERFACE)
                target_include_directories(jnet_ngtcp2 INTERFACE
                    ${NGTCP2_INCLUDE_DIR})
                target_link_libraries(jnet_ngtcp2 INTERFACE
                    ${NGTCP2_CRYPTO_OSSL_LIBRARY} ${NGTCP2_LIBRARY})
                set(NGTCP2_FOUND TRUE)
                set(NGTCP2_LINK_TARGET jnet_ngtcp2)
            endif()
        endif()
        include(CheckCSourceCompiles)
        set(CMAKE_REQUIRED_LIBRARIES OpenSSL::SSL)
        check_c_source_compiles(
            "#include <openssl/ssl.h>\nint main(void){ (void)SSL_set_quic_tls_cbs; return 0; }"
            JNET_QUIC_OPENSSL)
        unset(CMAKE_REQUIRED_LIBRARIES)
        if(NGTCP2_FOUND AND JNET_QUIC_OPENSSL)
            target_sources(jnet PRIVATE src/transport/transport_quic.c)
            target_link_libraries(jnet PRIVATE
                ${NGTCP2_LINK_TARGET} OpenSSL::SSL)
            target_compile_definitions(jnet PRIVATE JNET_HAVE_QUIC=1)
            set(JNET_QUIC_BUILT ON)
            message(STATUS "QUIC transport: enabled (ngtcp2 ${NGTCP2_VERSION})")
        elseif(JNET_QUIC STREQUAL "ON")
            message(FATAL_ERROR
                "JNET_QUIC=ON needs libngtcp2, libngtcp2_crypto_ossl and OpenSSL 3.5+")
        else()
            message(STATUS
                "QUIC transport: disabled (needs ngtcp2 and OpenSSL 3.5+)")
        endif()
    endif()
endif()

if(JNET_CRYPTO_LIBOQS OR JNET_CRYPTO_LIBSODIUM)
    find_package(PkgConfig QUIET)
endif()

if(JNET_CRYPTO_LIBOQS)
    if(PkgConfig_FOUND)
        pkg_check_modules(LIBOQS QUIET IMPORTED_TARGET liboqs)
    endif()
    target_sources(jnet PRIVATE src/crypto/liboqs.c)
    target_compile_definitions(jnet PRIVATE JNET_CRYPTO_LIBOQS=1)
    if(LIBOQS_FOUND)
        target_link_libraries(jnet PRIVATE PkgConfig::LIBOQS)
    else()
        find_path(LIBOQS_INCLUDE_DIR NAMES oqs/oqs.h REQUIRED)
        find_library(LIBOQS_LIBRARY NAMES oqs REQUIRED)
        target_include_directories(jnet PRIVATE ${LIBOQS_INCLUDE_DIR})
        target_link_libraries(jnet PRIVATE ${LIBOQS_LIBRARY})
    endif()
endif()

if(JNET_CRYPTO_LIBSODIUM)
    if(PkgConfig_FOUND)
        pkg_check_modules(SODIUM QUIET IMPORTED_TARGET libsodium)
    endif()
    target_sources(jnet PRIVATE src/crypto/libsodium.c)
    target_compile_definitions(jnet PRIVATE JNET_CRYPTO_LIBSODIUM=1)
    if(SODIUM_FOUND)
        target_link_libraries(jnet PRIVATE PkgConfig::SODIUM)
    else()
        find_path(SODIUM_INCLUDE_DIR NAMES sodium.h REQUIRED)
        find_library(SODIUM_LIBRARY NAMES sodium REQUIRED)
        target_include_directories(jnet PRIVATE ${SODIUM_INCLUDE_DIR})
        target_link_libraries(jnet PRIVATE ${SODIUM_LIBRARY})
    endif()
endif()

if(JNET_IO_URING)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "JNET_IO_URING is only supported on Linux")
    endif()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBURING REQUIRED IMPORTED_TARGET liburing)
    target_link_libraries(jnet PRIVATE PkgConfig::LIBURING)
    target_compile_definitions(jnet PRIVATE JNET_IO_URING=1)
endif()

if(BUILD_SHARED_LIBS)
    target_compile_definitions(jnet PUBLIC JNET_SHARED)
    target_compile_definitions(jnet PRIVATE JNET_BUILD)
    set_target_properties(jnet PROPERTIES
        C_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN YES
    )
endif()

if(MSVC)
    target_compile_options(jnet PRIVATE /W4)
    if(JNET_WARNINGS_AS_ERRORS)
        target_compile_options(jnet PRIVATE /WX)
    endif()
else()
    target_compile_options(jnet PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wshadow
        -Wstrict-prototypes
        -Wmissing-prototypes
        -Wcast-qual
        -Wwrite-strings
    )
    if(JNET_WARNINGS_AS_ERRORS)
        target_compile_options(jnet PRIVATE -Werror)
    endif()
    if(JNET_SANITIZE)
        target_compile_options(jnet PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(jnet PUBLIC -fsanitize=address,undefined)
    endif()
endif()

if(JNET_HARDENING)
    if(MSVC)
        target_compile_options(jnet PRIVATE /GS /guard:cf)
        add_compile_options(/GS /guard:cf)
        add_link_options(/DYNAMICBASE /NXCOMPAT /guard:cf)
    else()
        target_compile_options(jnet PRIVATE -fstack-protector-strong)
        add_compile_options(-fstack-protector-strong)
        if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
            target_compile_options(jnet PRIVATE -D_FORTIFY_SOURCE=2)
            add_compile_options(-D_FORTIFY_SOURCE=2)
        endif()
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_link_options(-Wl,-z,relro,-z,now)
            add_link_options(-Wl,-z,noexecstack)
        endif()
    endif()
endif()

function(jnet_add_test name source)
    add_executable(test_${name} ${source})
    target_link_libraries(test_${name} PRIVATE jnet)
    if(NOT MSVC)
        target_compile_options(test_${name} PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(test_${name} PRIVATE -Werror)
        endif()
    endif()
    add_test(NAME ${name} COMMAND test_${name})
endfunction()

if(JNET_BUILD_TOOLS OR JNET_BUILD_TESTS)
add_library(lua54 STATIC
    third_party/lua/src/lapi.c
    third_party/lua/src/lauxlib.c
    third_party/lua/src/lbaselib.c
    third_party/lua/src/lcode.c
    third_party/lua/src/lcorolib.c
    third_party/lua/src/lctype.c
    third_party/lua/src/ldblib.c
    third_party/lua/src/ldebug.c
    third_party/lua/src/ldo.c
    third_party/lua/src/ldump.c
    third_party/lua/src/lfunc.c
    third_party/lua/src/lgc.c
    third_party/lua/src/linit.c
    third_party/lua/src/liolib.c
    third_party/lua/src/llex.c
    third_party/lua/src/lmathlib.c
    third_party/lua/src/lmem.c
    third_party/lua/src/loadlib.c
    third_party/lua/src/lobject.c
    third_party/lua/src/lopcodes.c
    third_party/lua/src/loslib.c
    third_party/lua/src/lparser.c
    third_party/lua/src/lstate.c
    third_party/lua/src/lstring.c
    third_party/lua/src/lstrlib.c
    third_party/lua/src/ltable.c
    third_party/lua/src/ltablib.c
    third_party/lua/src/ltm.c
    third_party/lua/src/lundump.c
    third_party/lua/src/lutf8lib.c
    third_party/lua/src/lvm.c
    third_party/lua/src/lzio.c
)
target_include_directories(lua54 PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lua/src
)
if(MSVC)
    target_compile_definitions(lua54 PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_options(lua54 PRIVATE /W0)
else()
    target_compile_options(lua54 PRIVATE -w)
    if(UNIX)
        target_link_libraries(lua54 PUBLIC m)
    endif()
endif()
endif()

if(JNET_BUILD_NETSTACK)
    file(GLOB JNET_LWIP_SOURCES CONFIGURE_DEPENDS
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lwip/src/core/*.c
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lwip/src/core/ipv6/*.c
    )
    add_library(jnet_lwip STATIC EXCLUDE_FROM_ALL ${JNET_LWIP_SOURCES})
    target_include_directories(jnet_lwip PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lwip/src/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src/netstack
    )
    if(NOT MSVC)
        target_compile_options(jnet_lwip PRIVATE -w)
    endif()
endif()

if(JNET_BUILD_TESTS)
    enable_testing()
    set(JNET_FAST_TESTS
        abi types crypto crypto_backends crypto_compose sigpipe route wire stream
        stream_ooo stream_loss transport stun node_policy reactor io completion locator ironwood_codec sim path_seq
        lookup_throttle route_full bloom dht dht_lookup dht_iter dht_msg
        sim_mesh_stability
        fuzz_wire fuzz_route fuzz_session)
    foreach(test_name ${JNET_FAST_TESTS})
        add_executable(test_${test_name} tests/test_${test_name}.c)
        target_link_libraries(test_${test_name} PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_${test_name} PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
        endif()
        add_test(NAME ${test_name} COMMAND test_${test_name})
    endforeach()

    if(JNET_QUIC_BUILT)
        add_executable(test_quic tests/test_transport_quic.c)
        target_link_libraries(test_quic PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_quic PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
        endif()
        add_test(NAME quic COMMAND test_quic)
    endif()

    if(JNET_TLS_BUILT)
        add_executable(test_tls tests/test_transport_tls.c)
        target_link_libraries(test_tls PRIVATE jnet OpenSSL::SSL)
        if(NOT MSVC)
            target_compile_options(test_tls PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
        endif()
        add_test(NAME tls COMMAND test_tls)
    endif()

    if(JNET_BUILD_ALL_TESTS)
        set(JNET_EXTRA_TESTS
            sim_star sim_50 sim_random sim_ironwood sim_lookup_scale
            sim_coords node_idle)
        foreach(test_name ${JNET_EXTRA_TESTS})
            add_executable(test_${test_name} tests/test_${test_name}.c)
            target_link_libraries(test_${test_name} PRIVATE jnet)
            if(NOT MSVC)
                target_compile_options(test_${test_name} PRIVATE
                    -Wall -Wextra -Wpedantic -Wshadow
                )
            endif()
            add_test(NAME ${test_name} COMMAND test_${test_name})
        endforeach()
        set_tests_properties(${JNET_EXTRA_TESTS} PROPERTIES LABELS slow)
    endif()

    # Heavy routing regressions stay available but are not needed for every
    # local loop; check-fast runs everything else in parallel.
    add_custom_target(check-fast
        COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure --parallel 4
                -LE slow
        USES_TERMINAL)
    add_custom_target(check-full
        COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure --parallel 4
                -LE slow
        COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure --parallel 1
                -L slow
        USES_TERMINAL)

    add_executable(bench_ironwood_scale EXCLUDE_FROM_ALL tests/bench_ironwood_scale.c)
    target_link_libraries(bench_ironwood_scale PRIVATE jnet)
    if(NOT MSVC)
        target_compile_options(bench_ironwood_scale PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(bench_ironwood_scale PRIVATE -Werror)
        endif()
    endif()

    add_executable(bench_ironwood_churn EXCLUDE_FROM_ALL tests/bench_ironwood_churn.c)
    target_link_libraries(bench_ironwood_churn PRIVATE jnet)
    if(NOT MSVC)
        target_compile_options(bench_ironwood_churn PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(bench_ironwood_churn PRIVATE -Werror)
        endif()
    endif()

    add_executable(bench_node_realistic EXCLUDE_FROM_ALL tests/bench_node_realistic.c)
    target_link_libraries(bench_node_realistic PRIVATE jnet)
    if(NOT MSVC)
        target_compile_options(bench_node_realistic PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(bench_node_realistic PRIVATE -Werror)
        endif()
    endif()

    add_executable(bench_route_memory EXCLUDE_FROM_ALL tests/bench_route_memory.c)
    target_link_libraries(bench_route_memory PRIVATE jnet)
    if(NOT MSVC)
        target_compile_options(bench_route_memory PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(bench_route_memory PRIVATE -Werror)
        endif()
    endif()

    add_executable(bench_traffic EXCLUDE_FROM_ALL tests/bench_traffic.c)
    target_link_libraries(bench_traffic PRIVATE jnet)
    if(NOT MSVC)
        target_compile_options(bench_traffic PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(bench_traffic PRIVATE -Werror)
        endif()
    endif()

    if(JNET_CRYPTO_MBEDTLS)
        jnet_add_test(mbedtls_crypto tests/test_mbedtls_crypto.c)
    endif()

    if(JNET_CRYPTO_OPENSSL)
        if(JNET_MCU)
            jnet_add_test(mcu_sizes tests/test_mcu_sizes.c)
            target_include_directories(test_mcu_sizes PRIVATE src src/node)
        endif()

        jnet_add_test(attach tests/test_attach.c)

        jnet_add_test(attach_bridge tests/test_attach_bridge.c)

        jnet_add_test(attach_socket tests/test_attach_socket.c)

        jnet_add_test(discovery tests/test_discovery.c)

        jnet_add_test(exit tests/test_exit.c)

        jnet_add_test(openssl tests/test_openssl.c)

        jnet_add_test(address tests/test_address.c)

        jnet_add_test(crypto_errors tests/test_crypto_errors.c)

        add_executable(test_cli_parse tests/test_cli_parse.c)
        if(NOT MSVC)
            target_compile_options(test_cli_parse PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_cli_parse PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME cli_parse COMMAND test_cli_parse)

        add_executable(test_config_gen tests/test_config_gen.c
            tools/jnet_config.c)
        target_link_libraries(test_config_gen PRIVATE jnet lua54)
        target_include_directories(test_config_gen PRIVATE tools)
        if(NOT MSVC)
            target_compile_options(test_config_gen PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_config_gen PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME config_gen COMMAND test_config_gen)

        jnet_add_test(session tests/test_session.c)

        jnet_add_test(session_resync tests/test_session_resync.c)

        jnet_add_test(identity_file tests/test_identity_file.c)

        jnet_add_test(json tests/test_json.c)

        jnet_add_test(link tests/test_link.c)

        jnet_add_test(link_rekey tests/test_link_rekey.c)

        jnet_add_test(tcp tests/test_tcp.c)

        jnet_add_test(tcp_client tests/test_tcp_client.c)

        add_executable(test_tcp_handshake_timeout
                       tests/test_tcp_handshake_timeout.c)
        target_link_libraries(test_tcp_handshake_timeout PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_tcp_handshake_timeout PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_tcp_handshake_timeout PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME tcp_handshake_timeout
                 COMMAND test_tcp_handshake_timeout)

        jnet_add_test(node tests/test_node.c)
        set_tests_properties(node PROPERTIES RUN_SERIAL TRUE)

        jnet_add_test(node_app tests/test_node_app.c)
        set_tests_properties(node_app PROPERTIES RUN_SERIAL TRUE)

        jnet_add_test(node_stream tests/test_node_stream.c)
        set_tests_properties(node_stream PROPERTIES RUN_SERIAL TRUE)

        jnet_add_test(node_udp tests/test_node_udp.c)
        set_tests_properties(node_udp PROPERTIES RUN_SERIAL TRUE)
        add_test(NAME node_udp_loss COMMAND test_node_udp)
        set_tests_properties(node_udp_loss PROPERTIES RUN_SERIAL TRUE
            ENVIRONMENT "JNET_UDP_LOSS_PPM=10000")

        jnet_add_test(node_nat_limit tests/test_node_nat_limit.c)

        jnet_add_test(node_nat_parse tests/test_node_nat_parse.c)

        jnet_add_test(node_nat_pairs tests/test_node_nat_pairs.c)

        jnet_add_test(node_key_limit tests/test_node_key_limit.c)

        jnet_add_test(node_route_limit tests/test_node_route_limit.c)
        set_tests_properties(node_route_limit PROPERTIES RUN_SERIAL TRUE)

        jnet_add_test(node_batch tests/test_node_batch.c)

        jnet_add_test(api_security tests/test_api_security.c)

        jnet_add_test(app_config tests/test_app_config.c)

        jnet_add_test(node_punch tests/test_node_punch.c)

        jnet_add_test(node_auto_punch tests/test_node_auto_punch.c)

        jnet_add_test(node_relay tests/test_node_relay.c)

        if(JNET_BUILD_ALL_TESTS)
        jnet_add_test(node_path tests/test_node_path.c)
        set_tests_properties(node_path PROPERTIES RUN_SERIAL TRUE)

        jnet_add_test(node_cover tests/test_node_cover.c)
        set_tests_properties(node_cover PROPERTIES RUN_SERIAL TRUE)

        jnet_add_test(node_multihop tests/test_node_multihop.c)
        set_tests_properties(node_multihop PROPERTIES RUN_SERIAL TRUE)
        # Same loopback multi-hop scenario through the exact-Ironwood backend.
        add_test(NAME node_multihop_full COMMAND test_node_multihop)
        set_tests_properties(node_multihop_full PROPERTIES
                             RUN_SERIAL TRUE
                             ENVIRONMENT "JNET_BACKEND_FULL=1")
        set_tests_properties(node_path node_cover node_multihop
                             node_multihop_full PROPERTIES LABELS slow)
        endif()

        jnet_add_test(node_peers tests/test_node_peers.c)

        jnet_add_test(node_routing tests/test_node_routing.c)

        # The readiness/completion parity test and the explicit-backend TCP
        # IO test share one loopback scenario implementation.
        foreach(tcp_test_target test_tcp_io)
            add_executable(${tcp_test_target}
                tests/${tcp_test_target}.c tests/tcp_scenario.c
            )
            target_link_libraries(${tcp_test_target} PRIVATE jnet)
            if(NOT MSVC)
                target_compile_options(${tcp_test_target} PRIVATE
                    -Wall -Wextra -Wpedantic -Wshadow
                )
                if(JNET_WARNINGS_AS_ERRORS)
                    target_compile_options(${tcp_test_target} PRIVATE -Werror)
                endif()
            endif()
        endforeach()
        add_test(NAME tcp_io COMMAND test_tcp_io)
        if(JNET_BUILD_ALL_TESTS)
            add_executable(test_tcp_parity
                tests/test_tcp_parity.c tests/tcp_scenario.c
            )
            target_link_libraries(test_tcp_parity PRIVATE jnet)
            if(NOT MSVC)
                target_compile_options(test_tcp_parity PRIVATE
                    -Wall -Wextra -Wpedantic -Wshadow
                )
                if(JNET_WARNINGS_AS_ERRORS)
                    target_compile_options(test_tcp_parity PRIVATE -Werror)
                endif()
            endif()
            add_test(NAME tcp_parity COMMAND test_tcp_parity)
            set_tests_properties(tcp_parity PROPERTIES LABELS slow)
        endif()
        if(WIN32)
            add_test(NAME tcp_io_iocp COMMAND test_tcp_io iocp)
        endif()
        if(JNET_IO_URING)
            add_test(NAME tcp_io_uring COMMAND test_tcp_io io_uring)
        endif()
    endif()

    if(JNET_IO_URING)
        jnet_add_test(io_uring tests/test_io_uring.c)
    endif()
endif()

if(JNET_BUILD_TOOLS)
    add_executable(jnet-node EXCLUDE_FROM_ALL tools/jnet-node.c)
    target_link_libraries(jnet-node PRIVATE jnet)
    if(NOT MSVC)
        target_compile_options(jnet-node PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(jnet-node PRIVATE -Werror)
        endif()
    endif()

    add_executable(jnetctl EXCLUDE_FROM_ALL tools/jnetctl.c)
    target_link_libraries(jnetctl PRIVATE jnet)
    if(NOT MSVC)
        target_compile_options(jnetctl PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(jnetctl PRIVATE -Werror)
        endif()
    endif()

    add_executable(jnet-cli EXCLUDE_FROM_ALL tools/jnet.c
        tools/jnet_config.c
        tools/jnet_scenario.c
        tools/jnet_scenario_tun.c
        tools/jnet_tun_embed.c
        tools/jnet_tun_plane.c)
    set_target_properties(jnet-cli PROPERTIES OUTPUT_NAME jnet)
    target_compile_definitions(jnet-cli PRIVATE JNET_VERSION="${PROJECT_VERSION}")
    target_link_libraries(jnet-cli PRIVATE jnet lua54)
    if(JNET_BUILD_NETSTACK)
        target_sources(jnet-cli PRIVATE
            src/netstack/netstack.c
            src/netstack/socks.c)
        target_compile_definitions(jnet-cli PRIVATE JNET_SCENARIO_NETSTACK=1)
        target_include_directories(jnet-cli PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lwip/src/include
            ${CMAKE_CURRENT_SOURCE_DIR}/src/netstack
        )
        target_link_libraries(jnet-cli PRIVATE jnet_lwip)
        if(WIN32)
            target_compile_definitions(jnet-cli PRIVATE
                LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS)
        endif()
    endif()
    if(NOT MSVC)
        target_compile_options(jnet-cli PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(jnet-cli PRIVATE -Werror)
        endif()
    endif()

    add_executable(jnet-sim EXCLUDE_FROM_ALL tools/jnet-sim.c)
    target_link_libraries(jnet-sim PRIVATE jnet)
    if(NOT MSVC)
        target_compile_options(jnet-sim PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(jnet-sim PRIVATE -Werror)
        endif()
    endif()

    add_executable(jnet-mesh EXCLUDE_FROM_ALL tools/jnet-mesh.c)
    target_link_libraries(jnet-mesh PRIVATE jnet)
    if(NOT MSVC)
        target_compile_options(jnet-mesh PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(jnet-mesh PRIVATE -Werror)
        endif()
    endif()

    add_executable(jnet-attach EXCLUDE_FROM_ALL tools/jnet-attach.c)
    target_link_libraries(jnet-attach PRIVATE jnet)
    if(NOT MSVC)
        target_compile_options(jnet-attach PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(jnet-attach PRIVATE -Werror)
        endif()
    endif()

    add_executable(jnet-socks EXCLUDE_FROM_ALL tools/jnet-socks.c)
    target_link_libraries(jnet-socks PRIVATE jnet)
    if(NOT MSVC)
        target_compile_options(jnet-socks PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(jnet-socks PRIVATE -Werror)
        endif()
    endif()

    add_executable(jnet-tun EXCLUDE_FROM_ALL
        tools/jnet-tun.c
        tools/jnet_config.c
        tools/jnet_tun_plane.c
    )
    set_target_properties(jnet-tun PROPERTIES OUTPUT_NAME jnet-daemon)
    target_link_libraries(jnet-tun PRIVATE jnet lua54)
    if(WIN32)
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "arm64|ARM64|aarch64")
            set(JNET_WINTUN_ARCH arm64)
        elseif(CMAKE_SIZEOF_VOID_P EQUAL 8)
            set(JNET_WINTUN_ARCH amd64)
        else()
            set(JNET_WINTUN_ARCH x86)
        endif()
        set(JNET_WINTUN_DLL "" CACHE FILEPATH
            "Path to an official wintun.dll downloaded from wintun.net")
        if(NOT JNET_WINTUN_DLL AND
           EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/wintun/bin/${JNET_WINTUN_ARCH}/wintun.dll")
            set(JNET_WINTUN_DLL
                "${CMAKE_CURRENT_SOURCE_DIR}/third_party/wintun/bin/${JNET_WINTUN_ARCH}/wintun.dll")
        endif()
        if(JNET_WINTUN_DLL)
            add_custom_command(TARGET jnet-tun POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "${JNET_WINTUN_DLL}"
                    "$<TARGET_FILE_DIR:jnet-tun>/wintun.dll"
            )
        else()
            message(STATUS
                "wintun.dll is not bundled; download it from wintun.net and place it next to jnet-daemon.exe, or pass -DJNET_WINTUN_DLL=...")
        endif()
    endif()
    if(NOT MSVC)
        target_compile_options(jnet-tun PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow
        )
        if(JNET_WARNINGS_AS_ERRORS)
            target_compile_options(jnet-tun PRIVATE -Werror)
        endif()
    endif()

    if(JNET_BUILD_NETSTACK)
        add_executable(jnet-stack EXCLUDE_FROM_ALL
            tools/jnet-stack.c
            tools/jnet_config.c
            src/netstack/netstack.c
            src/netstack/socks.c
        )
        target_link_libraries(jnet-stack PRIVATE jnet jnet_lwip lua54)
        target_include_directories(jnet-stack PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lwip/src/include
            ${CMAKE_CURRENT_SOURCE_DIR}/src/netstack
        )
        if(WIN32)
            # lwIP's htons/htonl macros conflict with winsock2.h declarations.
            # lwIP internals call lwip_htonl directly, so the macros are not
            # needed by jnet-stack.
            target_compile_definitions(jnet-stack PRIVATE
                LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS)
        endif()
        if(NOT MSVC)
            target_compile_options(jnet-stack PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(jnet-stack PRIVATE -Werror)
            endif()
        endif()
    endif()
endif()

if(JNET_BUILD_FUZZERS)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "JNET_BUILD_FUZZERS requires Clang/libFuzzer")
    endif()
    target_compile_definitions(jnet PRIVATE JNET_FUZZING)
    target_compile_options(jnet PRIVATE
        -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
    add_executable(fuzz_wire fuzz/fuzz_wire.c)
    target_link_libraries(fuzz_wire PRIVATE jnet)
    target_compile_options(fuzz_wire PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_wire PRIVATE -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_route fuzz/fuzz_route.c)
    target_link_libraries(fuzz_route PRIVATE jnet)
    target_compile_options(fuzz_route PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_route PRIVATE -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_link fuzz/fuzz_link.c)
    target_link_libraries(fuzz_link PRIVATE jnet)
    target_compile_options(fuzz_link PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_link PRIVATE -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_ironwood fuzz/fuzz_ironwood.c)
    target_link_libraries(fuzz_ironwood PRIVATE jnet)
    target_compile_options(fuzz_ironwood PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_ironwood PRIVATE -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_session fuzz/fuzz_session.c)
    target_link_libraries(fuzz_session PRIVATE jnet)
    target_compile_options(fuzz_session PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_session PRIVATE -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_json fuzz/fuzz_json.c)
    target_link_libraries(fuzz_json PRIVATE jnet)
    target_compile_options(fuzz_json PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_json PRIVATE -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_node_channel fuzz/fuzz_node_channel.c)
    target_link_libraries(fuzz_node_channel PRIVATE jnet)
    target_compile_options(fuzz_node_channel PRIVATE
                           -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_node_channel PRIVATE
                        -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_ack fuzz/fuzz_ack.c)
    target_link_libraries(fuzz_ack PRIVATE jnet)
    target_compile_options(fuzz_ack PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_ack PRIVATE -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_stun fuzz/fuzz_stun.c)
    target_link_libraries(fuzz_stun PRIVATE jnet)
    target_compile_options(fuzz_stun PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_stun PRIVATE -fsanitize=fuzzer,address,undefined)
endif()

include(GNUInstallDirs)
install(TARGETS jnet
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
if(JNET_BUILD_TOOLS)
    install(TARGETS jnet-cli jnet-tun jnetctl jnet-mesh jnet-node jnet-socks
        jnet-sim jnet-attach RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    if(JNET_BUILD_NETSTACK)
        install(TARGETS jnet-stack
            RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    endif()
endif()
install(DIRECTORY include/jnet DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
