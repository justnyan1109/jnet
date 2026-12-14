cmake_minimum_required(VERSION 3.20)

project(jnet VERSION 0.2.9 LANGUAGES C)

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
option(JNET_BUILD_TOOLS "Build demo tools" ON)
option(JNET_BUILD_NETSTACK "Build jnet-stack (userspace lwIP netstack)" OFF)
option(JNET_BUILD_FUZZERS "Build libFuzzer targets (Clang)" OFF)
option(JNET_IO_URING "Build the liburing io_uring backend (Linux only)" OFF)
set(JNET_QUIC "AUTO" CACHE STRING
    "Build the ngtcp2-based QUIC transport (AUTO, ON, OFF)")
set_property(CACHE JNET_QUIC PROPERTY STRINGS AUTO ON OFF)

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

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

add_library(jnet
    src/app/app.c
    src/jnet/abi.c
    src/jnet/status.c
    src/jnet/alloc.c
    src/jnet/address.c
    src/jnet/crypto.c
    src/api/api.c
    src/util/json.c
    src/crypto/compose.c
    src/jnet/secure.c
    src/jnet/route.c
    src/route/ironwood/iw_wire.c
    src/route/ironwood/iw_bloom.c
    src/route/ironwood/route_iw.c
    src/route/ironwood/route_iw_full.c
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
    target_link_libraries(jnet PRIVATE ws2_32 advapi32)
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
        add_compile_options(/GS /guard:cf)
        add_link_options(/DYNAMICBASE /NXCOMPAT /guard:cf)
    else()
        add_compile_options(-fstack-protector-strong)
        if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
            add_compile_options(-D_FORTIFY_SOURCE=2)
        endif()
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_link_options(-Wl,-z,relro,-z,now)
            add_link_options(-Wl,-z,noexecstack)
        endif()
    endif()
endif()

if(JNET_BUILD_TESTS)
    enable_testing()
    set(JNET_FAST_TESTS
        abi types crypto crypto_backends crypto_compose sigpipe route wire stream
        stream_ooo stream_loss transport stun node_policy reactor io completion locator ironwood_codec sim path_seq
        lookup_throttle route_full bloom dht dht_lookup dht_iter dht_msg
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

    if(JNET_CRYPTO_OPENSSL)
        add_executable(test_openssl tests/test_openssl.c)
        target_link_libraries(test_openssl PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_openssl PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_openssl PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME openssl COMMAND test_openssl)

        add_executable(test_address tests/test_address.c)
        target_link_libraries(test_address PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_address PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_address PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME address COMMAND test_address)

        add_executable(test_crypto_errors tests/test_crypto_errors.c)
        target_link_libraries(test_crypto_errors PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_crypto_errors PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_crypto_errors PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME crypto_errors COMMAND test_crypto_errors)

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

        add_executable(test_session tests/test_session.c)
        target_link_libraries(test_session PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_session PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_session PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME session COMMAND test_session)

        add_executable(test_session_resync tests/test_session_resync.c)
        target_link_libraries(test_session_resync PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_session_resync PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_session_resync PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME session_resync COMMAND test_session_resync)

        add_executable(test_identity_file tests/test_identity_file.c)
        target_link_libraries(test_identity_file PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_identity_file PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_identity_file PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME identity_file COMMAND test_identity_file)

        add_executable(test_json tests/test_json.c)
        target_link_libraries(test_json PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_json PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_json PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME json COMMAND test_json)

        add_executable(test_link tests/test_link.c)
        target_link_libraries(test_link PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_link PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_link PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME link COMMAND test_link)

        add_executable(test_link_rekey tests/test_link_rekey.c)
        target_link_libraries(test_link_rekey PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_link_rekey PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_link_rekey PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME link_rekey COMMAND test_link_rekey)

        add_executable(test_tcp tests/test_tcp.c)
        target_link_libraries(test_tcp PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_tcp PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_tcp PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME tcp COMMAND test_tcp)

        add_executable(test_tcp_client tests/test_tcp_client.c)
        target_link_libraries(test_tcp_client PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_tcp_client PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_tcp_client PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME tcp_client COMMAND test_tcp_client)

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

        add_executable(test_node tests/test_node.c)
        target_link_libraries(test_node PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node COMMAND test_node)
        set_tests_properties(node PROPERTIES RUN_SERIAL TRUE)

        add_executable(test_node_app tests/test_node_app.c)
        target_link_libraries(test_node_app PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_app PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_app PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_app COMMAND test_node_app)
        set_tests_properties(node_app PROPERTIES RUN_SERIAL TRUE)

        add_executable(test_node_stream tests/test_node_stream.c)
        target_link_libraries(test_node_stream PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_stream PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_stream PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_stream COMMAND test_node_stream)
        set_tests_properties(node_stream PROPERTIES RUN_SERIAL TRUE)

        add_executable(test_node_udp tests/test_node_udp.c)
        target_link_libraries(test_node_udp PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_udp PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_udp PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_udp COMMAND test_node_udp)
        set_tests_properties(node_udp PROPERTIES RUN_SERIAL TRUE)
        add_test(NAME node_udp_loss COMMAND test_node_udp)
        set_tests_properties(node_udp_loss PROPERTIES RUN_SERIAL TRUE
            ENVIRONMENT "JNET_UDP_LOSS_PPM=10000")

        add_executable(test_node_nat_limit tests/test_node_nat_limit.c)
        target_link_libraries(test_node_nat_limit PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_nat_limit PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_nat_limit PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_nat_limit COMMAND test_node_nat_limit)

        add_executable(test_node_nat_pairs tests/test_node_nat_pairs.c)
        target_link_libraries(test_node_nat_pairs PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_nat_pairs PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_nat_pairs PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_nat_pairs COMMAND test_node_nat_pairs)
        set_tests_properties(node_nat_pairs PROPERTIES RUN_SERIAL TRUE)

        add_executable(test_node_key_limit tests/test_node_key_limit.c)
        target_link_libraries(test_node_key_limit PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_key_limit PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_key_limit PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_key_limit COMMAND test_node_key_limit)

        add_executable(test_node_route_limit tests/test_node_route_limit.c)
        target_link_libraries(test_node_route_limit PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_route_limit PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_route_limit PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_route_limit COMMAND test_node_route_limit)
        set_tests_properties(node_route_limit PROPERTIES RUN_SERIAL TRUE)

        add_executable(test_node_batch tests/test_node_batch.c)
        target_link_libraries(test_node_batch PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_batch PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_batch PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_batch COMMAND test_node_batch)

        add_executable(test_api_security tests/test_api_security.c)
        target_link_libraries(test_api_security PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_api_security PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_api_security PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME api_security COMMAND test_api_security)

        add_executable(test_app_config tests/test_app_config.c)
        target_link_libraries(test_app_config PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_app_config PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_app_config PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME app_config COMMAND test_app_config)

        add_executable(test_node_punch tests/test_node_punch.c)
        target_link_libraries(test_node_punch PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_punch PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_punch PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_punch COMMAND test_node_punch)
        set_tests_properties(node_punch PROPERTIES RUN_SERIAL TRUE)

        add_executable(test_node_auto_punch tests/test_node_auto_punch.c)
        target_link_libraries(test_node_auto_punch PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_auto_punch PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_auto_punch PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_auto_punch COMMAND test_node_auto_punch)
        set_tests_properties(node_auto_punch PROPERTIES RUN_SERIAL TRUE)

        add_executable(test_node_relay tests/test_node_relay.c)
        target_link_libraries(test_node_relay PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_relay PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_relay PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_relay COMMAND test_node_relay)
        set_tests_properties(node_relay PROPERTIES RUN_SERIAL TRUE)

        if(JNET_BUILD_ALL_TESTS)
        add_executable(test_node_path tests/test_node_path.c)
        target_link_libraries(test_node_path PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_path PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_path PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_path COMMAND test_node_path)
        set_tests_properties(node_path PROPERTIES RUN_SERIAL TRUE)

        add_executable(test_node_cover tests/test_node_cover.c)
        target_link_libraries(test_node_cover PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_cover PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_cover PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_cover COMMAND test_node_cover)
        set_tests_properties(node_cover PROPERTIES RUN_SERIAL TRUE)

        add_executable(test_node_multihop tests/test_node_multihop.c)
        target_link_libraries(test_node_multihop PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_multihop PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_multihop PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_multihop COMMAND test_node_multihop)
        set_tests_properties(node_multihop PROPERTIES RUN_SERIAL TRUE)
        # Same loopback multi-hop scenario through the exact-Ironwood backend.
        add_test(NAME node_multihop_full COMMAND test_node_multihop)
        set_tests_properties(node_multihop_full PROPERTIES
                             RUN_SERIAL TRUE
                             ENVIRONMENT "JNET_BACKEND_FULL=1")
        set_tests_properties(node_path node_cover node_multihop
                             node_multihop_full PROPERTIES LABELS slow)
        endif()

        add_executable(test_node_peers tests/test_node_peers.c)
        target_link_libraries(test_node_peers PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_peers PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_peers PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_peers COMMAND test_node_peers)

        add_executable(test_node_routing tests/test_node_routing.c)
        target_link_libraries(test_node_routing PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_node_routing PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_node_routing PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME node_routing COMMAND test_node_routing)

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
        add_executable(test_io_uring tests/test_io_uring.c)
        target_link_libraries(test_io_uring PRIVATE jnet)
        if(NOT MSVC)
            target_compile_options(test_io_uring PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow
            )
            if(JNET_WARNINGS_AS_ERRORS)
                target_compile_options(test_io_uring PRIVATE -Werror)
            endif()
        endif()
        add_test(NAME io_uring COMMAND test_io_uring)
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
        tools/jnet_config.c)
    set_target_properties(jnet-cli PROPERTIES OUTPUT_NAME jnet)
    target_compile_definitions(jnet-cli PRIVATE JNET_VERSION="${PROJECT_VERSION}")
    target_link_libraries(jnet-cli PRIVATE jnet)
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
    )
    set_target_properties(jnet-tun PROPERTIES OUTPUT_NAME jnet-daemon)
    target_link_libraries(jnet-tun PRIVATE jnet)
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
        file(GLOB JNET_LWIP_SOURCES
            ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lwip/src/core/*.c
            ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lwip/src/core/ipv6/*.c
        )
        add_library(jnet_lwip STATIC ${JNET_LWIP_SOURCES})
        target_include_directories(jnet_lwip PUBLIC
            ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lwip/src/include
            ${CMAKE_CURRENT_SOURCE_DIR}/src/netstack
        )
        if(NOT MSVC)
            target_compile_options(jnet_lwip PRIVATE -w)
        endif()

        add_executable(jnet-stack EXCLUDE_FROM_ALL
            tools/jnet-stack.c
            tools/jnet_config.c
            src/netstack/netstack.c
            src/netstack/socks.c
        )
        target_link_libraries(jnet-stack PRIVATE jnet jnet_lwip)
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
        jnet-sim RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    if(JNET_BUILD_NETSTACK)
        install(TARGETS jnet-stack
            RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    endif()
endif()
install(DIRECTORY include/jnet DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
