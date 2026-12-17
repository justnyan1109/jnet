#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

jobs="${JNET_JOBS:-8}"
build_dir="${JNET_BUILD_DIR:-build-linux}"
build_tests="${JNET_BUILD_TESTS:-OFF}"
build_extras="${JNET_BUILD_EXTRAS:-0}"

# Default: lean Release build of the main `jnet` binary with all transports
# (TCP, UDP, QUIC, TLS), OpenSSL crypto, built-in TUN and netstack support.
# Tests and auxiliary binaries are opt-in:
#   JNET_BUILD_TESTS=ON ./tools/build-linux.sh   # all tests + ctest
#   JNET_BUILD_EXTRAS=1 ./tools/build-linux.sh   # jnet-daemon, jnet-stack, ...
# Set JNET_QUIC=AUTO/OFF or JNET_TLS=AUTO/OFF to opt out of a transport.
cmake -S . -B "$build_dir" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DJNET_BUILD_TESTS="$build_tests" \
  -DJNET_BUILD_TOOLS=ON \
  -DJNET_BUILD_NETSTACK=ON \
  -DJNET_CRYPTO_OPENSSL=ON \
  -DJNET_QUIC="${JNET_QUIC:-ON}" \
  -DJNET_TLS="${JNET_TLS:-ON}" \
  -DJNET_WARNINGS_AS_ERRORS=ON

cmake --build "$build_dir" --target jnet-cli -j"$jobs"

if [ "$build_extras" = "1" ] || [ "$build_extras" = "ON" ]; then
  cmake --build "$build_dir" --target \
    jnet-tun jnet-stack jnetctl jnet-mesh jnet-node jnet-attach \
    jnet-socks jnet-sim \
    -j"$jobs"
fi

if [ "$build_tests" = "ON" ] || [ "$build_tests" = "1" ]; then
  cmake --build "$build_dir" -j"$jobs"
  ctest --test-dir "$build_dir" --output-on-failure -j"${JNET_JOBS:-4}"
fi

echo "transports: TCP, UDP, QUIC, TLS"
echo "binary: $build_dir/jnet"
