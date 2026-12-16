#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

cmake -S . -B build-linux -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DJNET_BUILD_NETSTACK=ON \
  -DJNET_BUILD_TESTS=ON \
  -DJNET_WARNINGS_AS_ERRORS=ON

cmake --build build-linux -j"${JNET_JOBS:-8}"
cmake --build build-linux --target \
  jnet-tun jnet-cli jnet-stack jnetctl jnet-mesh jnet-node jnet-attach \
  jnet-socks jnet-sim \
  -j"${JNET_JOBS:-8}"

ctest --test-dir build-linux --output-on-failure -j"${JNET_JOBS:-4}"

echo "binaries: build-linux/{jnet,jnet-daemon,jnet-stack,jnet-sim,jnetctl,...}"
