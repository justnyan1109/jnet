#!/bin/sh
# Build and install liboqs for CI. Keep the version pinned so CI is
# reproducible and does not silently change algorithm encodings.
set -e

version="${LIBOQS_VERSION:-0.17.0}"
src="${LIBOQS_SRC:-/tmp/liboqs}"
build="${src}/build"
prefix="${LIBOQS_INSTALL_PREFIX:-/usr/local}"

rm -rf "${src}"
if [ "${prefix}" != "/usr/local" ]; then
    rm -rf "${prefix}"
fi
git clone --depth 1 --branch "${version}" \
    https://github.com/open-quantum-safe/liboqs.git "${src}"
cmake -S "${src}" -B "${build}" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="${prefix}" \
    -DBUILD_SHARED_LIBS=OFF \
    -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;SIG_ml_dsa_65" \
    -DOQS_USE_OPENSSL=OFF
jobs="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)"
cmake --build "${build}" -j"${jobs}"
if [ "${prefix}" = "/usr/local" ]; then
    sudo cmake --install "${build}"
else
    cmake --install "${build}"
fi
