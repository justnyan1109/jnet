#!/bin/sh
# Build and install liboqs for CI. Keep the version pinned so CI is
# reproducible and does not silently change algorithm encodings.
set -e

version="${LIBOQS_VERSION:-0.17.0}"
src="${LIBOQS_SRC:-/tmp/liboqs}"
build="${src}/build"

rm -rf "${src}"
git clone --depth 1 --branch "${version}" \
    https://github.com/open-quantum-safe/liboqs.git "${src}"
cmake -S "${src}" -B "${build}" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;SIG_ml_dsa_65" \
    -DOQS_USE_OPENSSL=OFF
cmake --build "${build}" -j"$(nproc)"
sudo cmake --install "${build}"
