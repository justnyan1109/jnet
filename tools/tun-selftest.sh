#!/bin/bash
# Manual smoke test for jnet-tun on Linux.
#
# Creates two network namespaces joined by a veth pair, runs one jnet-tun in
# each, and checks ICMPv6 and a 1 MB TCP transfer over the jnet L3 overlay.
# Requires root (CAP_NET_ADMIN) and python3. Not part of ctest.
#
#   sudo tools/tun-selftest.sh [path-to-jnet-tun]
#
set -u

BIN=${1:-./build/jnet-daemon}
if [ ! -x "$BIN" ]; then
    echo "jnet-tun not found: $BIN" >&2
    exit 1
fi
if [ "$(id -u)" != "0" ]; then
    echo "run as root (CAP_NET_ADMIN required)" >&2
    exit 1
fi

cleanup() {
    if [ -n "${SPID:-}" ]; then kill "$SPID" 2>/dev/null; fi
    if [ -n "${BPID:-}" ]; then kill "$BPID" 2>/dev/null; fi
    if [ -n "${APID:-}" ]; then kill "$APID" 2>/dev/null; fi
    ip netns del nsA 2>/dev/null
    ip netns del nsB 2>/dev/null
}
trap cleanup EXIT

ip netns del nsA 2>/dev/null
ip netns del nsB 2>/dev/null
ip link del vethA 2>/dev/null
ip netns add nsA
ip netns add nsB
ip link add vethA type veth peer name vethB
ip link set vethA netns nsA
ip link set vethB netns nsB
ip netns exec nsA ip link set lo up
ip netns exec nsA ip addr add 10.10.0.1/24 dev vethA
ip netns exec nsA ip link set vethA up
ip netns exec nsB ip link set lo up
ip netns exec nsB ip addr add 10.10.0.2/24 dev vethB
ip netns exec nsB ip link set vethB up

rm -f /tmp/jnA.id /tmp/jnB.id
ip netns exec nsA "$BIN" \
    --listen 7502 --tun jn0 --id /tmp/jnA.id --seconds 60 >/tmp/tunA.log 2>&1 &
APID=$!
sleep 2
ip netns exec nsB "$BIN" \
    --connect 10.10.0.1:7502 --tun jn0 --id /tmp/jnB.id --seconds 60 >/tmp/tunB.log 2>&1 &
BPID=$!
sleep 4

A6=$(grep -m1 '^ipv6=' /tmp/tunA.log | cut -d= -f2)
B6=$(grep -m1 '^ipv6=' /tmp/tunB.log | cut -d= -f2)
echo "A6=$A6 B6=$B6"
if [ -z "$A6" ] || [ -z "$B6" ]; then
    echo "no ipv6"; cat /tmp/tunA.log /tmp/tunB.log; exit 1
fi

ip netns exec nsA ip -6 addr add "$A6/128" dev jn0
ip netns exec nsA ip -6 route add "$B6/128" dev jn0
ip netns exec nsB ip -6 addr add "$B6/128" dev jn0
ip netns exec nsB ip -6 route add "$A6/128" dev jn0

echo "--- ping ---"
ip netns exec nsA ping -6 -c 3 -W 2 "$B6" | tail -3

mkdir -p /tmp/jnet-tun-serve
head -c 1048576 /dev/urandom > /tmp/jnet-tun-serve/1m.bin
ip netns exec nsB python3 -m http.server 9000 --bind "$B6" \
    --directory /tmp/jnet-tun-serve >/tmp/tunsrv.log 2>&1 &
SPID=$!
sleep 1

echo "--- tcp 1MB ---"
B6="$B6" ip netns exec nsA python3 - <<'PY'
import os, time, urllib.request
b6 = os.environ["B6"]
t = time.time()
data = urllib.request.urlopen("http://[%s]:9000/1m.bin" % b6, timeout=20).read()
dt = time.time() - t
print("bytes=%d secs=%.3f mbps=%.2f" % (len(data), dt, len(data) * 8.0 / dt / 1e6))
PY
