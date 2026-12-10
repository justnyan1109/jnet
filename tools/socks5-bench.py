#!/usr/bin/env python3
"""SOCKS5 latency/throughput probe for jnet-socks and other proxies."""
import argparse
import socket
import struct
import sys
import time


def recv_exact(sock, n):
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise RuntimeError("closed")
        out += chunk
    return out


def parse_hostport(text):
    host, port = text.rsplit(":", 1)
    return host, int(port)


def socks_connect(proxy, target, user=None, password=None, timeout=20):
    t0 = time.perf_counter()
    sock = socket.create_connection(proxy, timeout=timeout)
    if user:
        sock.sendall(b"\x05\x02\x00\x02")
    else:
        sock.sendall(b"\x05\x01\x00")
    method = recv_exact(sock, 2)
    if method[0] != 5:
        raise RuntimeError("bad socks version")
    if method[1] == 2:
        if not user:
            raise RuntimeError("proxy requires auth")
        u = user.encode()
        p = (password or "").encode()
        sock.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        if recv_exact(sock, 2)[1] != 0:
            raise RuntimeError("auth failed")
    elif method[1] != 0:
        raise RuntimeError("no acceptable socks method")
    host = target[0].encode()
    req = b"\x05\x01\x00\x03" + bytes([len(host)]) + host
    req += struct.pack("!H", target[1])
    sock.sendall(req)
    rep = recv_exact(sock, 4)
    if rep[0] != 5 or rep[1] != 0:
        raise RuntimeError("connect rejected: %s" % rep.hex())
    if rep[3] == 1:
        recv_exact(sock, 4)
    elif rep[3] == 4:
        recv_exact(sock, 16)
    elif rep[3] == 3:
        n = recv_exact(sock, 1)[0]
        recv_exact(sock, n)
    recv_exact(sock, 2)
    return sock, (time.perf_counter() - t0) * 1000.0


def ping(proxy, target, user, password, runs):
    values = []
    for _ in range(runs):
        sock, ms = socks_connect(proxy, target, user, password)
        sock.close()
        values.append(ms)
    values.sort()
    return {
        "min_ms": values[0],
        "avg_ms": sum(values) / len(values),
        "max_ms": values[-1],
    }


def read_headers(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(1)
        if not chunk:
            raise RuntimeError("closed in headers")
        data += chunk
    head, rest = data.split(b"\r\n\r\n", 1)
    return head, rest


def download(proxy, target, path, want_bytes, user, password, timeout=20):
    sock, connect_ms = socks_connect(proxy, target, user, password, timeout)
    req = "GET %s HTTP/1.0\r\nHost: %s\r\nRange: bytes=0-%d\r\nConnection: close\r\n\r\n"
    t_req = time.perf_counter()
    sock.sendall((req % (path, target[0], want_bytes - 1)).encode())
    head, body = read_headers(sock)
    t_first = time.perf_counter()
    total = len(body)
    while total < want_bytes:
        chunk = sock.recv(min(65536, want_bytes - total))
        if not chunk:
            break
        total += len(chunk)
    t_end = time.perf_counter()
    sock.close()
    status = head.split(b"\r\n", 1)[0].decode("latin1")
    secs = max(t_end - t_req, 1e-9)
    return {
        "status": status,
        "connect_ms": connect_ms,
        "ttfb_ms": (t_first - t_req) * 1000.0,
        "bytes": total,
        "seconds": secs,
        "mbps": (total * 8.0) / secs / 1e6,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", required=True, help="HOST:PORT")
    ap.add_argument("--user")
    ap.add_argument("--pass", dest="password")
    ap.add_argument("--target", required=True, help="HOST:PORT")
    ap.add_argument("--path", default="/1mb.test")
    ap.add_argument("--bytes", type=int, default=100000)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--ping", type=int, default=5)
    ap.add_argument("--parallel", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=20.0)
    args = ap.parse_args()

    proxy = parse_hostport(args.proxy)
    target = parse_hostport(args.target)
    print("proxy=%s:%d target=%s:%d path=%s bytes=%d" %
          (proxy[0], proxy[1], target[0], target[1], args.path, args.bytes))

    p = ping(proxy, target, args.user, args.password, args.ping)
    print("ping min=%.1fms avg=%.1fms max=%.1fms" %
          (p["min_ms"], p["avg_ms"], p["max_ms"]))

    if args.parallel > 1:
        import threading
        results = []
        lock = threading.Lock()

        def worker():
            r = download(proxy, target, args.path, args.bytes,
                         args.user, args.password, args.timeout)
            with lock:
                results.append(r)

        threads = [threading.Thread(target=worker)
                   for _ in range(args.parallel)]
        t0 = time.perf_counter()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        elapsed = time.perf_counter() - t0
        total = sum(r["bytes"] for r in results)
        print("parallel=%d bytes=%d seconds=%.3f mbps=%.2f" %
              (args.parallel, total, elapsed, total * 8.0 / elapsed / 1e6))
        return 0

    for i in range(args.runs):
        r = download(proxy, target, args.path, args.bytes,
                     args.user, args.password, args.timeout)
        print("run=%d status=%s bytes=%d connect=%.1fms ttfb=%.1fms "
              "total=%.3fs mbps=%.2f" %
              (i + 1, r["status"], r["bytes"], r["connect_ms"],
               r["ttfb_ms"], r["seconds"], r["mbps"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
