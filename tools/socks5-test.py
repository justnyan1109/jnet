#!/usr/bin/env python3
"""Tiny SOCKS5 CONNECT test client for jnet-socks / Yggdrasil labs."""
import socket
import struct
import sys


def recv_exact(sock, n):
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise RuntimeError("connection closed")
        out += chunk
    return out


def socks_connect(proxy_host, proxy_port, target_host, target_port):
    sock = socket.create_connection((proxy_host, proxy_port), timeout=15)
    sock.sendall(b"\x05\x01\x00")
    if recv_exact(sock, 2) != b"\x05\x00":
        raise RuntimeError("SOCKS method rejected")
    host = target_host.encode()
    req = b"\x05\x01\x00\x03" + bytes([len(host)]) + host
    req += struct.pack("!H", target_port)
    sock.sendall(req)
    rep = recv_exact(sock, 4)
    if rep[0] != 5 or rep[1] != 0:
        raise RuntimeError("SOCKS connect rejected: %s" % rep.hex())
    if rep[3] == 1:
        recv_exact(sock, 4)
    elif rep[3] == 4:
        recv_exact(sock, 16)
    elif rep[3] == 3:
        n = recv_exact(sock, 1)[0]
        recv_exact(sock, n)
    recv_exact(sock, 2)
    return sock


def fetch(proxy, target):
    sock = socks_connect(proxy[0], proxy[1], target[0], target[1])
    sock.sendall(("GET / HTTP/1.0\r\nHost: %s\r\n\r\n" % target[0]).encode())
    data = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    sock.close()
    return data


def main():
    if len(sys.argv) != 5:
        print("usage: socks5-test.py PROXY_HOST PROXY_PORT TARGET_HOST TARGET_PORT")
        return 2
    proxy = (sys.argv[1], int(sys.argv[2]))
    target = (sys.argv[3], int(sys.argv[4]))
    data = fetch(proxy, target)
    status = data.split(b"\r\n", 1)[0].decode("latin1")
    print("bytes=%d status=%s" % (len(data), status))
    return 0 if b"200" in data.split(b"\r\n", 1)[0] else 1


if __name__ == "__main__":
    raise SystemExit(main())
