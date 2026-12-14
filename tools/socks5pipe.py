#!/usr/bin/env python3
"""SOCKS5 pipe for the jnet ESP companion.

Connects to the board's SOCKS5 listener, asks it to reach <host> <port> and
pipes stdin/stdout. Intended as an ssh ProxyCommand:

    ssh -o ProxyCommand='python3 tools/socks5pipe.py %h %p' user@host

Environment:
    JNET_SOCKS_HOST  board address (default 192.168.0.95)
    JNET_SOCKS_PORT  board SOCKS port (default 1080)
    JNET_SOCKS_USER  username for RFC 1929 auth (optional)
    JNET_SOCKS_PASS  password for RFC 1929 auth
    JNET_SOCKS_BANNER=1  print the first bytes from the target and exit
"""

import os
import socket
import sys
import threading

PROXY_HOST = os.environ.get("JNET_SOCKS_HOST", "192.168.0.95")
PROXY_PORT = int(os.environ.get("JNET_SOCKS_PORT", "1080"))
SOCKS_USER = os.environ.get("JNET_SOCKS_USER", "")
SOCKS_PASS = os.environ.get("JNET_SOCKS_PASS", "")


def set_binary(stream):
    try:
        import msvcrt

        msvcrt.setmode(stream.fileno(), os.O_BINARY)
    except Exception:
        pass


def recv_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise RuntimeError("SOCKS proxy closed early")
        data += chunk
    return data


def socks_connect(host, port):
    sock = socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=15)
    if SOCKS_USER:
        sock.sendall(b"\x05\x02\x00\x02")
    else:
        sock.sendall(b"\x05\x01\x00")
    reply = recv_exact(sock, 2)
    if reply[0] != 5 or reply[1] not in (0, 2):
        raise RuntimeError("SOCKS greeting rejected: %r" % (reply,))
    if reply[1] == 2:
        user = SOCKS_USER.encode()
        password = SOCKS_PASS.encode()
        sock.sendall(
            b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password
        )
        auth = recv_exact(sock, 2)
        if auth[0] != 1 or auth[1] != 0:
            raise RuntimeError("SOCKS authentication failed: %r" % (auth,))
    try:
        addr = socket.inet_aton(host)
        target = b"\x01" + addr
    except OSError:
        name = host.encode()
        target = b"\x03" + bytes([len(name)]) + name
    sock.sendall(b"\x05\x01\x00" + target + port.to_bytes(2, "big"))
    reply = recv_exact(sock, 10)
    if reply[0] != 5 or reply[1] != 0:
        raise RuntimeError("SOCKS connect rejected: %r" % (reply,))
    return sock


def pipe(sock):
    def upload():
        while True:
            data = sys.stdin.buffer.read1(4096)
            if not data:
                break
            sock.sendall(data)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    threading.Thread(target=upload, daemon=True).start()
    while True:
        data = sock.recv(4096)
        if not data:
            break
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()


def main():
    if len(sys.argv) < 3:
        print("usage: socks5pipe.py <host> <port>", file=sys.stderr)
        return 2
    host = sys.argv[1]
    port = int(sys.argv[2])
    sock = socks_connect(host, port)
    if os.environ.get("JNET_SOCKS_BANNER") == "1":
        sock.settimeout(10)
        print(sock.recv(512).decode("utf-8", "replace").strip())
        sock.close()
        return 0
    set_binary(sys.stdin)
    set_binary(sys.stdout)
    pipe(sock)
    return 0


if __name__ == "__main__":
    sys.exit(main())
