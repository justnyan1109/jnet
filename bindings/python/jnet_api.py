"""Small Python client for the local jnet HTTP/Unix API.

No third-party dependencies. It is a control/status client, not a data-plane
binding: use it to query peers, sessions and metrics, add peers, or close a
session.

    from jnet_api import Client
    api = Client.from_env()
    print(api.status())

Or from the shell:

    python -m jnet_api --http 127.0.0.1:7600 --token secret status
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import sys
from typing import Any, Optional


class JnetApiError(RuntimeError):
    def __init__(self, status: int, body: str):
        super().__init__(f"jnet API HTTP {status}: {body}")
        self.status = status
        self.body = body


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.unix_path)


class Client:
    def __init__(
        self,
        http: Optional[str] = None,
        unix: Optional[str] = None,
        token: Optional[str] = None,
        timeout: float = 5.0,
    ):
        if unix is None and http is None:
            http = os.getenv("JNET_API_HTTP", "127.0.0.1:7600")
        self.http = http
        self.unix = unix or None
        self.token = token if token is not None else os.getenv("JNET_API_TOKEN")
        self.timeout = timeout

    @classmethod
    def from_env(cls) -> "Client":
        unix = os.getenv("JNET_API_UNIX") or None
        return cls(
            http=os.getenv("JNET_API_HTTP"),
            unix=unix,
            token=os.getenv("JNET_API_TOKEN"),
        )

    def _connection(self) -> http.client.HTTPConnection:
        if self.unix:
            return _UnixHTTPConnection(self.unix, self.timeout)
        if not self.http:
            raise ValueError("no http or unix endpoint configured")
        host, port = parse_endpoint(self.http)
        return http.client.HTTPConnection(host, port, timeout=self.timeout)

    def _request(
        self, method: str, path: str, payload: Optional[dict[str, Any]] = None,
        raw: bool = False,
    ) -> Any:
        body = None
        headers = {"Connection": "close"}
        if payload is not None:
            body = json.dumps(payload, separators=(",", ":"))
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        conn = self._connection()
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            data = response.read().decode("utf-8", "replace")
            if response.status != 200:
                raise JnetApiError(response.status, data)
            return data if raw else json.loads(data)
        finally:
            conn.close()

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/v1/health")

    def status(self) -> dict[str, Any]:
        return self._request("GET", "/v1/status")

    def identity(self) -> dict[str, Any]:
        return self._request("GET", "/v1/identity")

    def peers(self) -> dict[str, Any]:
        return self._request("GET", "/v1/peers")

    def sessions(self) -> dict[str, Any]:
        return self._request("GET", "/v1/sessions")

    def metrics(self) -> str:
        return self._request("GET", "/metrics", raw=True)

    def add_peer(self, host: str, port: int) -> dict[str, Any]:
        return self._request(
            "POST", "/v1/peers", {"host": host, "port": int(port)}
        )

    def remove_peer(self, peer: str, block: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {"peer": peer}
        if block:
            payload["block"] = True
        return self._request("POST", "/v1/peers/remove", payload)

    def close_session(self, peer: str) -> dict[str, Any]:
        return self._request(
            "POST", "/v1/sessions/close", {"peer": peer}
        )


def parse_endpoint(text: str) -> tuple[str, int]:
    text = text.strip()
    if text.startswith("["):
        host, sep, rest = text[1:].partition("]")
        if not sep or not rest.startswith(":"):
            raise ValueError("want [IPv6]:PORT or HOST:PORT")
        port = rest[1:]
    else:
        host, sep, port = text.rpartition(":")
        if not sep or not host:
            raise ValueError("want HOST:PORT")
    if not host or not port.isdigit():
        raise ValueError("want HOST:PORT")
    value = int(port)
    if value < 1 or value > 65535:
        raise ValueError("port out of range")
    return host, value


def _split_endpoint(text: str) -> tuple[str, int]:
    try:
        return parse_endpoint(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="jnet_api")
    parser.add_argument("--http", default=None, help="HOST:PORT")
    parser.add_argument("--unix", default=None, help="Unix socket path")
    parser.add_argument("--token", default=None)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("health", "status", "identity", "peers", "sessions", "metrics"):
        sub.add_parser(name)
    add = sub.add_parser("add-peer")
    add.add_argument("endpoint")
    remove = sub.add_parser("remove-peer")
    remove.add_argument("peer")
    remove.add_argument("--block", action="store_true")
    close = sub.add_parser("close-session")
    close.add_argument("peer")
    args = parser.parse_args(argv)

    if args.unix is None and args.http is None:
        args.http = os.getenv("JNET_API_HTTP", "127.0.0.1:7600")
    api = Client(http=args.http, unix=args.unix, token=args.token)

    try:
        if args.command == "metrics":
            sys.stdout.write(api.metrics())
            return 0
        if args.command == "add-peer":
            host, port = _split_endpoint(args.endpoint)
            result = api.add_peer(host, port)
        elif args.command == "remove-peer":
            result = api.remove_peer(args.peer, block=args.block)
        elif args.command == "close-session":
            result = api.close_session(args.peer)
        else:
            result = getattr(api, args.command)()
        print(json.dumps(result, separators=(",", ":")))
        return 0
    except (OSError, JnetApiError, ValueError) as exc:
        print(f"jnet_api: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
