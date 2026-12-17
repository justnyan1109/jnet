#!/usr/bin/env python3
"""TCP/UDP IPv4 <-> IPv6 port bridge for legacy games over jnet.

Examples:
  # IPv4-only game client: connect to 127.0.0.1:25565, reach a jnet peer.
  jnet-portbridge.py --listen 127.0.0.1:25565 \
      --target [79f:bc18:e166:4bb:e2eb:ff95:6013:ba00]:11109

  # IPv4-only game server on 127.0.0.1:1109, exposed on this node's jnet0.
  jnet-portbridge.py --listen [79f:bc18:e166:4bb:e2eb:ff95:6013:ba00]:11109 \
      --target 127.0.0.1:1109

Both TCP and UDP forwarding are enabled by default (--proto both).
"""
import argparse
import asyncio
import contextlib
import signal
import socket
import sys
import time


def log(message: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {message}", flush=True)


def parse_endpoint(text: str):
    if text.startswith("["):
        end = text.find("]")
        if end < 0 or end + 1 >= len(text) or text[end + 1] != ":":
            raise ValueError("IPv6 endpoint must be [address]:port")
        host = text[1:end]
        port_text = text[end + 2:]
    else:
        host, sep, port_text = text.rpartition(":")
        if not sep or not host:
            raise ValueError("endpoint must be host:port or [ipv6]:port")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError("invalid port") from exc
    if not 1 <= port <= 65535:
        raise ValueError("port must be 1..65535")
    return host, port


def resolve_target(host: str, port: int, socktype: int):
    infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socktype)
    if not infos:
        raise OSError(f"cannot resolve {host}:{port}")
    family, socktype, proto, _, sockaddr = infos[0]
    return family, socktype, proto, sockaddr


async def _tcp_pump(reader: asyncio.StreamReader,
                    writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError, OSError):
        pass
    finally:
        with contextlib.suppress(OSError, RuntimeError):
            writer.write_eof()


async def _tcp_handle(client_reader: asyncio.StreamReader,
                      client_writer: asyncio.StreamWriter,
                      target_host: str, target_port: int) -> None:
    peer = client_writer.get_extra_info("peername")
    try:
        up_reader, up_writer = await asyncio.wait_for(
            asyncio.open_connection(target_host, target_port), timeout=10)
    except Exception as exc:
        log(f"TCP connect {target_host}:{target_port} for {peer} failed: {exc}")
        client_writer.close()
        return
    log(f"TCP {peer} -> {target_host}:{target_port}")
    task_a = asyncio.create_task(_tcp_pump(client_reader, up_writer))
    task_b = asyncio.create_task(_tcp_pump(up_reader, client_writer))
    try:
        await asyncio.wait({task_a, task_b},
                           return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in (task_a, task_b):
            task.cancel()
        with contextlib.suppress(OSError):
            up_writer.close()
        with contextlib.suppress(OSError):
            client_writer.close()
        log(f"TCP closed {peer}")


class UdpSession:
    def __init__(self, bridge, client_addr, family, sockaddr, idle_timeout):
        self.bridge = bridge
        self.client_addr = client_addr
        self.family = family
        self.sockaddr = sockaddr
        self.idle_timeout = idle_timeout
        self.loop = asyncio.get_running_loop()
        self.queue = asyncio.Queue()
        self.last_seen = self.loop.time()
        self.sock = None
        self.sender_task = None

    def touch(self) -> None:
        self.last_seen = self.loop.time()

    async def _sender(self) -> None:
        while True:
            data = await self.queue.get()
            try:
                await self.loop.sock_sendall(self.sock, data)
                self.touch()
            except asyncio.CancelledError:
                return
            except OSError as exc:
                log(f"UDP send {self.sockaddr} failed: {exc}")
                return

    async def run(self) -> None:
        self.sock = socket.socket(self.family, socket.SOCK_DGRAM)
        self.sock.setblocking(False)
        try:
            await self.loop.sock_connect(self.sock, self.sockaddr)
        except OSError as exc:
            log(f"UDP connect {self.sockaddr} failed: {exc}")
            self.sock.close()
            self.bridge.remove_session(self.client_addr)
            return
        self.sender_task = asyncio.create_task(self._sender())
        try:
            while True:
                remaining = max(0.1, self.idle_timeout -
                                (self.loop.time() - self.last_seen))
                try:
                    data = await asyncio.wait_for(
                        self.loop.sock_recv(self.sock, 65535), timeout=remaining)
                except asyncio.TimeoutError:
                    if self.loop.time() - self.last_seen >= self.idle_timeout:
                        break
                    continue
                self.touch()
                self.bridge.transport.sendto(data, self.client_addr)
        except asyncio.CancelledError:
            pass
        except OSError as exc:
            log(f"UDP recv {self.sockaddr} failed: {exc}")
        finally:
            if self.sender_task is not None:
                self.sender_task.cancel()
            with contextlib.suppress(OSError):
                self.sock.close()
            self.bridge.remove_session(self.client_addr)

    def send(self, data: bytes) -> None:
        self.touch()
        self.queue.put_nowait(data)

    def close(self) -> None:
        if self.sender_task is not None:
            self.sender_task.cancel()
        if self.sock is not None:
            with contextlib.suppress(OSError):
                self.sock.close()


class UdpBridge(asyncio.DatagramProtocol):
    def __init__(self, target_family, target_sockaddr, target_label: str,
                 idle_timeout: float):
        self.target_family = target_family
        self.target_sockaddr = target_sockaddr
        self.target_label = target_label
        self.idle_timeout = idle_timeout
        self.transport = None
        self.sessions = {}

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        session = self.sessions.get(addr)
        if session is None:
            session = UdpSession(self, addr, self.target_family,
                                 self.target_sockaddr, self.idle_timeout)
            self.sessions[addr] = session
            asyncio.create_task(session.run())
            log(f"UDP session {addr} -> {self.target_label}")
        session.send(data)

    def remove_session(self, addr) -> None:
        if self.sessions.pop(addr, None) is not None:
            log(f"UDP session closed {addr}")

    def error_received(self, exc: Exception) -> None:
        log(f"UDP error: {exc}")


async def run_bridge(args) -> None:
    listen_host, listen_port = parse_endpoint(args.listen)
    target_host, target_port = parse_endpoint(args.target)
    protos = ("tcp", "udp") if args.proto == "both" else (args.proto,)
    servers = []
    transports = []

    if "tcp" in protos:
        async def handle(reader, writer):
            await _tcp_handle(reader, writer, target_host, target_port)

        try:
            server = await asyncio.start_server(handle, host=listen_host,
                                                port=listen_port)
        except OSError as exc:
            log(f"TCP listen {args.listen} failed: {exc}")
            raise
        servers.append(server)
        addrs = ", ".join(str(sock.getsockname()) for sock in server.sockets)
        log(f"TCP listening on {addrs} -> {args.target}")

    if "udp" in protos:
        try:
            family, _, _, sockaddr = resolve_target(target_host, target_port,
                                                    socket.SOCK_DGRAM)
            loop = asyncio.get_running_loop()
            transport, _ = await loop.create_datagram_endpoint(
                lambda: UdpBridge(family, sockaddr, args.target,
                                  args.idle_timeout),
                local_addr=(listen_host, listen_port))
        except OSError as exc:
            log(f"UDP listen {args.listen} failed: {exc}")
            raise
        transports.append(transport)
        log(f"UDP listening on {args.listen} -> {args.target}")

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    try:
        await stop.wait()
    finally:
        for server in servers:
            server.close()
            await server.wait_closed()
        for transport in transports:
            transport.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="TCP/UDP IPv4 <-> IPv6 port bridge for legacy games over jnet")
    parser.add_argument("--listen", required=True, metavar="HOST:PORT",
                        help="local endpoint, e.g. 127.0.0.1:25565 or [ipv6]:11109")
    parser.add_argument("--target", required=True, metavar="HOST:PORT",
                        help="remote endpoint, e.g. [ipv6]:11109 or 127.0.0.1:1109")
    parser.add_argument("--proto", choices=("tcp", "udp", "both"), default="both",
                        help="protocol to forward (default: both)")
    parser.add_argument("--idle-timeout", type=float, default=120.0,
                        help="UDP session idle timeout in seconds (default: 120)")
    args = parser.parse_args()
    try:
        parse_endpoint(args.listen)
        parse_endpoint(args.target)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        asyncio.run(run_bridge(args))
    except KeyboardInterrupt:
        pass
    except OSError:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
