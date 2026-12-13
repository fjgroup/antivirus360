"""antivirus360d: asyncio JSON-lines server over a Unix domain socket."""

from __future__ import annotations

import asyncio
import json
import os
import signal
import socket
import stat
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import __version__
from ..core import StateStore
from ..scanner import Scanner

MAX_REQUEST = 1024 * 1024
PRIVILEGED_COMMANDS = {"scan", "shutdown"}


@dataclass
class DaemonConfig:
    socket_path: Path = Path("/run/antivirus360/daemon.sock")
    state_db: Path = Path("/var/lib/antivirus360/state.db")
    socket_mode: int = 0o660
    socket_group: str | None = "apnscp"


class Daemon:
    def __init__(self, config: DaemonConfig, scanner: Scanner) -> None:
        self.config = config
        self.scanner = scanner
        self.state = StateStore(config.state_db)
        self.started_at = time.time()
        self._stop: asyncio.Event | None = None

    # -- protocol ----------------------------------------------------------
    def dispatch(self, request: dict[str, Any], peer_uid: int) -> dict[str, Any]:
        command = str(request.get("cmd", ""))
        if command == "ping":
            return {"ok": True, "data": {"pong": True, "version": __version__}}
        if command == "status":
            return {
                "ok": True,
                "data": {
                    "version": __version__,
                    "uptime_seconds": round(time.time() - self.started_at, 1),
                    "socket": str(self.config.socket_path),
                    "incidents": len(self.state.list_incidents(limit=1000)),
                    "capabilities": self.scanner.capabilities(),
                },
            }
        if command in PRIVILEGED_COMMANDS and peer_uid != 0:
            return {"ok": False, "error": "no autorizado"}
        if command == "scan":
            path = request.get("path")
            if not isinstance(path, str) or not path:
                return {"ok": False, "error": "falta path"}
            report = self.scanner.scan(Path(path))
            return {"ok": True, "data": report.to_dict()}
        if command == "incidents":
            site = request.get("site")
            try:
                limit = min(int(request.get("limit", 50)), 500)
            except (TypeError, ValueError):
                limit = 50
            rows = self.state.list_incidents(site=site if isinstance(site, str) else None, limit=limit)
            return {"ok": True, "data": rows}
        if command == "shutdown":
            return {"ok": True, "data": {"shutdown": True}}
        return {"ok": False, "error": f"comando desconocido: {command}"}

    # -- server ------------------------------------------------------------
    async def serve(self) -> None:
        self._stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, self._stop.set)
            except (NotImplementedError, RuntimeError):
                pass

        sock = self.config.socket_path
        sock.parent.mkdir(parents=True, exist_ok=True)
        if sock.exists():
            if stat.S_ISSOCK(sock.stat().st_mode):
                sock.unlink()
            else:
                raise OSError(f"{sock} existe y no es un socket")
        server = await asyncio.start_unix_server(
            self._handle_client, path=str(sock), limit=MAX_REQUEST
        )
        os.chmod(sock, self.config.socket_mode)
        if self.config.socket_group and hasattr(os, "chown"):
            try:
                import grp

                gid = grp.getgrnam(self.config.socket_group).gr_gid
                os.chown(sock, 0, gid)
            except (KeyError, OSError):
                pass
        try:
            async with server:
                await self._stop.wait()
        finally:
            self.state.close()
            try:
                sock.unlink()
            except OSError:
                pass

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer_uid = _peer_uid(writer)
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                if len(line) > MAX_REQUEST:
                    await _send(writer, {"ok": False, "error": "petición demasiado grande"})
                    break
                try:
                    request = json.loads(line)
                except json.JSONDecodeError:
                    await _send(writer, {"ok": False, "error": "JSON inválido"})
                    continue
                if not isinstance(request, dict):
                    await _send(writer, {"ok": False, "error": "se esperaba un objeto JSON"})
                    continue
                command = request.get("cmd")
                if command == "scan":
                    response = await asyncio.to_thread(self.dispatch, request, peer_uid)
                else:
                    response = self.dispatch(request, peer_uid)
                await _send(writer, response)
                if command == "shutdown" and response.get("ok") and self._stop is not None:
                    self._stop.set()
                    break
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass


def run_daemon(config: DaemonConfig, scanner: Scanner) -> None:
    asyncio.run(Daemon(config, scanner).serve())


async def _send(writer: asyncio.StreamWriter, response: dict[str, Any]) -> None:
    writer.write(json.dumps(response, ensure_ascii=False).encode("utf-8") + b"\n")
    await writer.drain()


def _peer_uid(writer: asyncio.StreamWriter) -> int:
    sock = writer.get_extra_info("socket")
    if sock is None or not hasattr(socket, "SO_PEERCRED"):
        return -1
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return int(uid)
    except OSError:
        return -1
