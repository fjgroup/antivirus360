from __future__ import annotations

import base64
import json
import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Any


class PhpWorkerError(RuntimeError):
    pass


class PhpAstWorker:
    """Persistent JSON-lines client for php-ast-worker/bin/worker.php."""

    def __init__(
        self,
        worker_path: str | Path,
        php_binary: str = "php",
        timeout: float = 30.0,
        memory_limit: str = "256M",
        max_requests: int = 500,
    ) -> None:
        self.worker_path = Path(worker_path)
        self.php_binary = php_binary
        self.timeout = timeout
        self.memory_limit = memory_limit
        self.max_requests = max(0, int(max_requests))
        self._process: subprocess.Popen[str] | None = None
        self._stderr: tempfile.TemporaryFile[str] | None = None
        self._requests = 0
        self._lock = threading.Lock()

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        if self._process is not None and self._process.poll() is None:
            return
        self._cleanup_handles()
        if not self.worker_path.is_file():
            raise PhpWorkerError(f"no existe el worker PHP: {self.worker_path}")
        self._stderr = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")
        command = [_resolve_php_binary(self.php_binary)]
        run_as = _unprivileged_user()
        if run_as is not None:
            # El daemon corre como root: el parser no necesita privilegios ni
            # la configuración/extensiones globales de PHP.
            command.append("-n")
        command += [
            "-d",
            f"memory_limit={self.memory_limit}",
            "-d",
            "display_errors=stderr",
            "-d",
            "log_errors=0",
            str(self.worker_path),
        ]
        popen_extra: dict[str, object] = {}
        if run_as is not None:
            popen_extra = {"user": run_as[0], "group": run_as[1], "extra_groups": []}
        try:
            self._process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=self._stderr,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                **popen_extra,
            )
            self._requests = 0
        except OSError as exc:
            self._cleanup_handles()
            raise PhpWorkerError(f"no se pudo iniciar PHP: {exc}") from exc

    def _cleanup_handles(self) -> None:
        if self._stderr is not None:
            try:
                self._stderr.close()
            except Exception:
                pass
            self._stderr = None
        self._process = None
        self._requests = 0

    def close(self) -> None:
        process = self._process
        if process is not None:
            if process.poll() is None:
                try:
                    if process.stdin:
                        process.stdin.write(json.dumps({"id": "shutdown", "cmd": "shutdown"}) + "\n")
                        process.stdin.flush()
                    process.wait(timeout=2)
                except Exception:
                    process.terminate()
                    try:
                        process.wait(timeout=1)
                    except Exception:
                        process.kill()
                        try:
                            process.wait(timeout=1)
                        except Exception:
                            pass
            else:
                try:
                    process.wait(timeout=1)
                except Exception:
                    pass
        self._cleanup_handles()

    def kill(self) -> None:
        process = self._process
        if process is not None:
            if process.poll() is None:
                process.kill()
            try:
                process.wait(timeout=1)
            except Exception:
                pass
        self._cleanup_handles()

    def __enter__(self) -> "PhpAstWorker":
        self.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # -- protocol ----------------------------------------------------------
    def request(self, payload: dict[str, Any], timeout: float | None = None) -> dict[str, Any]:
        with self._lock:
            if self.max_requests > 0 and self._requests >= self.max_requests:
                self.close()
            self.start()
            process = self._process
            assert process is not None and process.stdin is not None
            try:
                process.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
                process.stdin.flush()
            except OSError as exc:
                self.kill()
                raise PhpWorkerError(f"worker PHP no disponible: {exc}") from exc

            line = self._readline(timeout if timeout is not None else self.timeout)
            if not line:
                stderr = self._read_stderr()
                self.kill()
                raise PhpWorkerError(f"el worker PHP terminó inesperadamente. stderr: {stderr}")
            self._requests += 1
            try:
                response = json.loads(line)
            except json.JSONDecodeError as exc:
                raise PhpWorkerError(f"respuesta inválida del worker PHP: {line[:200]!r}") from exc
            if not response.get("ok"):
                raise PhpWorkerError(str(response.get("error", "error desconocido del worker PHP")))
            return dict(response.get("data") or {})

    def analyze(self, content: bytes, path: str = "", timeout: float | None = None) -> dict[str, Any]:
        return self.request(
            {
                "id": uuid.uuid4().hex,
                "cmd": "analyze",
                "path": path,
                "content_b64": base64.b64encode(content).decode("ascii"),
            },
            timeout=timeout,
        )

    def ping(self) -> dict[str, Any]:
        return self.request({"id": "ping", "cmd": "ping"}, timeout=5)

    # -- internals ---------------------------------------------------------
    def _readline(self, timeout: float) -> str:
        process = self._process
        assert process is not None and process.stdout is not None
        lines: queue.Queue[str] = queue.Queue()

        def read() -> None:
            try:
                lines.put(process.stdout.readline())  # type: ignore[union-attr]
            except Exception:
                lines.put("")

        threading.Thread(target=read, daemon=True).start()
        try:
            return lines.get(timeout=timeout)
        except queue.Empty:
            self.kill()
            raise PhpWorkerError(f"timeout de {timeout:.1f}s esperando al worker PHP") from None

    def _read_stderr(self) -> str:
        if self._stderr is None:
            return ""
        try:
            self._stderr.seek(0)
            return self._stderr.read()[-2000:].strip()
        except Exception:
            return ""


class PhpAstPool:
    """Varios workers PHP persistentes para no serializar escaneos concurrentes."""

    def __init__(
        self,
        worker_path: str | Path,
        *,
        size: int = 2,
        php_binary: str = "php",
        timeout: float = 30.0,
        memory_limit: str = "256M",
        max_requests: int = 500,
    ) -> None:
        self._workers = [
            PhpAstWorker(
                worker_path,
                php_binary=php_binary,
                timeout=timeout,
                memory_limit=memory_limit,
                max_requests=max_requests,
            )
            for _ in range(max(1, size))
        ]
        self._slots: queue.LifoQueue[PhpAstWorker] = queue.LifoQueue()
        for worker in self._workers:
            self._slots.put(worker)

    def analyze(self, content: bytes, path: str = "", timeout: float | None = None) -> dict[str, Any]:
        worker = self._slots.get()
        try:
            return worker.analyze(content, path=path, timeout=timeout)
        finally:
            self._slots.put(worker)

    def ping(self) -> dict[str, Any]:
        worker = self._slots.get()
        try:
            return worker.ping()
        finally:
            self._slots.put(worker)

    def close(self) -> None:
        for worker in self._workers:
            worker.close()

    def kill(self) -> None:
        for worker in self._workers:
            worker.kill()


def _unprivileged_user() -> tuple[int, int] | None:
    """Usuario sin privilegios para el worker cuando el daemon es root."""
    if os.name != "posix" or os.geteuid() != 0:
        return None
    import pwd

    for name in ("nobody", "www-data", "apache"):
        try:
            entry = pwd.getpwnam(name)
        except KeyError:
            continue
        return entry.pw_uid, entry.pw_gid
    return 65534, 65534


def _resolve_php_binary(binary: str) -> str:
    """On Windows ``php`` is often a .bat wrapper, which CreateProcess cannot run."""
    found = shutil.which(binary)
    if not found:
        return binary
    path = Path(found)
    if path.suffix.lower() in {".bat", ".cmd"}:
        try:
            wrapper = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            wrapper = ""
        match = re.search(r'["\']([^"\']+php\.exe)["\']', wrapper, re.IGNORECASE)
        if match and Path(match.group(1)).is_file():
            return match.group(1)
        for candidate in path.parent.rglob("php.exe"):
            return str(candidate)
    return found
