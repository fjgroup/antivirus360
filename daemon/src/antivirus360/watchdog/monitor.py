"""Event filtering, debounce and dispatch for the real-time watchdog."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Callable, Protocol

from .debounce import DebounceQueue
from .fanotify import FanotifySource

INTERESTING_SUFFIXES = {
    ".php", ".php2", ".php3", ".php4", ".php5", ".php6", ".php7", ".php8",
    ".phtml", ".pht", ".phpt", ".phps", ".phar", ".inc", ".module", ".suspected",
    ".js", ".html", ".htm", ".svg",
    # Un archivo de imagen puede llevar PHP incrustado (php_disguised).
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".ico", ".bmp",
}
INTERESTING_NAMES = {".htaccess", ".user.ini"}


def default_predicate(path: Path) -> bool:
    return path.suffix.lower() in INTERESTING_SUFFIXES or path.name in INTERESTING_NAMES


class EventSource(Protocol):
    def read(self, timeout: float) -> list[str]: ...

    def close(self) -> None: ...


class Monitor:
    def __init__(
        self,
        roots: list[str | Path],
        callback: Callable[[Path], None],
        *,
        debounce: float = 0.15,
        predicate: Callable[[Path], bool] | None = None,
        clock: Callable[[], float] = time.monotonic,
        on_overflow: Callable[[], None] | None = None,
    ) -> None:
        self.roots = [Path(root).resolve() for root in roots]
        self.callback = callback
        self.queue = DebounceQueue(debounce)
        self.predicate = predicate or default_predicate
        self.clock = clock
        self.on_overflow = on_overflow
        self.stats = {"events": 0, "queued": 0, "dispatched": 0, "ignored": 0, "overflow": 0}

    def matches(self, path: str | Path) -> bool:
        try:
            candidate = Path(path).resolve()
        except OSError:
            return False
        if not any(candidate == root or root in candidate.parents for root in self.roots):
            return False
        return self.predicate(candidate)

    def handle(self, path: str | Path, now: float | None = None) -> list[Path]:
        moment = self.clock() if now is None else now
        if not self.matches(path):
            self.stats["ignored"] += 1
            return []
        self.stats["events"] += 1
        self.queue.add(str(Path(path).resolve()), moment)
        self.stats["queued"] += 1
        return self.process_ready(moment)

    def process_ready(self, now: float | None = None) -> list[Path]:
        moment = self.clock() if now is None else now
        ready = [Path(path) for path in self.queue.pop_ready(moment)]
        self.stats["dispatched"] += len(ready)
        return ready

    def run(
        self,
        source: EventSource | None = None,
        *,
        duration: float | None = None,
        stop: threading.Event | None = None,
    ) -> None:
        own_source = source is None
        event_source: EventSource = source or FanotifySource(self.roots)
        deadline = None if duration is None else self.clock() + duration
        last_refresh = self.clock()
        self.stats["mount_errors"] = list(getattr(event_source, "mark_errors", []))
        self.stats["mount_degraded"] = list(getattr(event_source, "degraded", []))
        try:
            while True:
                now = self.clock()
                if deadline is not None and now >= deadline:
                    break
                if stop is not None and stop.is_set():
                    break
                refresh = getattr(event_source, "refresh_mounts", None)
                if refresh is not None and now - last_refresh >= 60:
                    try:
                        refresh()
                    except OSError:
                        pass
                    self.stats["mount_errors"] = list(
                        getattr(event_source, "mark_errors", [])
                    )
                    self.stats["mount_degraded"] = list(
                        getattr(event_source, "degraded", [])
                    )
                    last_refresh = now
                for path in self.process_ready(now):
                    self.callback(path)
                timeout = self.queue.next_timeout(now, default=0.5)
                if deadline is not None:
                    timeout = min(timeout, max(0.0, deadline - now))
                for path in event_source.read(timeout):
                    # handle() ya vacía la cola de listos: hay que despacharlos.
                    for ready in self.handle(path):
                        self.callback(ready)
                consume = getattr(event_source, "consume_overflow", None)
                if callable(consume):
                    overflow = bool(consume())
                else:
                    overflow = bool(getattr(event_source, "overflow", False))
                    if overflow and hasattr(event_source, "overflow"):
                        try:
                            setattr(event_source, "overflow", False)
                        except (AttributeError, TypeError):
                            pass
                if overflow:
                    self.stats["overflow"] = self.stats.get("overflow", 0) + 1
                    if self.on_overflow is not None:
                        try:
                            self.on_overflow()
                        except Exception:
                            pass
        finally:
            if own_source:
                event_source.close()
