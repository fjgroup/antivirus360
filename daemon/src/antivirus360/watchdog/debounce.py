"""Sliding-window debounce queue (no threads, deterministic for tests)."""

from __future__ import annotations


class DebounceQueue:
    def __init__(self, delay: float = 0.15) -> None:
        self.delay = delay
        self._due: dict[str, float] = {}

    def __len__(self) -> int:
        return len(self._due)

    def add(self, path: str, now: float) -> float:
        due = now + self.delay
        self._due[path] = due
        return due

    def pop_ready(self, now: float) -> list[str]:
        ready = sorted(path for path, due in self._due.items() if due <= now)
        for path in ready:
            del self._due[path]
        return ready

    def next_timeout(self, now: float, default: float = 0.5) -> float:
        if not self._due:
            return default
        return max(0.0, min(self._due.values()) - now)
