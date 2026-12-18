from __future__ import annotations

import sqlite3
from pathlib import Path

from antivirus360.core import StateStore
from antivirus360.watchdog import DebounceQueue, Monitor, default_predicate, parse_events
from antivirus360.watchdog.fanotify import (
    EVENT_HEADER,
    FAN_CLOSE_WRITE,
    FAN_MODIFY,
    FAN_MOVED_TO,
    FAN_Q_OVERFLOW,
    interesting_event,
    mount_points_under,
)


def test_mount_points_under_includes_site_bind_mounts() -> None:
    mountinfo = "\n".join(
        [
            "23 1 8:2 / / rw,relatime - ext4 /dev/sda2 rw",
            "30 23 0:26 / /proc rw,nosuid - proc proc rw",
            "31 23 0:27 / /home/virtual/site10/fst rw - ext4 /dev/sda2 rw",
            "32 31 0:28 / /home/virtual/site10/fst/.socket/proc rw - proc proc rw",
            "33 23 0:29 / /home/virtual/site10/fst/.socket/cgroup rw - cgroup2 cgroup2 rw",
            "34 23 0:30 / /var/lib/pgsql rw - ext4 /dev/sda3 rw",
        ]
    )
    points = mount_points_under("/home/virtual", mountinfo)
    assert "/home/virtual/site10/fst" in [str(point) for point in points]
    assert "/" in [str(point) for point in points]
    assert "/var/lib/pgsql" not in [str(point) for point in points]
    assert not any("proc" in str(point) or "cgroup" in str(point) for point in points)


def test_state_cache_and_incidents(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    try:
        assert store.get_cached("/x.php", "abc", "1.0") is None
        store.put_cache("/x.php", "abc", 10, 1, "1.0", "clean", 0)
        assert store.get_cached("/x.php", "abc", "1.0") == {"verdict": "clean", "findings": 0}
        assert store.get_cached("/x.php", "abc", "2.0") is None
        first = store.record_incident(
            path="/x.php", action="surgical", severity="high", rule_ids=["R1"], site="site1"
        )
        second = store.record_incident(
            path="/y.php", action="review", severity="medium", rule_ids=["R2"], site="site1"
        )
        incidents = store.list_incidents(site="site1")
        assert [item["id"] for item in incidents] == [second, first]
        assert incidents[0]["rule_ids"] == ["R2"]
    finally:
        store.close()


def test_state_migrates_incidents_engine(tmp_path: Path) -> None:
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "site TEXT NOT NULL DEFAULT '', path TEXT NOT NULL, action TEXT NOT NULL, "
        "severity TEXT NOT NULL, rule_ids TEXT NOT NULL DEFAULT '[]', "
        "incident_uuid TEXT, created_at REAL NOT NULL)"
    )
    conn.execute(
        "INSERT INTO incidents (path, action, severity, created_at) "
        "VALUES ('/x.php', 'review', 'high', 1)"
    )
    conn.commit()
    conn.close()
    store = StateStore(db)
    try:
        assert store.list_incidents()[0]["engine"] == "a360"
    finally:
        store.close()


def test_debounce_sliding_window() -> None:
    queue = DebounceQueue(0.15)
    queue.add("a", 0.0)
    queue.add("b", 0.05)
    assert queue.pop_ready(0.1) == []
    queue.add("a", 0.1)  # ventana deslizante: vence en 0.25
    assert queue.pop_ready(0.2) == ["b"]
    assert queue.pop_ready(0.25) == ["a"]
    assert len(queue) == 0


def test_parse_events() -> None:
    def event(mask: int, fd: int, pid: int) -> bytes:
        return EVENT_HEADER.pack(EVENT_HEADER.size, 3, 0, EVENT_HEADER.size, mask, fd, pid)

    data = event(FAN_CLOSE_WRITE, 7, 123) + event(FAN_Q_OVERFLOW, -1, 0)

    assert parse_events(data) == [(FAN_CLOSE_WRITE, 7, 123), (FAN_Q_OVERFLOW, -1, 0)]
    assert parse_events(b"\x01\x02") == []


class FakeSource:
    def __init__(self, batches: list[list[str]]) -> None:
        self.batches = batches
        self.closed = False

    def read(self, timeout: float) -> list[str]:
        return self.batches.pop(0) if self.batches else []

    def close(self) -> None:
        self.closed = True


def test_monitor_filters_roots_and_extensions(tmp_path: Path) -> None:
    webroot = tmp_path / "site1" / "shadow" / "var" / "www" / "html"
    webroot.mkdir(parents=True)
    inside = webroot / "index.php"
    inside.write_text("<?php", encoding="utf-8")
    text = webroot / "readme.txt"
    text.write_text("x", encoding="utf-8")
    outside = tmp_path / "other.php"
    outside.write_text("<?php", encoding="utf-8")
    seen: list[Path] = []
    monitor = Monitor([tmp_path / "site1"], seen.append, debounce=0.1, clock=lambda: 0.0)

    monitor.handle(inside, now=0.0)
    monitor.handle(text, now=0.0)
    monitor.handle(outside, now=0.0)

    assert monitor.stats["events"] == 1
    assert monitor.stats["ignored"] == 2
    assert monitor.process_ready(0.05) == []
    assert monitor.process_ready(0.1) == [inside.resolve()]


def test_monitor_run_dispatches_debounced(tmp_path: Path) -> None:
    root = tmp_path / "web"
    root.mkdir()
    target = root / "a.php"
    target.write_text("<?php", encoding="utf-8")

    class AutoClock:
        def __init__(self) -> None:
            self.value = 0.0

        def __call__(self) -> float:
            self.value += 0.1
            return self.value

    source = FakeSource([[str(target)], []])
    seen: list[Path] = []
    monitor = Monitor([root], seen.append, debounce=0.1, clock=AutoClock())

    monitor.run(source, duration=1.0)

    assert seen == [target.resolve()]
    assert source.closed is False  # fuente inyectada: la cierra quien la creó


def test_monitor_run_dispatches_immediately_without_debounce(tmp_path: Path) -> None:
    root = tmp_path / "web"
    root.mkdir()
    target = root / "a.php"
    target.write_text("<?php", encoding="utf-8")

    class AutoClock:
        def __init__(self) -> None:
            self.value = 0.0

        def __call__(self) -> float:
            self.value += 0.1
            return self.value

    source = FakeSource([[str(target)], []])
    seen: list[Path] = []
    monitor = Monitor([root], seen.append, debounce=0.0, clock=AutoClock())

    monitor.run(source, duration=1.0)

    assert seen == [target.resolve()]


def test_interesting_event_covers_rename_and_writes() -> None:
    assert interesting_event(FAN_CLOSE_WRITE)
    assert interesting_event(FAN_MOVED_TO)
    assert not interesting_event(FAN_MODIFY)
    assert not interesting_event(FAN_Q_OVERFLOW)


def test_default_predicate_covers_php_variants_and_images() -> None:
    for name in ("shell.php5", "shell.php7", "shell.php8", "payload.phar", "logo.jpg", "x.svg"):
        assert default_predicate(Path(name)), name
    assert not default_predicate(Path("readme.txt"))


def test_monitor_resets_overflow_and_invokes_recovery_callback(tmp_path: Path) -> None:
    class OverflowSource:
        def __init__(self) -> None:
            self.overflow = False
            self.calls = 0

        def read(self, timeout: float) -> list[str]:
            self.calls += 1
            if self.calls in (1, 3):
                self.overflow = True
            return []

        def consume_overflow(self) -> bool:
            seen = self.overflow
            self.overflow = False
            return seen

        def close(self) -> None:
            pass

    class StepClock:
        def __init__(self) -> None:
            self.value = 0.0

        def __call__(self) -> float:
            self.value += 0.1
            return self.value

    recoveries = 0

    def on_overflow() -> None:
        nonlocal recoveries
        recoveries += 1

    root = tmp_path / "web"
    root.mkdir()
    source = OverflowSource()
    monitor = Monitor([root], lambda p: None, clock=StepClock(), on_overflow=on_overflow)
    monitor.run(source, duration=0.5)

    assert monitor.stats["overflow"] == 2
    assert recoveries == 2
    assert source.overflow is False

