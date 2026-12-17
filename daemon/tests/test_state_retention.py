from __future__ import annotations

import time
from pathlib import Path

from antivirus360.config import ScannerConfig
from antivirus360.core.state import StateStore
from antivirus360.daemon import Daemon, DaemonConfig
from antivirus360.scanner import Scanner


def _age_comparisons(store: StateStore, created_at: float) -> None:
    with store._lock:
        store._connection.execute("UPDATE comparisons SET created_at = ?", (created_at,))
        store._connection.commit()


def test_prune_comparisons_keeps_only_the_last_six_months(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    try:
        store.add_comparison("sitios", [{"path": "/old.php", "site": "site1"}])
        _age_comparisons(store, time.time() - 181 * 86400)
        store.add_comparison("sitios", [{"path": "/new.php", "site": "site1"}])

        removed = store.prune_comparisons(days=180)

        assert removed == 1
        rows = store.list_comparison_rows(store.list_comparison_runs()[0]["run_id"])
        assert [row["path"] for row in rows] == ["/new.php"]
        assert len(store.list_comparison_runs()) == 1
    finally:
        store.close()


def test_prune_comparisons_days_zero_disables_retention(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    try:
        store.add_comparison("sitios", [{"path": "/old.php", "site": "site1"}])
        _age_comparisons(store, time.time() - 3650 * 86400)

        assert store.prune_comparisons(days=0) == 0
        assert len(store.list_comparison_runs()) == 1
    finally:
        store.close()


def test_prune_file_cache_removes_only_missing_paths(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    try:
        existing = tmp_path / "ok.php"
        existing.write_text("<?php echo 1;", encoding="utf-8")
        missing = tmp_path / "borrado.php"
        store.put_cache(str(existing), "sha-ok", 15, 1, "1", "clean", 0)
        store.put_cache(str(missing), "sha-gone", 15, 1, "1", "clean", 0)

        assert store.prune_file_cache() == 1
        assert store.get_cached(str(existing), "sha-ok", "1") is not None
        assert store.get_cached(str(missing), "sha-gone", "1") is None
    finally:
        store.close()


def _daemon(tmp_path: Path, retention_days: int = 180) -> Daemon:
    scanner = Scanner(
        ScannerConfig(enable_yara=False, enable_php_ast=False, virtual_root=tmp_path / "virtual")
    )
    config = DaemonConfig(
        socket_path=tmp_path / "daemon.sock",
        state_db=tmp_path / "state.db",
        vault_dir=tmp_path / "vault",
        retention_days=retention_days,
    )
    return Daemon(config, scanner)


def test_daemon_prune_command_is_admin_only_and_cleans_state(tmp_path: Path) -> None:
    daemon = _daemon(tmp_path)
    try:
        missing = tmp_path / "gone.php"
        daemon.state.put_cache(str(missing), "sha", 1, 0, "1", "clean", 0)
        daemon.state.add_comparison("sitios", [{"path": "/old.php", "site": "site1"}])
        _age_comparisons(daemon.state, time.time() - 200 * 86400)
        daemon.state.add_comparison("sitios", [{"path": "/new.php", "site": "site1"}])

        denied = daemon.dispatch({"cmd": "prune"}, peer_uid=1000)
        assert not denied["ok"]

        response = daemon.dispatch({"cmd": "prune"}, peer_uid=0)
        assert response["ok"]
        assert response["data"] == {"comparisons": 1, "cache": 1, "vault": 0, "waf": 0}
    finally:
        daemon.state.close()


def test_daemon_respects_configured_retention_days(tmp_path: Path) -> None:
    daemon = _daemon(tmp_path, retention_days=30)
    try:
        daemon.state.add_comparison("sitios", [{"path": "/old.php", "site": "site1"}])
        _age_comparisons(daemon.state, time.time() - 40 * 86400)

        assert daemon._prune_state()["comparisons"] == 1
    finally:
        daemon.state.close()
