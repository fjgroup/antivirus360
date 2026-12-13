from __future__ import annotations

import shutil
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
REPO_ROOT = Path(__file__).resolve().parents[2]
PHP_WORKER = REPO_ROOT / "php-ast-worker" / "bin" / "worker.php"
PHP_VENDOR = REPO_ROOT / "php-ast-worker" / "vendor" / "autoload.php"


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture(scope="session")
def php_worker_path() -> Path:
    return PHP_WORKER


def php_available() -> bool:
    return shutil.which("php") is not None and PHP_VENDOR.is_file()
