from __future__ import annotations

from pathlib import Path

from antivirus360.db import discover_databases


def test_wordpress_credentials(tmp_path: Path) -> None:
    (tmp_path / "wp-config.php").write_text(
        "<?php\n"
        "define('DB_NAME', 'wpdb');\n"
        "define('DB_USER', 'wpuser');\n"
        "define('DB_PASSWORD', 'secret');\n"
        "define('DB_HOST', 'localhost:3307');\n"
        "$table_prefix = 'wp_';\n",
        encoding="utf-8",
    )

    credentials = discover_databases(tmp_path)

    assert len(credentials) == 1
    credential = credentials[0]
    assert credential.cms == "wordpress"
    assert credential.database == "wpdb"
    assert credential.user == "wpuser"
    assert credential.password == "secret"
    assert credential.host == "localhost"
    assert credential.port == 3307
    assert credential.prefix == "wp_"
    assert "secret" not in repr(credential)


def test_joomla_credentials(tmp_path: Path) -> None:
    (tmp_path / "configuration.php").write_text(
        "<?php\nclass JConfig {\n"
        "public $host = '127.0.0.1';\n"
        "public $user = 'joomla';\n"
        "public $password = 'pass';\n"
        "public $db = 'joomla_db';\n"
        "public $dbprefix = 'jos_';\n"
        "}\n",
        encoding="utf-8",
    )

    credentials = discover_databases(tmp_path)

    assert len(credentials) == 1
    assert credentials[0].cms == "joomla"
    assert credentials[0].database == "joomla_db"
    assert credentials[0].prefix == "jos_"


def test_moodle_credentials(tmp_path: Path) -> None:
    (tmp_path / "config.php").write_text(
        "<?php\n$CFG->dbtype = 'mariadb';\n"
        "$CFG->dbhost = 'localhost';\n"
        "$CFG->dbname = 'moodle';\n"
        "$CFG->dbuser = 'moodle_user';\n"
        "$CFG->dbpass = 'moodle_pass';\n"
        "$CFG->prefix = 'mdl_';\n",
        encoding="utf-8",
    )

    credentials = discover_databases(tmp_path)

    assert len(credentials) == 1
    assert credentials[0].cms == "moodle"
    assert credentials[0].database == "moodle"
    assert credentials[0].prefix == "mdl_"


def test_laravel_env_credentials(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(
        "APP_NAME=Laravel\n"
        "DB_CONNECTION=mysql\n"
        "DB_HOST=127.0.0.1\n"
        "DB_PORT=3306\n"
        "DB_DATABASE=laravel\n"
        "DB_USERNAME=forge\n"
        "DB_PASSWORD=secret\n",
        encoding="utf-8",
    )

    credentials = discover_databases(tmp_path)

    assert len(credentials) == 1
    assert credentials[0].cms == "laravel"
    assert credentials[0].database == "laravel"
    assert credentials[0].port == 3306
