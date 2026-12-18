"""MariaDB/MySQL backend (optional pymysql dependency)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterator

from .discover import DbCredential

# MariaDB/MySQL local: el usuario suele estar concedido a 'localhost', que en
# TCP puede resolverse como ::1 y ser rechazado. El socket evita ese desajuste.
LOCAL_SOCKETS = (
    "/run/mysqld/mysqld.sock",
    "/var/lib/mysql/mysql.sock",
    "/tmp/mysql.sock",
)

try:  # optional dependency
    import pymysql
    from pymysql.cursors import DictCursor

    PYMYSQL_AVAILABLE = True
except Exception:  # pragma: no cover - depends on the host
    pymysql = None  # type: ignore
    DictCursor = None  # type: ignore
    PYMYSQL_AVAILABLE = False


class PymysqlDatabase:
    def __init__(
        self,
        credential: DbCredential,
        *,
        connect_timeout: int = 5,
        read_timeout: int = 30,
    ) -> None:
        if not PYMYSQL_AVAILABLE:
            raise RuntimeError("pymysql no está instalado (pip install pymysql)")
        self.credential = credential
        target: dict[str, Any] = {"host": credential.host, "port": credential.port}
        if credential.host in {"localhost", "127.0.0.1", "::1"}:
            for candidate in LOCAL_SOCKETS:
                if Path(candidate).exists():
                    target = {"unix_socket": candidate}
                    break
            else:
                target["host"] = "127.0.0.1"
        self.connection = pymysql.connect(
            **target,
            user=credential.user,
            password=credential.password,
            database=credential.database,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            charset="utf8mb4",
            cursorclass=DictCursor,
        )

    def close(self) -> None:
        self.connection.close()

    def tables(self) -> list[str]:
        with self.connection.cursor() as cursor:
            cursor.execute("SHOW TABLES")
            return [str(next(iter(row.values()))) for row in cursor.fetchall()]

    def columns(self, table: str) -> list[tuple[str, str, bool]]:
        with self.connection.cursor() as cursor:
            cursor.execute(f"SHOW COLUMNS FROM {_q(table)}")
            rows = cursor.fetchall()
        return [
            (str(row["Field"]), str(row["Type"]).split("(")[0], str(row["Key"]) == "PRI")
            for row in rows
        ]

    def iter_rows(
        self, table: str, columns: list[str], key_columns: list[str], batch: int = 500
    ) -> Iterator[dict[str, Any]]:
        selected = ", ".join(_q(column) for column in columns)
        order = ", ".join(_q(column) for column in key_columns)
        order_clause = f" ORDER BY {order}" if order else ""
        keyset = bool(key_columns) and all(column in columns for column in key_columns)
        last: list[Any] | None = None
        offset = 0
        while True:
            if keyset and last is not None:
                # Paginación por cursor: evita el coste O(N²) de OFFSET en
                # tablas grandes (wp_posts, wp_postmeta, wp_options).
                where = (
                    "(" + ", ".join(_q(column) for column in key_columns) + ") > ("
                    + ", ".join(["%s"] * len(key_columns)) + ")"
                )
                query = f"SELECT {selected} FROM {_q(table)} WHERE {where}{order_clause} LIMIT %s"
                params: tuple[Any, ...] = (*last, batch)
            elif keyset:
                query = f"SELECT {selected} FROM {_q(table)}{order_clause} LIMIT %s"
                params = (batch,)
            else:
                query = f"SELECT {selected} FROM {_q(table)}{order_clause} LIMIT %s OFFSET %s"
                params = (batch, offset)
            with self.connection.cursor() as cursor:
                cursor.execute(query, params)
                rows = cursor.fetchall()
            for row in rows:
                yield row
            if len(rows) < batch:
                break
            if keyset:
                last = [rows[-1][column] for column in key_columns]
            else:
                offset += batch

    def fetch_row(
        self, table: str, keys: dict[str, Any], columns: list[str]
    ) -> dict[str, Any] | None:
        selected = ", ".join(_q(column) for column in columns)
        where = " AND ".join(f"{_q(key)} = %s" for key in keys)
        with self.connection.cursor() as cursor:
            cursor.execute(
                f"SELECT {selected} FROM {_q(table)} WHERE {where} LIMIT 1",
                tuple(keys.values()),
            )
            return cursor.fetchone()

    def update(self, table: str, keys: dict[str, Any], column: str, value: str) -> None:
        where = " AND ".join(f"{_q(key)} = %s" for key in keys)
        with self.connection.cursor() as cursor:
            cursor.execute(
                f"UPDATE {_q(table)} SET {_q(column)} = %s WHERE {where}",
                (value, *keys.values()),
            )
        self.connection.commit()


def _q(identifier: str) -> str:
    return "`" + identifier.replace("`", "``") + "`"
