"""Strictly read-only SQLite access for the KEKKAI dashboard."""
from __future__ import annotations

import os
import sqlite3
import stat
from pathlib import Path
from urllib.parse import quote

from flask import current_app, g


SCHEMA_VERSION = 2
REQUIRED_TABLES = frozenset(
    {
        "schema_migrations",
        "targets",
        "target_versions",
        "builds",
        "campaigns",
        "artifacts",
        "observations",
        "sanitizer_runs",
    }
)

DEFAULT_BUSY_TIMEOUT_MS = 5000
MAX_BUSY_TIMEOUT_MS = 30_000
DB_CONFIG_KEY = "KEKKAI_EVIDENCE_DB"
BUSY_TIMEOUT_CONFIG_KEY = "KEKKAI_SQLITE_BUSY_TIMEOUT_MS"


class DashboardDatabaseError(Exception):
    """Base error for dashboard database failures."""


class DatabaseUnavailable(DashboardDatabaseError):
    """The evidence database cannot be opened or queried."""


class IncompatibleSchema(DashboardDatabaseError):
    """The evidence database schema is not dashboard-compatible."""


def init_app(app):
    """Register request/application-context connection cleanup."""
    app.teardown_appcontext(close_db)


def get_db():
    """Return the current app-context connection, opening it read-only once."""
    if "db" in g:
        return g.db

    path = current_app.config.get(DB_CONFIG_KEY)
    if not path:
        raise DatabaseUnavailable("evidence database is not configured")

    _validate_database_file(path)
    timeout_ms = _bounded_busy_timeout(
        current_app.config.get(BUSY_TIMEOUT_CONFIG_KEY, DEFAULT_BUSY_TIMEOUT_MS)
    )

    conn = None
    try:
        conn = sqlite3.connect(
            _readonly_uri(path),
            uri=True,
            timeout=timeout_ms / 1000.0,
        )
        conn.row_factory = sqlite3.Row
        _configure_connection(conn, timeout_ms)
        verify_schema(conn)
    except DashboardDatabaseError:
        if conn is not None:
            conn.close()
        raise
    except sqlite3.Error as exc:
        if conn is not None:
            conn.close()
        raise DatabaseUnavailable("evidence database is unavailable") from exc
    except Exception:
        if conn is not None:
            conn.close()
        raise

    g.db = conn
    return conn


def close_db(exception=None):
    """Close the app-context connection if one was opened."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def check_health():
    """Check that the configured evidence database is readable and compatible."""
    conn = get_db()
    try:
        conn.execute("SELECT 1").fetchone()
    except sqlite3.Error as exc:
        raise DatabaseUnavailable("evidence database is unavailable") from exc
    verify_schema(conn)


def verify_schema(conn):
    """Require the exact supported schema version and required table names."""
    if _read_schema_version(conn) != SCHEMA_VERSION:
        raise IncompatibleSchema("evidence database schema is incompatible")

    missing = REQUIRED_TABLES - _table_names(conn)
    if missing:
        raise IncompatibleSchema("evidence database schema is incomplete")


def _validate_database_file(path):
    """Reject missing files, symlink components and non-regular database paths."""
    try:
        absolute = os.path.abspath(os.fspath(path))
        parts = Path(absolute).parts
    except (TypeError, ValueError, OSError) as exc:
        raise DatabaseUnavailable("evidence database is unavailable") from exc

    if not parts:
        raise DatabaseUnavailable("evidence database is unavailable")

    current = Path(parts[0])
    for index, component in enumerate(parts[1:], start=1):
        current = current / component
        try:
            component_stat = os.lstat(current)
        except OSError as exc:
            raise DatabaseUnavailable("evidence database is unavailable") from exc

        if stat.S_ISLNK(component_stat.st_mode):
            raise DatabaseUnavailable("evidence database is unavailable")

        is_leaf = index == len(parts) - 1
        if is_leaf:
            if not stat.S_ISREG(component_stat.st_mode):
                raise DatabaseUnavailable("evidence database is unavailable")
        elif not stat.S_ISDIR(component_stat.st_mode):
            raise DatabaseUnavailable("evidence database is unavailable")


def _readonly_uri(path):
    """Build a SQLite URI that explicitly opens an existing database read-only."""
    absolute = os.path.abspath(os.fspath(path))
    return f"file:{quote(absolute, safe='/')}?mode=ro"


def _bounded_busy_timeout(value):
    try:
        timeout = int(value)
    except (TypeError, ValueError):
        timeout = DEFAULT_BUSY_TIMEOUT_MS
    return max(0, min(timeout, MAX_BUSY_TIMEOUT_MS))


def _configure_connection(conn, timeout_ms):
    """Apply and verify connection-local safety settings."""
    try:
        conn.execute(f"PRAGMA busy_timeout = {timeout_ms}")
        if int(conn.execute("PRAGMA busy_timeout").fetchone()[0]) != timeout_ms:
            raise DatabaseUnavailable("evidence database is unavailable")

        conn.execute("PRAGMA query_only = ON")
        if int(conn.execute("PRAGMA query_only").fetchone()[0]) != 1:
            raise DatabaseUnavailable("evidence database is unavailable")

        conn.execute("PRAGMA trusted_schema = OFF")
        if int(conn.execute("PRAGMA trusted_schema").fetchone()[0]) != 0:
            raise DatabaseUnavailable("evidence database is unavailable")
    except sqlite3.Error as exc:
        raise DatabaseUnavailable("evidence database is unavailable") from exc


def _table_names(conn):
    try:
        return {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    except sqlite3.Error as exc:
        raise IncompatibleSchema("evidence database schema is unreadable") from exc


def _read_schema_version(conn):
    try:
        row = conn.execute("PRAGMA user_version").fetchone()
    except sqlite3.Error as exc:
        raise IncompatibleSchema(
            "evidence database schema version is unreadable"
        ) from exc

    if row is None:
        raise IncompatibleSchema("evidence database schema version is unreadable")

    try:
        return int(row[0])
    except (TypeError, ValueError) as exc:
        raise IncompatibleSchema(
            "evidence database schema version is unreadable"
        ) from exc
