"""Read-only dashboard queries over the KEKKAI evidence schema."""
from __future__ import annotations

import sqlite3
from typing import Any

PAGE_SIZE = 100


def _rows(connection: sqlite3.Connection, sql: str) -> list[dict[str, Any]]:
    return [dict(row) for row in connection.execute(sql).fetchall()]


def _count(connection: sqlite3.Connection, table: str) -> int:
    # Table names are fixed internal constants at every call site.
    return int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def get_overview(connection: sqlite3.Connection) -> dict[str, Any]:
    """Return stored record counts and the latest campaign, without inferred metrics."""
    counts = {
        "targets": _count(connection, "targets"),
        "target_versions": _count(connection, "target_versions"),
        "builds": _count(connection, "builds"),
        "campaigns": _count(connection, "campaigns"),
        "artifacts": _count(connection, "artifacts"),
        "observations": _count(connection, "observations"),
        "sanitizer_runs": _count(connection, "sanitizer_runs"),
    }
    latest = connection.execute(
        """
        SELECT campaign_uid, status, duration_seconds, total_execs,
               saved_crashes_reported, saved_hangs_reported, started_at, ended_at
        FROM campaigns
        ORDER BY started_at DESC, id DESC
        LIMIT 1
        """
    ).fetchone()
    return {"counts": counts, "latest_campaign": dict(latest) if latest else None}


def list_campaigns(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """List campaign records with their target, version and build profile."""
    return _rows(
        connection,
        f"""
        SELECT c.id, c.campaign_uid, t.name AS target_name, tv.version AS target_version,
               b.profile AS build_profile, b.build_role, c.status, c.duration_seconds,
               c.total_execs, c.saved_crashes_reported, c.saved_hangs_reported,
               c.started_at, c.ended_at
        FROM campaigns AS c
        JOIN targets AS t ON t.id = c.target_id
        JOIN target_versions AS tv
          ON tv.id = c.target_version_id AND tv.target_id = c.target_id
        JOIN builds AS b
          ON b.id = c.build_id
         AND b.target_id = c.target_id
         AND b.target_version_id = c.target_version_id
        ORDER BY c.started_at DESC, c.id DESC
        LIMIT {PAGE_SIZE}
        """,
    )


def list_builds(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """List builds with target/version identity and recorded build metadata."""
    return _rows(
        connection,
        f"""
        SELECT b.id, t.name AS target_name, tv.version AS target_version,
               b.profile, b.build_role, b.build_status, b.compiler_version,
               b.cmake_build_type, b.aflpp_version, b.afl_instrumented_locations,
               b.started_at, b.ended_at
        FROM builds AS b
        JOIN targets AS t ON t.id = b.target_id
        JOIN target_versions AS tv
          ON tv.id = b.target_version_id AND tv.target_id = b.target_id
        ORDER BY b.recorded_at DESC, b.id DESC
        LIMIT {PAGE_SIZE}
        """,
    )


def list_observations(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """List only ingested crash/hang observations, preserving original artifact identity."""
    return _rows(
        connection,
        f"""
        SELECT o.id, o.observation_uid, o.observation_kind, o.afl_worker_name,
               o.afl_source_filename, o.observed_signal, o.observed_exit_code,
               o.ingested_at, t.name AS target_name, tv.version AS target_version,
               c.campaign_uid, a.sha256 AS artifact_sha256, a.size_bytes AS artifact_size_bytes
        FROM observations AS o
        JOIN targets AS t ON t.id = o.target_id
        JOIN target_versions AS tv
          ON tv.id = o.target_version_id AND tv.target_id = o.target_id
        JOIN campaigns AS c
          ON c.id = o.campaign_id AND c.target_id = o.target_id
         AND c.target_version_id = o.target_version_id AND c.build_id = o.build_id
        JOIN artifacts AS a ON a.id = o.original_artifact_id
        ORDER BY o.ingested_at DESC, o.id DESC
        LIMIT {PAGE_SIZE}
        """,
    )


def list_sanitizer_runs(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """List persisted sanitizer attempts; an empty list means no runs were recorded."""
    return _rows(
        connection,
        f"""
        SELECT sr.id, sr.run_uid, sr.execution_status, sr.assessment,
               sr.sanitizer_families_json, sr.attempt_started_at, sr.attempt_finished_at,
               sr.cleanup_status, sr.stdout_capture_state, sr.stderr_capture_state,
               o.observation_uid, o.observation_kind,
               t.name AS target_name, tv.version AS target_version,
               db.profile AS diagnostic_build_profile
        FROM sanitizer_runs AS sr
        JOIN observations AS o ON o.id = sr.observation_id
        JOIN targets AS t ON t.id = sr.target_id
        JOIN target_versions AS tv
          ON tv.id = sr.target_version_id AND tv.target_id = sr.target_id
        JOIN builds AS db
          ON db.id = sr.diagnostic_build_id
         AND db.target_id = sr.target_id
         AND db.target_version_id = sr.target_version_id
        ORDER BY sr.attempt_started_at DESC, sr.id DESC
        LIMIT {PAGE_SIZE}
        """,
    )
