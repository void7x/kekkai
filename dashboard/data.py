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
        FROM campaigns ORDER BY started_at DESC, id DESC LIMIT 1
        """
    ).fetchone()
    return {"counts": counts, "latest_campaign": dict(latest) if latest else None}


def list_campaigns(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """List campaign records with their target, version and build profile."""
    return _rows(connection, f"""
        SELECT c.id, c.campaign_uid, t.name AS target_name, tv.version AS target_version,
               b.profile AS build_profile, b.build_role, c.status, c.duration_seconds,
               c.total_execs, c.saved_crashes_reported, c.saved_hangs_reported,
               c.started_at, c.ended_at
        FROM campaigns c
        JOIN targets t ON t.id = c.target_id
        JOIN target_versions tv ON tv.id = c.target_version_id AND tv.target_id = c.target_id
        JOIN builds b ON b.id = c.build_id AND b.target_id = c.target_id
                     AND b.target_version_id = c.target_version_id
        ORDER BY c.started_at DESC, c.id DESC LIMIT {PAGE_SIZE}
    """)


def list_targets(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """List targets and their recorded versions/build/campaign counts."""
    return _rows(connection, f"""
        SELECT t.id, t.name, t.description, t.created_at,
               (SELECT COUNT(*) FROM target_versions tv WHERE tv.target_id = t.id) AS version_count,
               (SELECT COUNT(*) FROM builds b WHERE b.target_id = t.id) AS build_count,
               (SELECT COUNT(*) FROM campaigns c WHERE c.target_id = t.id) AS campaign_count
        FROM targets t ORDER BY t.name LIMIT {PAGE_SIZE}
    """)


def list_builds(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """List builds with target/version identity and recorded build metadata."""
    return _rows(connection, f"""
        SELECT b.id, t.name AS target_name, tv.version AS target_version,
               b.profile, b.build_role, b.build_status, b.compiler_version,
               b.cmake_build_type, b.aflpp_version, b.afl_instrumented_locations,
               b.started_at, b.ended_at
        FROM builds b
        JOIN targets t ON t.id = b.target_id
        JOIN target_versions tv ON tv.id = b.target_version_id AND tv.target_id = b.target_id
        ORDER BY b.recorded_at DESC, b.id DESC LIMIT {PAGE_SIZE}
    """)


def list_observations(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """List ingested crash/hang observations with original artifact identity."""
    return _rows(connection, f"""
        SELECT o.id, o.observation_uid, o.observation_kind, o.afl_worker_name,
               o.afl_source_filename, o.observed_signal, o.observed_exit_code,
               o.ingested_at, t.name AS target_name, tv.version AS target_version,
               c.campaign_uid, a.sha256 AS artifact_sha256, a.size_bytes AS artifact_size_bytes
        FROM observations o
        JOIN targets t ON t.id = o.target_id
        JOIN target_versions tv ON tv.id = o.target_version_id AND tv.target_id = o.target_id
        JOIN campaigns c ON c.id = o.campaign_id AND c.target_id = o.target_id
             AND c.target_version_id = o.target_version_id AND c.build_id = o.build_id
        JOIN artifacts a ON a.id = o.original_artifact_id
        ORDER BY o.ingested_at DESC, o.id DESC LIMIT {PAGE_SIZE}
    """)


def list_sanitizer_runs(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    """List persisted sanitizer attempts with source and diagnostic provenance."""
    return _rows(connection, f"""
        SELECT sr.id, sr.run_uid, sr.execution_status, sr.harness_exec_succeeded,
               sr.exit_code, sr.signal_number, sr.assessment, sr.sanitizer_families_json,
               sr.cleanup_status, sr.attempt_started_at, sr.attempt_finished_at,
               sr.execution_started_at, sr.execution_finished_at,
               sr.stdout_capture_state, sr.stderr_capture_state,
               o.observation_uid, o.observation_kind,
               t.name AS target_name, tv.version AS target_version,
               c.campaign_uid, source.profile AS source_build_profile,
               diagnostic.profile AS diagnostic_build_profile,
               original.sha256 AS original_artifact_sha256
        FROM sanitizer_runs sr
        JOIN observations o ON o.id = sr.observation_id
        JOIN targets t ON t.id = o.target_id
        JOIN target_versions tv ON tv.id = o.target_version_id AND tv.target_id = o.target_id
        JOIN campaigns c ON c.id = sr.campaign_id AND c.target_id = o.target_id
             AND c.target_version_id = o.target_version_id AND c.build_id = sr.source_build_id
        JOIN builds source ON source.id = sr.source_build_id
             AND source.target_id = o.target_id AND source.target_version_id = o.target_version_id
        JOIN builds diagnostic ON diagnostic.id = sr.diagnostic_build_id
             AND diagnostic.target_id = o.target_id AND diagnostic.target_version_id = o.target_version_id
        JOIN artifacts original ON original.id = sr.original_artifact_id
        ORDER BY sr.attempt_started_at DESC, sr.id DESC LIMIT {PAGE_SIZE}
    """)
