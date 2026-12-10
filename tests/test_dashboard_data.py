"""Tests for the KEKKAI dashboard's read-only evidence queries."""
import sqlite3
import unittest

from dashboard.data import (
    get_overview,
    list_builds,
    list_campaigns,
    list_observations,
    list_sanitizer_runs,
    list_targets,
)


def make_connection():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.executescript(
        """
        CREATE TABLE targets (id INTEGER PRIMARY KEY, name TEXT, description TEXT, created_at TEXT);
        CREATE TABLE target_versions (id INTEGER PRIMARY KEY, target_id INTEGER, version TEXT);
        CREATE TABLE builds (
            id INTEGER PRIMARY KEY, target_id INTEGER, target_version_id INTEGER,
            profile TEXT, build_role TEXT, build_status TEXT, compiler_version TEXT,
            cmake_build_type TEXT, aflpp_version TEXT, afl_instrumented_locations INTEGER,
            recorded_at TEXT, started_at TEXT, ended_at TEXT
        );
        CREATE TABLE campaigns (
            id INTEGER PRIMARY KEY, campaign_uid TEXT, target_id INTEGER,
            target_version_id INTEGER, build_id INTEGER, status TEXT,
            duration_seconds INTEGER, total_execs INTEGER,
            saved_crashes_reported INTEGER, saved_hangs_reported INTEGER,
            started_at TEXT, ended_at TEXT
        );
        CREATE TABLE artifacts (id INTEGER PRIMARY KEY, sha256 TEXT, size_bytes INTEGER);
        CREATE TABLE observations (
            id INTEGER PRIMARY KEY, observation_uid TEXT, target_id INTEGER,
            target_version_id INTEGER, build_id INTEGER, campaign_id INTEGER,
            original_artifact_id INTEGER, observation_kind TEXT, afl_worker_name TEXT,
            afl_source_filename TEXT, observed_signal INTEGER, observed_exit_code INTEGER,
            ingested_at TEXT
        );
        CREATE TABLE sanitizer_runs (
            id INTEGER PRIMARY KEY, run_uid TEXT, source_build_id INTEGER, campaign_id INTEGER,
            observation_id INTEGER, diagnostic_build_id INTEGER, original_artifact_id INTEGER,
            execution_status TEXT, harness_exec_succeeded INTEGER, exit_code INTEGER,
            signal_number INTEGER, assessment TEXT, sanitizer_families_json TEXT,
            cleanup_status TEXT, attempt_started_at TEXT, attempt_finished_at TEXT,
            execution_started_at TEXT, execution_finished_at TEXT,
            stdout_capture_state TEXT, stderr_capture_state TEXT
        );
        INSERT INTO targets VALUES (1, 'libpng', 'PNG target', '2026-12-01T00:00:00.000000Z');
        INSERT INTO target_versions VALUES (1, 1, '1.6.59');
        INSERT INTO builds VALUES
            (1, 1, 1, 'afl-ubsan', 'fuzz', 'completed', 'clang 21', 'Release',
             'AFL++ 4', 1257, '2026-12-01T00:00:00.000000Z',
             '2026-12-01T00:00:00.000000Z', '2026-12-01T00:05:00.000000Z'),
            (2, 1, 1, 'asan-ubsan', 'diagnostic_replay', 'completed', 'clang 21',
             'Debug', NULL, NULL, '2026-12-02T00:00:00.000000Z',
             '2026-12-02T00:00:00.000000Z', '2026-12-02T00:01:00.000000Z');
        INSERT INTO campaigns VALUES
            (1, 'campaign-20261201T000000Z-abcdef123456', 1, 1, 1, 'completed',
             300, 286223, 0, 0, '2026-12-01T00:00:00.000000Z',
             '2026-12-01T00:05:00.000000Z');
        """
    )
    return connection


class DashboardDataTests(unittest.TestCase):
    def setUp(self):
        self.connection = make_connection()

    def tearDown(self):
        self.connection.close()

    def test_overview_uses_persisted_counts_and_latest_campaign(self):
        overview = get_overview(self.connection)
        self.assertEqual(overview["counts"]["campaigns"], 1)
        self.assertEqual(overview["counts"]["observations"], 0)
        self.assertEqual(overview["counts"]["sanitizer_runs"], 0)
        self.assertEqual(overview["latest_campaign"]["total_execs"], 286223)
        self.assertEqual(overview["latest_campaign"]["saved_crashes_reported"], 0)

    def test_empty_database_sections_return_empty_lists(self):
        self.assertEqual(list_observations(self.connection), [])
        self.assertEqual(list_sanitizer_runs(self.connection), [])

    def test_campaigns_include_target_and_build_provenance(self):
        rows = list_campaigns(self.connection)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["target_name"], "libpng")
        self.assertEqual(rows[0]["target_version"], "1.6.59")
        self.assertEqual(rows[0]["build_profile"], "afl-ubsan")

    def test_builds_include_role_and_status(self):
        rows = list_builds(self.connection)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["build_role"], "diagnostic_replay")
        self.assertEqual(rows[0]["build_status"], "completed")

    def test_targets_include_recorded_counts(self):
        row = list_targets(self.connection)[0]
        self.assertEqual(row["name"], "libpng")
        self.assertEqual(row["version_count"], 1)
        self.assertEqual(row["build_count"], 2)
        self.assertEqual(row["campaign_count"], 1)

    def test_observation_query_preserves_original_artifact_hash(self):
        self.connection.execute("INSERT INTO artifacts VALUES (1, ?, 4)", ("a" * 64,))
        self.connection.execute(
            """INSERT INTO observations VALUES
            (1, ?, 1, 1, 1, 1, 1, 'crash', 'default', 'id:000001',
             11, NULL, '2026-12-01T00:02:00.000000Z')""",
            ("obs-" + "b" * 64,),
        )
        row = list_observations(self.connection)[0]
        self.assertEqual(row["artifact_sha256"], "a" * 64)
        self.assertEqual(row["observation_kind"], "crash")

    def test_sanitizer_query_uses_schema_v2_columns_and_provenance(self):
        self.connection.execute("INSERT INTO artifacts VALUES (1, ?, 4)", ("a" * 64,))
        self.connection.execute(
            """INSERT INTO observations VALUES
            (1, ?, 1, 1, 1, 1, 1, 'crash', 'default', 'id:000001',
             11, NULL, '2026-12-01T00:02:00.000000Z')""",
            ("obs-" + "b" * 64,),
        )
        self.connection.execute(
            """INSERT INTO sanitizer_runs VALUES
            (1, '12345678-1234-4234-8234-123456789abc', 1, 1, 1, 2, 1,
             'exited', 1, 0, NULL, 'no_signature_observed', '[]', 'complete',
             '2026-12-02T00:00:00.000000Z', '2026-12-02T00:00:01.000000Z',
             '2026-12-02T00:00:00.100000Z', '2026-12-02T00:00:00.900000Z',
             'complete', 'complete')"""
        )
        rows = list_sanitizer_runs(self.connection)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["assessment"], "no_signature_observed")
        self.assertEqual(rows[0]["observation_uid"], "obs-" + "b" * 64)
        self.assertEqual(rows[0]["source_build_profile"], "afl-ubsan")
        self.assertEqual(rows[0]["diagnostic_build_profile"], "asan-ubsan")


if __name__ == "__main__":
    unittest.main()
