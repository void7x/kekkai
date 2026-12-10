"""HTTP route tests for the local read-only dashboard."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from dashboard import create_app


def make_database(path):
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        PRAGMA user_version = 2;
        CREATE TABLE schema_migrations (id INTEGER PRIMARY KEY);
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
        """
    )
    conn.commit()
    conn.close()


class DashboardRouteTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.db_path = Path(self.tempdir.name) / "evidence.sqlite"
        make_database(self.db_path)
        self.app = create_app({
            "TESTING": True,
            "KEKKAI_EVIDENCE_DB": str(self.db_path),
        })
        self.client = self.app.test_client()

    def test_root_redirects_to_overview(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/overview")

    def test_all_dashboard_sections_render(self):
        for path in (
            "/overview", "/campaigns", "/targets-builds",
            "/evidence", "/sanitizer", "/progress",
        ):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIn(b"KEKKAI", response.data)
                self.assertIn(b"READ ONLY", response.data)

    def test_empty_evidence_is_not_presented_as_findings(self):
        response = self.client.get("/evidence")
        self.assertIn(b"No crash or hang observations have been imported", response.data)
        self.assertNotIn(b"0 findings", response.data)

    def test_security_headers_are_present(self):
        response = self.client.get("/overview")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])

    def test_dashboard_does_not_change_database(self):
        before = self.db_path.read_bytes()
        for path in ("/overview", "/campaigns", "/targets-builds", "/evidence", "/sanitizer", "/progress"):
            self.client.get(path)
        self.assertEqual(self.db_path.read_bytes(), before)

    def test_missing_database_returns_safe_error_page(self):
        app = create_app({
            "TESTING": True,
            "KEKKAI_EVIDENCE_DB": str(Path(self.tempdir.name) / "missing.sqlite"),
        })
        response = app.test_client().get("/overview")
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"Evidence database unavailable", response.data)
        self.assertNotIn(b"missing.sqlite", response.data)


if __name__ == "__main__":
    unittest.main()
