"""HTTP and action-boundary tests for the local KEKKAI operator console."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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


class OperatorConsoleRouteTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.evidence_root = Path(self.tempdir.name) / "evidence"
        db_dir = self.evidence_root / "db"
        db_dir.mkdir(parents=True)
        self.db_path = db_dir / "kekkai.db"
        make_database(self.db_path)
        self.app = create_app({
            "TESTING": True,
            "KEKKAI_EVIDENCE_DB": str(self.db_path),
            "KEKKAI_CSRF_TOKEN": "test-token",
        })
        self.client = self.app.test_client()

    def test_root_redirects_to_command_centre(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/console")

    def test_operational_sections_render(self):
        for path in (
            "/console", "/campaigns", "/targets-builds",
            "/evidence", "/sanitizer", "/progress",
        ):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIn(b"KEKKAI", response.data)
        console = self.client.get("/console")
        self.assertIn(b"Run 300-second campaign", console.data)
        self.assertIn(b"RUN LIBPNG CAMPAIGN", self.client.get("/static/dashboard.js").data)

    def test_shared_shell_matches_operational_styles_and_assets(self):
        response = self.client.get("/console")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'class="app-frame"', response.data)
        self.assertIn(b'class="rail"', response.data)
        self.assertIn(b'class="work-area"', response.data)
        self.assertIn(b'class="page-content"', response.data)
        self.assertIn(b'name="kekkai-csrf" content="test-token"', response.data)
        self.assertIn(b"dashboard.css", response.data)
        self.assertIn(b"dashboard.js", response.data)
        self.assertNotIn(b'class="shell"', response.data)
        self.assertNotIn(b"READ ONLY</span>", response.data)

    def test_console_state_reads_actual_adapter_and_database(self):
        response = self.client.get("/api/state")
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["target"]["name"], "libpng")
        self.assertEqual(body["target"]["version"], "1.6.59")
        self.assertEqual(body["counts"]["observations"], 0)

    def test_campaign_start_requires_csrf_and_typed_authorization(self):
        with patch("dashboard.operations.start_campaign") as start:
            no_token = self.client.post(
                "/api/actions/campaign/start",
                json={"confirm": "RUN LIBPNG CAMPAIGN"},
            )
            self.assertEqual(no_token.status_code, 403)
            wrong_phrase = self.client.post(
                "/api/actions/campaign/start",
                headers={"X-Kekkai-CSRF": "test-token"},
                json={"confirm": "yes"},
            )
            self.assertEqual(wrong_phrase.status_code, 400)
            start.assert_not_called()

    def test_authorized_campaign_action_calls_only_campaign_service(self):
        with patch("dashboard.operations.start_campaign", return_value={"active": True}) as start:
            response = self.client.post(
                "/api/actions/campaign/start",
                headers={"X-Kekkai-CSRF": "test-token"},
                json={"confirm": "RUN LIBPNG CAMPAIGN"},
            )
        self.assertEqual(response.status_code, 202)
        self.assertTrue(response.get_json()["ok"])
        start.assert_called_once_with(str(self.db_path))

    def test_stop_action_rejects_missing_csrf(self):
        response = self.client.post("/api/actions/campaign/stop", json={})
        self.assertEqual(response.status_code, 403)

    def test_evidence_import_rejects_campaign_already_registered(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            """INSERT INTO targets(id,name,description,created_at) VALUES(1,'libpng','', 'now')"""
        )
        conn.execute(
            """INSERT INTO target_versions(id,target_id,version) VALUES(1,1,'1.6.59')"""
        )
        conn.execute(
            """INSERT INTO builds(id,target_id,target_version_id,profile,build_role,build_status,recorded_at)
               VALUES(1,1,1,'libpng-afl-ubsan','fuzz','completed','now')"""
        )
        conn.execute(
            """INSERT INTO campaigns(id,campaign_uid,target_id,target_version_id,build_id,status,
               duration_seconds,started_at) VALUES(1,'campaign-20261201T173235Z-d4dc0b4207ae',
               1,1,1,'completed',300,'now')"""
        )
        conn.commit()
        conn.close()
        with patch("dashboard.operations.start_import") as start:
            response = self.client.post(
                "/api/actions/evidence/import",
                headers={"X-Kekkai-CSRF": "test-token"},
                json={"campaign_uid": "campaign-20261201T173235Z-d4dc0b4207ae"},
            )
        self.assertEqual(response.status_code, 409)
        start.assert_not_called()

    def test_get_routes_do_not_mutate_evidence_database(self):
        before = self.db_path.read_bytes()
        for path in (
            "/console", "/campaigns", "/targets-builds",
            "/evidence", "/sanitizer", "/progress", "/api/state",
        ):
            self.client.get(path)
        self.assertEqual(self.db_path.read_bytes(), before)

    def test_security_headers_are_present(self):
        response = self.client.get("/console")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertIn("connect-src 'self'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_missing_database_returns_safe_error_page(self):
        app = create_app({
            "TESTING": True,
            "KEKKAI_EVIDENCE_DB": str(Path(self.tempdir.name) / "missing.sqlite"),
        })
        response = app.test_client().get("/console")
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"Console unavailable", response.data)
        self.assertNotIn(b"missing.sqlite", response.data)


if __name__ == "__main__":
    unittest.main()
