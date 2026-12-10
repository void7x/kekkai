import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from dashboard import create_app
from dashboard import db as dashboard_db


V2_TABLES = (
    "schema_migrations",
    "targets",
    "target_versions",
    "builds",
    "campaigns",
    "artifacts",
    "observations",
    "sanitizer_runs",
)


class DashboardDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.db_path = Path(self.tempdir.name) / "evidence.sqlite"

    def _create_database(self, path=None, version=2, tables=V2_TABLES):
        target = Path(path or self.db_path)
        conn = sqlite3.connect(target)
        try:
            for table in tables:
                conn.execute(f'CREATE TABLE "{table}" (id INTEGER PRIMARY KEY)')
            conn.execute(f"PRAGMA user_version = {int(version)}")
            conn.commit()
        finally:
            conn.close()

    def _app(self, path=None):
        return create_app(
            {
                "TESTING": True,
                "KEKKAI_EVIDENCE_DB": str(path or self.db_path),
                "KEKKAI_SQLITE_BUSY_TIMEOUT_MS": 2500,
            }
        )

    def test_required_tables_match_v2_contract(self):
        self.assertEqual(dashboard_db.REQUIRED_TABLES, frozenset(V2_TABLES))
        self.assertEqual(dashboard_db.SCHEMA_VERSION, 2)

    def test_application_factory_does_not_open_database(self):
        missing = Path(self.tempdir.name) / "not-created.sqlite"
        app = create_app({"TESTING": True, "KEKKAI_EVIDENCE_DB": str(missing)})
        self.assertTrue(app.testing)
        self.assertEqual(app.name, "dashboard")
        self.assertFalse(missing.exists())

    def test_readonly_uri_uses_mode_ro(self):
        uri = dashboard_db._readonly_uri(self.db_path)
        self.assertTrue(uri.startswith("file:"))
        self.assertIn("mode=ro", uri)
        self.assertNotIn("mode=rw", uri)
        self.assertNotIn("immutable=1", uri)

    def test_successful_read_only_database_connection(self):
        self._create_database()
        app = self._app()

        with app.app_context():
            conn = dashboard_db.get_db()
            self.assertIs(conn.row_factory, sqlite3.Row)
            self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0], 1)
            self.assertEqual(conn.execute("PRAGMA trusted_schema").fetchone()[0], 0)
            self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone()[0], 2500)

    def test_sqlite_rejects_attempted_writes(self):
        self._create_database()
        app = self._app()

        with app.app_context():
            conn = dashboard_db.get_db()
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("CREATE TABLE should_not_exist (id INTEGER)")
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute('INSERT INTO targets (id) VALUES (1)')

            conn.execute("PRAGMA query_only = OFF")
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute('INSERT INTO targets (id) VALUES (1)')

    def test_query_only_and_trusted_schema_settings(self):
        self._create_database()
        app = self._app()

        with app.app_context():
            conn = dashboard_db.get_db()
            self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0], 1)
            self.assertEqual(conn.execute("PRAGMA trusted_schema").fetchone()[0], 0)

    def test_missing_database_handling(self):
        missing_path = Path(self.tempdir.name) / "missing.sqlite"
        response = self._app(missing_path).test_client().get("/healthz")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json(), {"status": "unhealthy"})

    def test_invalid_schema_version_handling(self):
        self._create_database(version=1)
        response = self._app().test_client().get("/healthz")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json(), {"status": "unhealthy"})

    def test_missing_required_tables(self):
        self._create_database(tables=V2_TABLES[:3])
        response = self._app().test_client().get("/healthz")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json(), {"status": "unhealthy"})

    def test_symlink_file_rejection(self):
        self._create_database()
        link_path = Path(self.tempdir.name) / "evidence-link.sqlite"
        try:
            os.symlink(self.db_path, link_path)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available on this platform")

        response = self._app(link_path).test_client().get("/healthz")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json(), {"status": "unhealthy"})

    def test_symlinked_parent_rejection(self):
        real_dir = Path(self.tempdir.name) / "real"
        real_dir.mkdir()
        self._create_database(real_dir / "evidence.sqlite")
        link_dir = Path(self.tempdir.name) / "linked"
        try:
            os.symlink(real_dir, link_dir, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available on this platform")

        response = self._app(link_dir / "evidence.sqlite").test_client().get("/healthz")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json(), {"status": "unhealthy"})

    def test_directory_as_database_path_rejected(self):
        directory = Path(self.tempdir.name) / "not-a-file.sqlite"
        directory.mkdir()
        response = self._app(directory).test_client().get("/healthz")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json(), {"status": "unhealthy"})

    def test_connection_closed_at_appcontext_teardown(self):
        self._create_database()
        app = self._app()

        with app.app_context():
            conn = dashboard_db.get_db()
            self.assertIs(dashboard_db.get_db(), conn)
            conn.execute("SELECT 1").fetchone()

        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")

    def test_health_endpoint_success(self):
        self._create_database()
        response = self._app().test_client().get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"status": "ok"})

    def test_http_errors_do_not_leak_database_path(self):
        missing_path = Path(self.tempdir.name) / "secret-evidence-store.sqlite"
        response = self._app(missing_path).test_client().get("/healthz")
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(str(missing_path), body)
        self.assertNotIn("secret-evidence-store.sqlite", body)


if __name__ == "__main__":
    unittest.main()
