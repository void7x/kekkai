"""KEKKAI local operator console."""
from __future__ import annotations

import hmac
import logging
import os
import secrets
import sqlite3

from flask import Flask, jsonify, redirect, render_template, request, url_for

from . import data, db, operations


def create_app(test_config=None):
    """Create the local console and register its bounded operator actions."""
    app = Flask(__name__)
    app.config.from_mapping(
        KEKKAI_EVIDENCE_DB=os.environ.get("KEKKAI_EVIDENCE_DB"),
        KEKKAI_SQLITE_BUSY_TIMEOUT_MS=5000,
        KEKKAI_CSRF_TOKEN=secrets.token_urlsafe(32),
    )
    if test_config is not None:
        app.config.update(test_config)
    db.init_app(app)

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; img-src 'self' data:; "
            "script-src 'self'; connect-src 'self'; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
        )
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    def csrf_ok():
        supplied = request.headers.get("X-Kekkai-CSRF", "")
        expected = app.config["KEKKAI_CSRF_TOKEN"]
        if not hmac.compare_digest(supplied, expected):
            return False
        origin = request.headers.get("Origin")
        return not origin or origin == request.host_url.rstrip("/")

    def action_error(message, status=400):
        return jsonify({"ok": False, "error": message}), status

    def render_section(title, subtitle, active, section, **context):
        return render_template(
            "dashboard/page.html", title=title, subtitle=subtitle,
            active=active, section=section,
            csrf_token=app.config["KEKKAI_CSRF_TOKEN"], **context
        )

    @app.get("/healthz")
    def healthz():
        try:
            db.check_health()
            operations.adapter_config()
        except (db.DashboardDatabaseError, operations.OperatorError, OSError, ValueError):
            app.logger.warning("KEKKAI console health check failed")
            return {"status": "unhealthy"}, 503
        return {"status": "ok"}, 200

    @app.get("/")
    def index():
        return redirect(url_for("console"))

    @app.get("/overview")
    def overview():
        return redirect(url_for("console"))

    @app.get("/console")
    def console():
        try:
            snapshot = operations.console_snapshot(
                db.get_db(), app.config.get("KEKKAI_EVIDENCE_DB")
            )
            return render_section(
                "Command centre",
                "Operate the pinned libpng research pipeline and inspect its evidence.",
                "console", "console", snapshot=snapshot
            )
        except (db.DashboardDatabaseError, operations.OperatorError, sqlite3.Error, OSError, ValueError):
            app.logger.warning("KEKKAI command centre could not load")
            return render_template(
                "dashboard/error.html", title="Console unavailable",
                message="Check the evidence database and the pinned libpng adapter configuration."
            ), 503

    @app.get("/campaigns")
    def campaigns():
        try:
            connection = db.get_db()
            snapshot = operations.console_snapshot(connection, app.config.get("KEKKAI_EVIDENCE_DB"))
            return render_section(
                "Campaigns",
                "Campaign records from the evidence store and the authenticated campaign volume.",
                "campaigns", "campaigns",
                campaigns=snapshot["campaigns"],
                stored_campaigns=data.list_campaigns(connection),
                task=snapshot["task"],
            )
        except (db.DashboardDatabaseError, operations.OperatorError, sqlite3.Error, OSError, ValueError):
            return render_template(
                "dashboard/error.html", title="Campaign records unavailable",
                message="The campaign store or evidence database could not be read."
            ), 503

    @app.get("/targets-builds")
    def targets_builds():
        try:
            connection = db.get_db()
            snapshot = operations.console_snapshot(
                connection, app.config.get("KEKKAI_EVIDENCE_DB")
            )
            return render_section(
                "Targets & Builds",
                "Pinned target identity, reviewed build profiles and recorded provenance.",
                "targets-builds", "targets-builds",
                targets=data.list_targets(connection), builds=data.list_builds(connection),
                target=snapshot["target"], snapshot=snapshot,
            )
        except (db.DashboardDatabaseError, operations.OperatorError, sqlite3.Error, OSError, ValueError):
            return render_template(
                "dashboard/error.html", title="Target information unavailable",
                message="The evidence database or adapter configuration could not be read."
            ), 503

    @app.get("/evidence")
    def evidence():
        try:
            snapshot = operations.console_snapshot(
                db.get_db(), app.config.get("KEKKAI_EVIDENCE_DB")
            )
            return render_section(
                "Evidence",
                "Imported observations remain linked to their original campaign and artifact.",
                "evidence", "evidence",
                observations=data.list_observations(db.get_db()),
                campaigns=snapshot["campaigns"], task=snapshot["task"],
            )
        except (db.DashboardDatabaseError, operations.OperatorError, sqlite3.Error, OSError, ValueError):
            return render_template(
                "dashboard/error.html", title="Evidence unavailable",
                message="The evidence database or campaign volume could not be read."
            ), 503

    @app.get("/sanitizer")
    def sanitizer():
        try:
            connection = db.get_db()
            observations = data.list_observations(connection)
            diagnostic_builds = [
                dict(row) for row in connection.execute(
                    """SELECT b.id, b.profile, t.name AS target_name, tv.version
                       FROM builds b
                       JOIN targets t ON t.id = b.target_id
                       JOIN target_versions tv ON tv.id = b.target_version_id
                           AND tv.target_id = b.target_id
                       WHERE b.build_role = 'diagnostic_replay'
                         AND b.build_status = 'completed'
                       ORDER BY b.recorded_at DESC, b.id DESC"""
                ).fetchall()
            ]
            return render_section(
                "Sanitizer replay",
                "Replay one imported observation against a registered diagnostic build.",
                "sanitizer", "sanitizer",
                observations=observations, diagnostic_builds=diagnostic_builds,
                sanitizer_runs=data.list_sanitizer_runs(connection),
                task=operations.task_snapshot(),
            )
        except (db.DashboardDatabaseError, sqlite3.Error, OSError, ValueError):
            return render_template(
                "dashboard/error.html", title="Sanitizer data unavailable",
                message="The evidence database could not be read."
            ), 503

    @app.get("/progress")
    def progress():
        try:
            connection = db.get_db()
            return render_section(
                "Pipeline",
                "Implemented operations and work that has not yet passed acceptance.",
                "progress", "progress",
                snapshot=operations.console_snapshot(
                    connection, app.config.get("KEKKAI_EVIDENCE_DB")
                )
            )
        except (db.DashboardDatabaseError, operations.OperatorError, sqlite3.Error, OSError, ValueError):
            return render_template(
                "dashboard/error.html", title="Pipeline status unavailable",
                message="The evidence database or adapter configuration could not be read."
            ), 503

    @app.get("/api/state")
    def api_state():
        try:
            return jsonify({
                "ok": True,
                **operations.console_snapshot(
                    db.get_db(), app.config.get("KEKKAI_EVIDENCE_DB")
                ),
            })
        except (db.DashboardDatabaseError, operations.OperatorError, sqlite3.Error, OSError, ValueError):
            return jsonify({"ok": False, "error": "Console state is unavailable."}), 503

    @app.post("/api/actions/campaign/start")
    def api_campaign_start():
        if not csrf_ok():
            return action_error("Request origin or session token was not accepted.", 403)
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return action_error("Expected a JSON object.")
        if body.get("confirm") != "RUN LIBPNG CAMPAIGN":
            return action_error("Type RUN LIBPNG CAMPAIGN to authorize the bounded run.", 400)
        try:
            db.get_db()
            result = operations.start_campaign(app.config.get("KEKKAI_EVIDENCE_DB"))
            return jsonify({"ok": True, "task": result}), 202
        except (db.DashboardDatabaseError, operations.OperatorError, OSError, ValueError):
            return action_error("Campaign could not be started. Check target readiness and the worker log.", 409)

    @app.post("/api/actions/campaign/stop")
    def api_campaign_stop():
        if not csrf_ok():
            return action_error("Request origin or session token was not accepted.", 403)
        try:
            return jsonify({"ok": True, **operations.stop_campaign()}), 202
        except operations.OperatorError as exc:
            return action_error(str(exc), 409)

    @app.post("/api/actions/evidence/import")
    def api_evidence_import():
        if not csrf_ok():
            return action_error("Request origin or session token was not accepted.", 403)
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return action_error("Expected a JSON object.")
        uid = body.get("campaign_uid")
        try:
            connection = db.get_db()
            existing = connection.execute(
                "SELECT 1 FROM campaigns WHERE campaign_uid = ? LIMIT 1", (uid,)
            ).fetchone()
            if existing:
                return action_error("This campaign is already registered in the evidence store.", 409)
            result = operations.start_import(app.config.get("KEKKAI_EVIDENCE_DB"), uid)
            return jsonify({"ok": True, "task": result}), 202
        except (db.DashboardDatabaseError, operations.OperatorError):
            return action_error("Evidence import could not be started.", 409)

    @app.post("/api/actions/sanitizer/run")
    def api_sanitizer_run():
        if not csrf_ok():
            return action_error("Request origin or session token was not accepted.", 403)
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return action_error("Expected a JSON object.")
        uid = body.get("observation_uid")
        build_id = body.get("diagnostic_build_id")
        if type(build_id) is not int:
            return action_error("Select a registered diagnostic build.")
        try:
            connection = db.get_db()
            match = connection.execute(
                """SELECT 1
                   FROM observations o
                   JOIN builds b ON b.id = ?
                     AND b.target_id = o.target_id
                     AND b.target_version_id = o.target_version_id
                     AND b.build_role = 'diagnostic_replay'
                     AND b.build_status = 'completed'
                   WHERE o.observation_uid = ? LIMIT 1""",
                (build_id, uid),
            ).fetchone()
            if not match:
                return action_error("No matching observation and completed diagnostic build were found.", 404)
            result = operations.start_sanitizer(
                app.config.get("KEKKAI_EVIDENCE_DB"), uid, build_id
            )
            return jsonify({"ok": True, "task": result}), 202
        except (db.DashboardDatabaseError, operations.OperatorError):
            return action_error("Sanitizer replay could not be started.", 409)

    return app
