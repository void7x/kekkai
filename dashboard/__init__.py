"""KEKKAI local, read-only evidence dashboard."""
from __future__ import annotations

import logging
import os
import sqlite3

from flask import Flask, redirect, render_template, url_for

from . import data, db


def create_app(test_config=None):
    """Create the dashboard app without opening the evidence database."""
    app = Flask(__name__)
    app.config.from_mapping(
        KEKKAI_EVIDENCE_DB=os.environ.get("KEKKAI_EVIDENCE_DB"),
        KEKKAI_SQLITE_BUSY_TIMEOUT_MS=5000,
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
            "script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        )
        return response

    @app.get("/healthz")
    def healthz():
        try:
            db.check_health()
        except db.DashboardDatabaseError:
            app.logger.warning("dashboard health check failed")
            return {"status": "unhealthy"}, 503
        return {"status": "ok"}, 200

    @app.get("/")
    def index():
        return redirect(url_for("overview"))

    def render_section(title, subtitle, active, section, loader=None):
        try:
            context = loader(db.get_db()) if loader else {}
            return render_template(
                "dashboard/page.html", title=title, subtitle=subtitle,
                active=active, section=section, **context
            )
        except db.DashboardDatabaseError:
            app.logger.warning("dashboard database unavailable")
            return render_template(
                "dashboard/error.html", title="Evidence database unavailable",
                message="Configure KEKKAI_EVIDENCE_DB with a compatible schema v2 database."
            ), 503
        except sqlite3.Error:
            app.logger.exception("dashboard query failed")
            return render_template(
                "dashboard/error.html", title="Unable to read evidence",
                message="A database query failed. No evidence was changed."
            ), 503

    @app.get("/overview")
    def overview():
        return render_section(
            "Overview", "A read-only view of recorded KEKKAI evidence.", "overview",
            "overview", lambda conn: {"overview": data.get_overview(conn)}
        )

    @app.get("/campaigns")
    def campaigns():
        return render_section(
            "Campaigns", "Recorded AFL++ campaign metadata and reported counters.", "campaigns",
            "campaigns", lambda conn: {"campaigns": data.list_campaigns(conn)}
        )

    @app.get("/targets-builds")
    def targets_builds():
        return render_section(
            "Targets & Builds", "Recorded target versions and build provenance.", "targets-builds",
            "targets-builds", lambda conn: {
                "targets": data.list_targets(conn), "builds": data.list_builds(conn)
            }
        )

    @app.get("/evidence")
    def evidence():
        return render_section(
            "Evidence", "Only imported crash and hang observations appear here.", "evidence",
            "evidence", lambda conn: {"observations": data.list_observations(conn)}
        )

    @app.get("/sanitizer")
    def sanitizer():
        return render_section(
            "Sanitizer Analysis",
            "Persisted replay attempts. A report signature is not, by itself, a confirmed vulnerability.",
            "sanitizer", "sanitizer",
            lambda conn: {"sanitizer_runs": data.list_sanitizer_runs(conn)}
        )

    @app.get("/progress")
    def progress():
        return render_section(
            "Project Progress", "Implementation status is documented separately from runtime evidence.",
            "progress", "progress"
        )

    return app
