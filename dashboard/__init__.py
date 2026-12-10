"""KEKKAI dashboard Flask application factory."""
from __future__ import annotations

import os

from flask import Flask

from . import db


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

    @app.get("/healthz")
    def healthz():
        try:
            db.check_health()
        except db.DashboardDatabaseError:
            app.logger.warning("dashboard health check failed")
            return {"status": "unhealthy"}, 503
        return {"status": "ok"}, 200

    return app
