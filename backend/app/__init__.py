"""Flask application factory."""

import logging
from pathlib import Path

from flask import Flask, jsonify
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.pool import StaticPool

from .config.settings import INSTANCE_DIR, runtime_config
from .extensions import cors, db, socketio
from .routes import register_blueprints


@event.listens_for(Engine, "connect")
def _sqlite_foreign_keys(dbapi_connection, connection_record):
    try:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()
    except Exception:
        return


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(runtime_config())
    if test_config:
        app.config.update(test_config)
    if app.config["APP_ENV"] == "production":
        if app.config["SECRET_KEY"] in {"dev-change-me", "change-this-secret"}:
            raise RuntimeError("Set SECRET_KEY before running in production.")
        if app.config["JWT_SECRET"] in {"dev-jwt-change-me", "change-this-jwt-secret"}:
            raise RuntimeError("Set JWT_SECRET before running in production.")
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    Path(app.config["REPORT_DIR"]).mkdir(parents=True, exist_ok=True)
    uri = app.config["SQLALCHEMY_DATABASE_URI"]
    if uri.startswith("sqlite"):
        options = {"connect_args": {"check_same_thread": False}}
        if uri.endswith(":memory:"):
            options["poolclass"] = StaticPool
        app.config["SQLALCHEMY_ENGINE_OPTIONS"] = options
    db.init_app(app)
    cors.init_app(app, resources={r"/api/*": {"origins": app.config["CORS_ORIGINS"]}})
    socketio.init_app(app, cors_allowed_origins=app.config["CORS_ORIGINS"])
    register_blueprints(app)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.errorhandler(404)
    def not_found(_error):
        return jsonify({"error": "The requested resource was not found."}), 404

    @app.errorhandler(405)
    def method_not_allowed(_error):
        return jsonify({"error": "That method is not allowed."}), 405

    @app.errorhandler(413)
    def too_large(_error):
        return jsonify({"error": "The request is too large."}), 413

    with app.app_context():
        from . import models  # noqa: F401

        db.create_all()
    return app
