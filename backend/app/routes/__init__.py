"""Register HTTP blueprints and the scan socket handlers."""

from flask import Flask

from .ai_routes import bp as ai_bp
from .auth import bp as auth_bp
from .dashboard import bp as dashboard_bp
from .findings import bp as findings_bp
from .meta import bp as meta_bp
from .reports import bp as reports_bp
from .scans import bp as scans_bp
from .settings import bp as settings_bp
from .targets import bp as targets_bp


def register_blueprints(app: Flask) -> None:
    app.register_blueprint(auth_bp, url_prefix="/api/auth")
    app.register_blueprint(targets_bp, url_prefix="/api/targets")
    app.register_blueprint(scans_bp, url_prefix="/api/scans")
    app.register_blueprint(findings_bp, url_prefix="/api/findings")
    app.register_blueprint(dashboard_bp, url_prefix="/api/dashboard")
    app.register_blueprint(ai_bp, url_prefix="/api/ai")
    app.register_blueprint(reports_bp, url_prefix="/api/reports")
    app.register_blueprint(settings_bp, url_prefix="/api/settings")
    app.register_blueprint(meta_bp, url_prefix="/api")
    from . import events  # noqa: F401
