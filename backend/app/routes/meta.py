"""Health, tool availability, and OWASP catalog."""

import shutil

from flask import Blueprint, jsonify

from ..scanners import ALLOWED_TOOLS
from ..services.owasp import catalog
from ..utils.security import auth_required

bp = Blueprint("meta", __name__)


@bp.get("/health")
def health():
    return jsonify({"status": "ok", "service": "ai-vulnerability-scanner"})


@bp.get("/owasp")
@auth_required()
def owasp():
    return jsonify(catalog())


@bp.get("/tools")
@auth_required()
def tools():
    status = []
    binaries = {
        "passive": "built-in",
        "subfinder": "subfinder",
        "amass": "amass",
        "httpx": "httpx",
        "katana": "katana",
        "gau": "gau",
        "whatweb": "whatweb",
        "feroxbuster": "feroxbuster",
        "nuclei": "nuclei",
        "zap": "zap-baseline.py",
    }
    for name in ALLOWED_TOOLS:
        binary = binaries[name]
        installed = True if name == "passive" else shutil.which(binary) is not None
        status.append({"name": name, "installed": installed, "binary": binary})
    return jsonify({"tools": status})
