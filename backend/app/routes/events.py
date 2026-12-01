"""Socket.IO subscription for a scan the caller owns."""

from flask import request
from flask_socketio import join_room

from ..extensions import db, socketio
from ..models.entities import Scan
from ..utils.security import decode_token


@socketio.on("connect")
def connect(auth=None):
    token = ""
    if isinstance(auth, dict):
        token = str(auth.get("token") or "")
    if not token:
        token = str(request.args.get("token") or "")
    payload = decode_token(token) if token else None
    if not payload:
        return False
    return True


@socketio.on("subscribe_scan")
def subscribe_scan(data):
    token = ""
    auth = request.event.get("auth") if hasattr(request, "event") else None
    if isinstance(data, dict):
        token = str(data.get("token") or "")
    payload = decode_token(token) if token else None
    if not payload:
        return
    scan = db.session.get(Scan, str((data or {}).get("scan_id") or ""))
    if scan is None or (payload.get("role") != "admin" and scan.user_id != payload.get("sub")):
        return
    join_room(f"scan_{scan.id}")
