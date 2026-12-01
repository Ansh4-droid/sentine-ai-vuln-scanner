"""Persist security-relevant user actions."""

from flask import request

from ..extensions import db
from ..models.entities import AuditLog


def record(user_id: str | None, action: str, detail: str = "") -> None:
    entry = AuditLog(
        user_id=user_id,
        action=action[:120],
        detail=(detail or "")[:1000],
        ip=(request.remote_addr or "")[:64] if request else "",
    )
    db.session.add(entry)
    db.session.commit()
