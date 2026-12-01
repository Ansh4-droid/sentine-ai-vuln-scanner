"""Password hashing, JWT auth, and role checks."""

from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import current_app, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

from ..extensions import db
from ..models.entities import User


def hash_password(password: str) -> str:
    return generate_password_hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    return check_password_hash(password_hash, password)


def issue_token(user: User) -> str:
    hours = int(current_app.config["JWT_HOURS"])
    payload = {
        "sub": user.id,
        "role": user.role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=hours),
    }
    return jwt.encode(payload, current_app.config["JWT_SECRET"], algorithm="HS256")


def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, current_app.config["JWT_SECRET"], algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


def user_from_auth_header() -> User | None:
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    payload = decode_token(header[7:].strip())
    if not payload or not payload.get("sub"):
        return None
    return db.session.get(User, payload["sub"])


def auth_required(roles: tuple[str, ...] | None = None):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = user_from_auth_header()
            if user is None:
                return jsonify({"error": "Authentication required."}), 401
            if roles and user.role not in roles:
                return jsonify({"error": "You do not have permission for this action."}), 403
            g.user = user
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def owns(user: User, owner_id: str) -> bool:
    return user.role == "admin" or user.id == owner_id
