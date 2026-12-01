"""Authentication routes."""

import re

from flask import Blueprint, g, jsonify, request

from ..extensions import db
from ..models.entities import User, UserSetting
from ..utils.audit import record
from ..utils.rate_limit import allow
from ..utils.security import auth_required, hash_password, issue_token, verify_password

bp = Blueprint("auth", __name__)
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _client_key() -> str:
    return request.remote_addr or "local"


@bp.post("/register")
def register():
    if not allow(f"register:{_client_key()}", 5, 60):
        return jsonify({"error": "Too many attempts. Wait a minute and try again."}), 429
    data = request.get_json(silent=True) or {}
    username = str(data.get("username") or "").strip()
    email = str(data.get("email") or "").strip().lower()
    password = str(data.get("password") or "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        return jsonify({"error": "Username must be 3-32 characters and use letters, numbers, dot, dash, or underscore."}), 400
    if not EMAIL_RE.match(email) or len(email) > 255:
        return jsonify({"error": "Enter a valid email address."}), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify({"error": "Password must be 8-128 characters."}), 400
    if User.query.filter((User.email == email) | (User.username == username)).first():
        return jsonify({"error": "That username or email is already registered."}), 409
    role = "admin" if User.query.count() == 0 else "analyst"
    user = User(username=username, email=email, password_hash=hash_password(password), role=role)
    db.session.add(user)
    db.session.flush()
    db.session.add(UserSetting(user_id=user.id))
    db.session.commit()
    record(user.id, "register", username)
    return jsonify({"token": issue_token(user), "user": user.to_dict()}), 201


@bp.post("/login")
def login():
    if not allow(f"login:{_client_key()}", 8, 60):
        return jsonify({"error": "Too many sign-in attempts. Wait a minute and try again."}), 429
    data = request.get_json(silent=True) or {}
    email = str(data.get("email") or "").strip().lower()
    password = str(data.get("password") or "")
    user = User.query.filter_by(email=email).first()
    if user is None or not verify_password(user.password_hash, password):
        return jsonify({"error": "Email or password is incorrect."}), 401
    record(user.id, "login", email)
    return jsonify({"token": issue_token(user), "user": user.to_dict()})


@bp.get("/me")
@auth_required()
def me():
    return jsonify({"user": g.user.to_dict()})


@bp.put("/profile")
@auth_required()
def update_profile():
    data = request.get_json(silent=True) or {}
    user = g.user
    username = str(data.get("username") or user.username).strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        return jsonify({"error": "Username must be 3-32 characters and use letters, numbers, dot, dash, or underscore."}), 400
    taken = User.query.filter(User.username == username, User.id != user.id).first()
    if taken:
        return jsonify({"error": "That username is already in use."}), 409
    current = str(data.get("current_password") or "")
    new_password = str(data.get("new_password") or "")
    if new_password:
        if not verify_password(user.password_hash, current):
            return jsonify({"error": "The current password is incorrect."}), 400
        if len(new_password) < 8:
            return jsonify({"error": "The new password must be at least 8 characters."}), 400
        user.password_hash = hash_password(new_password)
    user.username = username
    db.session.commit()
    record(user.id, "profile_update", username)
    return jsonify({"user": user.to_dict()})
