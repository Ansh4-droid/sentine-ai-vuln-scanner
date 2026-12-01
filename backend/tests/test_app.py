import pytest

from app import create_app
from app.extensions import db
from app.models.entities import User
from app.utils.scope import host_in_scope, valid_domain


@pytest.fixture()
def app():
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "SECRET_KEY": "test-secret",
        "JWT_SECRET": "test-jwt",
        "SYNC_SCANS": True,
    })
    with app.app_context():
        yield app
        db.session.remove()


@pytest.fixture()
def client(app):
    return app.test_client()


def register(client, username="analyst1"):
    response = client.post("/api/auth/register", json={
        "username": username,
        "email": f"{username}@example.com",
        "password": "password123",
    })
    assert response.status_code == 201
    return response.get_json()["token"]


def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}


def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"


def test_register_and_profile(client):
    token = register(client)
    response = client.get("/api/auth/me", headers=auth_headers(token))
    assert response.status_code == 200
    assert response.get_json()["user"]["role"] == "admin"


def test_target_requires_authorization(client):
    token = register(client)
    response = client.post("/api/targets", headers=auth_headers(token), json={
        "name": "Example",
        "domain": "example.com",
        "authorization_accepted": False,
    })
    assert response.status_code == 400


def test_create_authorized_target(client):
    token = register(client)
    response = client.post("/api/targets", headers=auth_headers(token), json={
        "name": "Example",
        "domain": "example.com",
        "authorization_accepted": True,
        "authorization_reference": "Signed authorization 2026",
    })
    assert response.status_code == 201
    assert response.get_json()["target"]["authorization_accepted"] is True


def test_scope_rules():
    assert valid_domain("example.com")
    assert not valid_domain("127.0.0.1")
    assert host_in_scope("api.example.com", "example.com", ["example.com"], [])
    assert not host_in_scope("example.net", "example.com", ["example.com"], [])
    assert not host_in_scope("admin.example.com", "example.com", ["example.com"], ["admin.example.com"])
