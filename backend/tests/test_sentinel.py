import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from main import app
from database.database import Base, get_db
from models.models import Endpoint, Finding, Report, Scan, Target, User
from reports.storage import REPORT_DIR


@pytest.fixture()
def client(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'test.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    app.state.test_session_factory = TestingSession

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        del app.state.test_session_factory
        engine.dispose()


def register(client: TestClient, username: str = "analyst"):
    import uuid
    username = f"{username}-{uuid.uuid4().hex[:8]}"
    response = client.post("/api/auth/register", json={"username": username, "password": "password123"})
    assert response.status_code == 201
    return response.json()["token"]


def auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_register_and_me(client):
    token = register(client)
    response = client.get("/api/auth/me", headers=auth(token))
    assert response.status_code == 200
    assert response.json()["user"]["username"].startswith("analyst-")


def test_target_authorization(client):
    token = register(client)
    response = client.post("/api/targets", headers=auth(token), json={
        "target_url": "https://example.com",
        "authorization_status": False,
        "authorization_reference": "Written approval",
    })
    assert response.status_code == 400


def test_authorized_target_is_saved_with_local_lab_flag(client, monkeypatch):
    import api.targets as targets_api
    token = register(client)
    monkeypatch.setattr(targets_api, "validate_public_target", lambda url, allow_local=False: ("127.0.0.1", "http", 80))
    response = client.post("/api/targets", headers=auth(token), json={
        "target_url": "http://127.0.0.1",
        "authorization_status": True,
        "authorization_reference": "Local lab exercise approval",
        "local_lab": True,
    })
    assert response.status_code == 201
    assert response.json()["target"]["local_lab"] is True


def test_ollama_settings_are_validated_and_persisted(client):
    token = register(client)
    headers = auth(token)
    initial = client.get("/api/settings", headers=headers)
    assert initial.status_code == 200
    assert initial.json()["settings"]["ollama_model"]

    rejected = client.put("/api/settings", headers=headers, json={
        "ollama_url": "http://example.com:11434",
        "ollama_model": "qwen2.5:3b",
    })
    assert rejected.status_code == 400

    saved = client.put("/api/settings", headers=headers, json={
        "ollama_url": "http://127.0.0.1:11434",
        "ollama_model": "qwen2.5:3b",
    })
    assert saved.status_code == 200
    reread = client.get("/api/settings", headers=headers)
    assert reread.json()["settings"] == {
        "ollama_url": "http://127.0.0.1:11434",
        "ollama_model": "qwen2.5:3b",
    }


def test_ollama_model_check_uses_backend_and_returns_actionable_error(client):
    token = register(client)
    headers = auth(token)
    client.put("/api/settings", headers=headers, json={
        "ollama_url": "http://127.0.0.1:1",
        "ollama_model": "qwen2.5:3b",
    })
    response = client.get("/api/ai/models", headers=headers)
    assert response.status_code == 502
    assert "configured Ollama service" in response.json()["detail"]


def create_scan_for_user(client: TestClient, token: str, status: str):
    user_id = client.get("/api/auth/me", headers=auth(token)).json()["user"]["user_id"]
    session = app.state.test_session_factory()
    target = Target(
        user_id=user_id,
        target_url="http://127.0.0.1",
        authorization_status=True,
        authorization_reference="Local lab approval reference",
        local_lab=True,
    )
    session.add(target)
    session.flush()
    scan = Scan(target_id=target.target_id, scan_type="web", status=status)
    session.add(scan)
    session.flush()
    session.add(Endpoint(scan_id=scan.scan_id, endpoint_url=target.target_url, HTTP_method="GET", status_code=200))
    finding = Finding(
        scan_id=scan.scan_id,
        title="Test finding",
        category="Security Misconfiguration",
        severity="low",
        confidence="high",
        description="Test",
        evidence="Test evidence",
        remediation="Test remediation",
        affected_url=target.target_url,
    )
    session.add(finding)
    session.commit()
    ids = target.target_id, scan.scan_id, finding.finding_id
    session.close()
    return ids


def test_delete_finished_scan_removes_findings_and_report_file(client):
    token = register(client)
    target_id, scan_id, finding_id = create_scan_for_user(client, token, "completed")
    report_path = REPORT_DIR / f"test-delete-{scan_id}.json"
    report_path.write_text("test", encoding="utf-8")
    session = app.state.test_session_factory()
    session.add(Report(scan_id=scan_id, format="json", report_path=str(report_path)))
    session.commit()
    session.close()

    response = client.delete(f"/api/scans/{scan_id}", headers=auth(token))
    assert response.status_code == 200
    assert not report_path.exists()
    session = app.state.test_session_factory()
    assert session.get(Scan, scan_id) is None
    assert session.get(Finding, finding_id) is None
    session.close()


def test_running_scan_cannot_be_deleted(client):
    token = register(client)
    _target_id, scan_id, _finding_id = create_scan_for_user(client, token, "running")
    response = client.delete(f"/api/scans/{scan_id}", headers=auth(token))
    assert response.status_code == 409


def test_delete_target_cascades_all_scan_records(client):
    token = register(client)
    target_id, scan_id, finding_id = create_scan_for_user(client, token, "completed")
    response = client.delete(f"/api/targets/{target_id}", headers=auth(token))
    assert response.status_code == 200
    session = app.state.test_session_factory()
    assert session.get(Target, target_id) is None
    assert session.get(Scan, scan_id) is None
    assert session.get(Finding, finding_id) is None
    session.close()


def test_local_authorized_scan_finishes_and_persists_findings(client):
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<html><body>Local authorized test page</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        token = register(client)
        headers = auth(token)
        target = client.post("/api/targets", headers=headers, json={
            "target_url": f"http://127.0.0.1:{server.server_port}/",
            "authorization_status": True,
            "authorization_reference": "Local scan test authorization",
            "local_lab": True,
        })
        assert target.status_code == 201
        scan = client.post("/api/scans", headers=headers, json={
            "target_id": target.json()["target"]["target_id"],
            "scan_type": "web",
            "max_pages": 1,
        })
        assert scan.status_code == 201
        scan_id = scan.json()["scan"]["scan_id"]

        deadline = time.monotonic() + 8
        status = "running"
        while time.monotonic() < deadline and status in {"queued", "running"}:
            time.sleep(0.1)
            status_response = client.get(f"/api/scans/{scan_id}", headers=headers)
            status = status_response.json()["scan"]["status"]
        assert status == "completed"
        findings = client.get(f"/api/scans/{scan_id}/findings", headers=headers)
        assert findings.status_code == 200
        assert findings.json()["findings"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_unreachable_initial_target_fails_scan_with_error():
    import asyncio
    import httpx
    from scanner.http_scanner import ScanRequestError, crawl_target

    async def unreachable(request):
        raise httpx.ConnectError("connection refused", request=request)

    with pytest.raises(ScanRequestError, match="initial target request failed"):
        asyncio.run(crawl_target(
            "http://127.0.0.1:65530/",
            max_pages=1,
            allow_local=True,
            transport=httpx.MockTransport(unreachable),
        ))


def test_local_loopback_is_rejected_for_public_scan():
    from core.scope_validator import ScopeError, validate_public_target
    with pytest.raises(ScopeError):
        validate_public_target("http://127.0.0.1")
    assert validate_public_target("http://127.0.0.1", allow_local=True) == ("127.0.0.1", "http", 80)
    with pytest.raises(ScopeError):
        validate_public_target("http://8.8.8.8")
    with pytest.raises(ScopeError):
        validate_public_target("https://example.com:bad")


def test_missing_header_findings_are_deterministic():
    from scanner.http_scanner import header_finding
    finding = header_finding("https://example.com", "Missing HSTS", "Cryptographic Failures", "low", "Header absent", "Add HSTS")
    assert finding["confidence"] == "high"
    assert finding["verification_status"] == "deterministic"


def test_origin_enforces_port_and_rejects_credentials():
    from core.scope_validator import same_origin
    origin = ("example.com", "https", 443)
    assert same_origin("https://example.com/path", origin)
    assert not same_origin("https://example.com:8443/path", origin)
    assert not same_origin("https://user:pass@example.com/path", origin)


def test_passive_reflection_detection_requires_raw_special_value():
    from scanner.security_checks import analyze_reflected_parameters
    assert analyze_reflected_parameters("https://example.com/?q=%3Csvg%3E", "Search: <svg>")
    assert not analyze_reflected_parameters("https://example.com/?q=hello", "Search: hello")
    assert not analyze_reflected_parameters("https://example.com/?q=%3Csvg%3E", "Search: &lt;svg&gt;")
    assert not analyze_reflected_parameters(
        "https://example.com/?q=%3Csvg%3E", "Search: <svg>", "text/plain"
    )
    assert not analyze_reflected_parameters(
        "https://example.com/?q=%3Csvg%3E", "<!-- Search: <svg> -->"
    )
    assert not analyze_reflected_parameters(
        "https://example.com/?q=x%20%3C%20y", "<p>Search term: x < y</p>"
    )
    assert analyze_reflected_parameters(
        "https://example.com/?q=%22%20onfocus%3D%22x",
        '<input value="x" onfocus="x">',
    )


def test_sql_error_detector_does_not_claim_sql_injection():
    from scanner.security_checks import analyze_database_errors
    result = analyze_database_errors("https://example.com/", "Database error: ORA-00933: SQL command not properly ended")
    assert result[0]["title"] == "Database error details exposed"
    assert "does not establish SQL injection" in result[0]["remediation"]


def test_cors_detection_uses_observed_response_only():
    from scanner.security_checks import analyze_cors
    result = analyze_cors({"access-control-allow-origin": "*"}, "https://example.com/")
    assert len(result) == 1
    assert result[0]["confidence"] == "medium"
    assert analyze_cors({"access-control-allow-origin": "https://trusted.example"}, "https://example.com/") == []

def test_session_cookie_check_flags_missing_attributes_without_exposing_values():
    from scanner.security_checks import analyze_session_cookie_security
    result = analyze_session_cookie_security(
        ["session_id=private-value; Path=/"],
        "https://example.com/",
    )
    assert len(result) == 1
    assert "Secure, HttpOnly" in result[0]["evidence"]
    assert "private-value" not in result[0]["evidence"]
    assert analyze_session_cookie_security(
        ["session_id=private-value; Path=/; Secure; HttpOnly; SameSite=Lax"],
        "https://example.com/",
    ) == []
    assert analyze_session_cookie_security(
        ["theme=dark; Path=/"],
        "https://example.com/",
    ) == []


def test_api_auth_indicator_is_low_confidence_and_status_aware():
    from scanner.security_checks import analyze_api_authentication
    result = analyze_api_authentication("https://example.com/api/users", 200, {})
    assert result[0]["severity"] == "informational"
    assert result[0]["confidence"] == "low"
    assert analyze_api_authentication("https://example.com/api/users", 401, {}) == []


def test_crawler_scans_observed_responses_only_and_respects_origin_port():
    import asyncio
    import httpx
    from scanner.http_scanner import crawl_target

    observed_methods = []

    async def handler(request):
        observed_methods.append(request.method)
        body = (
            '<html><body>Reflected: <img> ORA-00933: SQL command not properly ended'
            '<a href="http://127.0.0.1:8081/not-in-scope">outside</a></body></html>'
        )
        return httpx.Response(
            200,
            headers=[
                ("access-control-allow-origin", "*"),
                ("content-type", "text/html"),
                ("set-cookie", "session_id=private-value; Path=/"),
            ],
            content=body,
            request=request,
        )

    result = asyncio.run(crawl_target(
        "http://127.0.0.1:8080/api/users?q=%3Cimg%3E",
        max_pages=1,
        allow_local=True,
        scan_type="api",
        transport=httpx.MockTransport(handler),
    ))
    titles = {item["title"] for item in result["findings"]}
    assert "Potentially unsafe URL parameter reflection" in titles
    assert "Database error details exposed" in titles
    assert "Wildcard CORS origin observed" in titles
    assert "Potentially sensitive cookie missing security attributes" in titles
    assert "API endpoint returned a success response without an auth challenge" in titles
    assert len(result["endpoints"]) == 1
    assert observed_methods == ["GET"]


def test_tls_inspector_reports_only_certificate_validation_errors(monkeypatch):
    import asyncio
    import ssl
    import scanner.tls_scanner as tls_scanner

    def failed_handshake(_host, _port, _timeout):
        return {
            "title": "TLS certificate validation failed",
            "severity": "medium",
            "confidence": "high",
        }

    monkeypatch.setattr(tls_scanner, "_inspect_tls", failed_handshake)
    findings = asyncio.run(tls_scanner.inspect_tls("example.com", 443))
    assert findings[0]["title"] == "TLS certificate validation failed"
