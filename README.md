# SentinelAI

SentinelAI is a locally runnable, evidence-first web and API assessment platform. The API uses FastAPI, SQLAlchemy and SQLite; the dashboard uses React, TypeScript and Vite.

## What the scanner checks

- Same-origin pages and GET form actions, with a configurable page limit.
- Missing HSTS, CSP, `X-Content-Type-Options`, and clickjacking headers.
- TLS certificate validation and negotiated protocol for HTTPS targets.
- Observed wildcard CORS headers (no Origin probing).
- Naturally occurring URL parameter values echoed unescaped in response HTML.
- Database error details present in a response. This is not treated as proof of SQL injection.
- API-looking routes that return success without an authentication challenge. This is informational and requires manual review.

The scanner does not inject XSS/SQL payloads, submit forms, brute force credentials, enumerate object identifiers, or claim IDOR/BOLA. These checks are passive indicators, not exploit verification. AI is advisory and does not change deterministic evidence or finding status.

The Vulnerabilities page maps findings and reports coverage against the [OWASP Top 10:2025](https://top10.owasp.org/2025/). Coverage is limited to the passive checks implemented by SentinelAI; categories marked “Not assessed” are not tested, and no clean result guarantees the absence of vulnerabilities.

## Run on Windows

Use two PowerShell terminals.

### Backend

```powershell
cd C:\Users\Dell\Projects\ai-vulnerability-scanner
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
Copy-Item .env.example .env
cd backend
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

### Frontend

```powershell
cd C:\Users\Dell\Projects\ai-vulnerability-scanner\frontend
npm.cmd install
npm.cmd run dev -- --host 127.0.0.1
```

Open http://127.0.0.1:5173. API documentation is at http://127.0.0.1:8000/docs.

## Authorization and local labs

Create an account, add a target, provide an authorization reference, and explicitly acknowledge permission before scanning. Public IP literals and private/reserved DNS results are rejected. Loopback targets require the explicit local-lab checkbox. The crawler uses same-origin GET requests only and limits page count and request rate. Only scan hosts you own or are authorized to assess.

## Ollama (optional)

Install and start Ollama locally, pull a model such as `qwen2.5:3b`, then configure `OLLAMA_URL` and `OLLAMA_MODEL` in `.env`. AI requests go only to a loopback Ollama URL. Scanner findings remain available without Ollama.

## Tests and build

```powershell
cd C:\Users\Dell\Projects\ai-vulnerability-scanner
python -m pytest
cd frontend
npm.cmd exec tsc -- --noEmit
npm.cmd run build
```

## Docker

Set a strong `SECRET_KEY` environment variable, then from the repository root run:

```powershell
docker compose up --build
```

The UI is exposed on port 80 and the API on port 8000.

## Limitations

Findings from passive reflection, database error and API auth checks are indicators only. Missing headers are configuration observations and are not necessarily exploitable. The scanner does not assess authenticated application behavior, active injection, access-control boundaries, or prove business impact. TLS assessment performs a standard verified handshake; it is not a full cipher-suite audit.
