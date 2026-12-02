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

## Quick start (Docker)

The easiest way to run SentinelAI after cloning is Docker Compose. Install
[Docker Desktop](https://www.docker.com/products/docker-desktop/) on Windows or
macOS, or Docker Engine with the Compose plugin on Linux. From the cloned
repository directory, run:

Windows PowerShell:

```powershell
.\scripts\start.ps1
```

macOS / Linux:

```sh
sh scripts/start.sh
```

The first run creates a local `.env` with a random signing secret, then builds
and starts the app. Open http://127.0.0.1:8080; API documentation is at
http://127.0.0.1:8000/docs. Both ports are bound to loopback and are not exposed
to other computers on your network. Stop the app with Ctrl+C. To stop and
remove the containers later, run `docker compose down` from the repository
directory. Scan data is kept in a Docker volume.

## Run from source

For development without Docker, install Python 3.12 and Node.js 20. Run the
backend and frontend in separate terminals from the cloned
repository directory.

Windows PowerShell (backend):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
Copy-Item .env.example .env
$env:SECRET_KEY = (python -c "import secrets; print(secrets.token_urlsafe(48))")
Set-Location backend
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

macOS / Linux (backend):

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r backend/requirements.txt
cp .env.example .env
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
cd backend
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

In another terminal, from the repository directory, run:

Windows PowerShell:

```powershell
Set-Location frontend
npm.cmd ci
npm.cmd run dev
```

macOS / Linux:

```sh
cd frontend
npm ci
npm run dev
```

Open http://127.0.0.1:5173. API documentation is at
http://127.0.0.1:8000/docs.

## Authorization and local labs

Create an account, add a target, provide an authorization reference, and explicitly acknowledge permission before scanning. Public IP literals and private/reserved DNS results are rejected. Loopback targets require the explicit local-lab checkbox. The crawler uses same-origin GET requests only and limits page count and request rate. Only scan hosts you own or are authorized to assess.

## Manually validating XSS findings in training labs

SentinelAI's XSS-related check is passive: it does not inject test strings, submit forms, or verify JavaScript execution. Use its findings as leads, not proof.

- For DVWA, keep the VM isolated and access it only through a loopback-bound local port. A VM's private IP is not accepted by SentinelAI's target validator. Take a VM snapshot before exercises.
- For hosted training labs such as Web Security Academy, work only inside a lab instance you have explicitly launched and follow that lab's scope and instructions. Do not point automated scans at shared platform infrastructure.
- Manually review the lab's intended input and the resulting HTTP response in your browser's developer tools. Check whether the value is rendered as text or interpreted as markup, and record what you observed without assuming that reflection alone proves script execution.
- Keep a simple record of expected behavior, observed response, and whether you manually confirmed the issue. Treat automated and AI summaries as unverified until reviewed.

Do not use credentials, data, or systems outside the lab, and do not test third-party callback services unless the lab explicitly permits them.

## Local dependency audit and SBOM

The supply-chain integration audits only this repository's Python requirements and npm lockfile. It uses OSV-Scanner to check known dependency advisories and writes CycloneDX 1.6 reports under `.scanner-output/supply-chain/`. It does not scan websites or execute project code.

Install [OSV-Scanner](https://github.com/google/osv-scanner) and place its executable on your `PATH` (or put the Windows executable at `.tools/osv-scanner.exe`), then run from the repository root:

```powershell
python -m backend.integrations.supply_chain.osv_scanner
```

The scan queries OSV's vulnerability data using dependency information; it does not upload application source files. The backend requirements file contains version ranges rather than a fully pinned lockfile, so its dependency results may be less precise than the frontend lockfile results.

## Ollama (optional)

Install and start Ollama locally, pull a model such as `qwen2.5:3b`, then configure `OLLAMA_URL` and `OLLAMA_MODEL` in `.env`. AI requests go only to a loopback Ollama URL. Scanner findings remain available without Ollama.

## Tests and build

```powershell
python -m pytest
Push-Location frontend
npm.cmd run typecheck
npm.cmd run build
Pop-Location
```

## Docker

The start scripts create a random local `SECRET_KEY` automatically. To start
Compose manually, copy `.env.example` to `.env` and set `SECRET_KEY` to a
random value before running:

```powershell
docker compose up --build
```

The UI is available at http://127.0.0.1:8080 and the API on port 8000.

## Limitations

Findings from passive reflection, database error and API auth checks are indicators only. Missing headers are configuration observations and are not necessarily exploitable. The scanner does not assess authenticated application behavior, active injection, access-control boundaries, or prove business impact. TLS assessment performs a standard verified handshake; it is not a full cipher-suite audit.
