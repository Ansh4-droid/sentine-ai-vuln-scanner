"""Local Ollama client. The base URL must be an allowed loopback-style host."""

from __future__ import annotations

from urllib.parse import urlsplit

import requests
from flask import current_app

from .guard import review_ai_text
from .prompts import DISCLAIMER, SYSTEM_PROMPT


class AIError(RuntimeError):
    pass


def assert_local_ollama(base_url: str) -> str:
    parts = urlsplit((base_url or "").strip())
    allowed = {item.lower() for item in current_app.config["OLLAMA_ALLOWED_HOSTS"]}
    host = (parts.hostname or "").lower()
    if parts.scheme not in {"http", "https"} or host not in allowed:
        raise AIError("The Ollama address must be a local address allowed by the server configuration.")
    if parts.username or parts.password:
        raise AIError("The Ollama address cannot contain credentials.")
    return f"{parts.scheme}://{host}" + (f":{parts.port}" if parts.port else "")


def _post(base_url: str, path: str, payload: dict) -> dict:
    response = requests.post(f"{base_url}{path}", json=payload, timeout=120)
    response.raise_for_status()
    body = response.json()
    if not isinstance(body, dict):
        raise AIError("Ollama returned an unexpected response.")
    return body


def generate(base_url: str, model: str, prompt: str, evidence_present: bool) -> dict:
    root = assert_local_ollama(base_url)
    text = ""
    try:
        body = _post(
            root,
            "/api/chat",
            {
                "model": model,
                "stream": False,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt[:8000]},
                ],
            },
        )
        text = ((body.get("message") or {}).get("content") or "").strip()
    except requests.RequestException:
        try:
            body = _post(
                root,
                "/api/generate",
                {"model": model, "system": SYSTEM_PROMPT, "prompt": prompt[:8000], "stream": False},
            )
            text = str(body.get("response") or "").strip()
        except requests.RequestException as exc:
            raise AIError("Ollama is not reachable or the selected model is not available.") from exc
    review = review_ai_text(text, evidence_present)
    if not review["accepted"]:
        return {
            "content": "The AI response was withheld because it asserted a confirmation without supporting evidence.",
            "disclaimer": DISCLAIMER,
            "withheld": True,
            "model": model,
        }
    return {"content": review["text"][:12000], "disclaimer": DISCLAIMER, "withheld": False, "model": model}


def list_models(base_url: str) -> list[str]:
    root = assert_local_ollama(base_url)
    try:
        response = requests.get(f"{root}/api/tags", timeout=8)
        response.raise_for_status()
        payload = response.json()
    except requests.RequestException as exc:
        raise AIError("Ollama is not reachable. Start it locally and confirm a model is installed.") from exc
    models = []
    for item in payload.get("models") or []:
        name = item.get("name") or item.get("model")
        if name:
            models.append(str(name))
    return models
