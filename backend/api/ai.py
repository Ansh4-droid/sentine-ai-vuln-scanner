import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ai.ollama_client import OllamaError, validate_ollama_url
from api.settings import settings_dict, settings_for
from database.database import get_db
from models.models import User
from utils.security import current_user

router = APIRouter(prefix="/api/ai", tags=["ai"])


@router.get("/models")
async def list_models(db: Session = Depends(get_db), user: User = Depends(current_user)):
    setting = settings_for(user, db)
    try:
        base_url = validate_ollama_url(settings_dict(setting)["ollama_url"])
        async with httpx.AsyncClient(timeout=8, trust_env=False) as client:
            response = await client.get(f"{base_url}/api/tags")
            response.raise_for_status()
            payload = response.json()
    except (OllamaError, httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="Could not read models from the configured Ollama service") from exc
    models = payload.get("models") if isinstance(payload, dict) else None
    if not isinstance(models, list):
        raise HTTPException(status_code=502, detail="Ollama returned an unexpected model list")
    names = [
        str(item.get("name") or item.get("model"))
        for item in models
        if isinstance(item, dict) and (item.get("name") or item.get("model"))
    ]
    return {"models": names, "configured_model": settings_dict(setting)["ollama_model"]}
