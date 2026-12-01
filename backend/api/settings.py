import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ai.ollama_client import OllamaError, validate_ollama_url
from config import OLLAMA_MODEL, OLLAMA_URL
from database.database import get_db
from models.models import User, UserSetting
from utils.security import current_user

router = APIRouter(prefix="/api/settings", tags=["settings"])
MODEL_NAME = re.compile(r"^[A-Za-z0-9_.:-]{1,120}$")


class SettingsPayload(BaseModel):
    ollama_url: str = Field(min_length=8, max_length=300)
    ollama_model: str = Field(min_length=1, max_length=120)


def settings_for(user: User, db: Session) -> UserSetting | None:
    return db.get(UserSetting, user.user_id)


def settings_dict(setting: UserSetting | None) -> dict:
    return {
        "ollama_url": setting.ollama_url if setting else OLLAMA_URL,
        "ollama_model": setting.ollama_model if setting else OLLAMA_MODEL,
    }


@router.get("")
def get_settings(db: Session = Depends(get_db), user: User = Depends(current_user)):
    return {"settings": settings_dict(settings_for(user, db))}


@router.put("")
def update_settings(payload: SettingsPayload, db: Session = Depends(get_db), user: User = Depends(current_user)):
    try:
        ollama_url = validate_ollama_url(payload.ollama_url)
    except OllamaError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not MODEL_NAME.fullmatch(payload.ollama_model):
        raise HTTPException(status_code=400, detail="Invalid Ollama model name")
    setting = settings_for(user, db)
    if setting is None:
        setting = UserSetting(user_id=user.user_id, ollama_url=ollama_url, ollama_model=payload.ollama_model)
        db.add(setting)
    else:
        setting.ollama_url = ollama_url
        setting.ollama_model = payload.ollama_model
    db.commit()
    db.refresh(setting)
    return {"settings": settings_dict(setting)}
