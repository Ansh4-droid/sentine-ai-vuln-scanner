import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent
sys.path.insert(0, str(BACKEND))

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.auth import router as auth_router
from api.targets import router as targets_router
from api.scans import router as scans_router
from api.findings import router as findings_router
from api.reports import router as reports_router
from api.settings import router as settings_router
from api.ai import router as ai_router
from config import CORS_ORIGINS
from database.database import init_db

app = FastAPI(title="SentinelAI", version="1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def startup() -> None:
    init_db()


@app.get("/health")
def health():
    return {"status": "ok", "service": "SentinelAI"}


app.include_router(auth_router)
app.include_router(targets_router)
app.include_router(scans_router)
app.include_router(findings_router)
app.include_router(reports_router)
app.include_router(settings_router)
app.include_router(ai_router)
