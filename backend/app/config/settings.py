"""Environment-backed settings. Secrets stay in the environment, never in source."""

import os
from pathlib import Path

from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parents[2]
ROOT_DIR = BACKEND_DIR.parent
load_dotenv(ROOT_DIR / ".env")

INSTANCE_DIR = BACKEND_DIR / "instance"


def _csv(name: str, default: str) -> list[str]:
    return [item.strip() for item in os.getenv(name, default).split(",") if item.strip()]


class Config:
    APP_ENV = os.getenv("APP_ENV", "development")
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-change-me")
    JWT_SECRET = os.getenv("JWT_SECRET", "dev-jwt-change-me")
    JWT_HOURS = int(os.getenv("JWT_HOURS", "12"))
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL", f"sqlite:///{INSTANCE_DIR / 'scanner.db'}")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    CORS_ORIGINS = _csv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    HOST = os.getenv("HOST", "127.0.0.1")
    PORT = int(os.getenv("PORT", "5000"))
    OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")
    OLLAMA_ALLOWED_HOSTS = _csv("OLLAMA_ALLOWED_HOSTS", "127.0.0.1,localhost,host.docker.internal")
    SCAN_MAX_RUNTIME = int(os.getenv("SCAN_MAX_RUNTIME", "900"))
    MAX_CONCURRENT_SCANS = int(os.getenv("MAX_CONCURRENT_SCANS", "1"))
    REPORT_DIR = str(BACKEND_DIR / os.getenv("REPORT_DIR", "instance/reports"))
    MAX_CONTENT_LENGTH = 1_000_000
    SYNC_SCANS = False
    JSON_SORT_KEYS = False


class DevelopmentConfig(Config):
    pass


class ProductionConfig(Config):
    APP_ENV = "production"


def runtime_config():
    if os.getenv("APP_ENV", "development") == "production":
        return ProductionConfig
    return DevelopmentConfig
