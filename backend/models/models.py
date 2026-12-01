from datetime import datetime, timezone
from uuid import uuid4
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from database.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def uuid_str() -> str:
    return str(uuid4())


class User(Base):
    __tablename__ = "users"
    user_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid_str)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    targets = relationship("Target", back_populates="user", cascade="all, delete-orphan")
    settings = relationship("UserSetting", back_populates="user", uselist=False, cascade="all, delete-orphan")


class UserSetting(Base):
    __tablename__ = "user_settings"
    user_id: Mapped[str] = mapped_column(ForeignKey("users.user_id"), primary_key=True)
    ollama_url: Mapped[str] = mapped_column(String(300))
    ollama_model: Mapped[str] = mapped_column(String(120))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    user = relationship("User", back_populates="settings")


class Target(Base):
    __tablename__ = "targets"
    target_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid_str)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.user_id"), index=True)
    target_url: Mapped[str] = mapped_column(String(2048))
    authorization_status: Mapped[bool] = mapped_column(Boolean, default=False)
    authorization_reference: Mapped[str] = mapped_column(String(500), default="")
    local_lab: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    user = relationship("User", back_populates="targets")
    scans = relationship("Scan", back_populates="target", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"
    scan_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid_str)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.target_id"), index=True)
    scan_type: Mapped[str] = mapped_column(String(30), default="web")
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    progress: Mapped[int] = mapped_column(Integer, default=0)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    max_pages: Mapped[int] = mapped_column(Integer, default=30)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[str] = mapped_column(Text, default="")
    target = relationship("Target", back_populates="scans")
    endpoints = relationship("Endpoint", back_populates="scan", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="scan", cascade="all, delete-orphan")


class Endpoint(Base):
    __tablename__ = "endpoints"
    endpoint_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid_str)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.scan_id"), index=True)
    endpoint_url: Mapped[str] = mapped_column(String(2048))
    HTTP_method: Mapped[str] = mapped_column(String(10), default="GET")
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    scan = relationship("Scan", back_populates="endpoints")


class Finding(Base):
    __tablename__ = "findings"
    finding_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid_str)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.scan_id"), index=True)
    title: Mapped[str] = mapped_column(String(200))
    category: Mapped[str] = mapped_column(String(120), default="")
    severity: Mapped[str] = mapped_column(String(20), default="informational", index=True)
    confidence: Mapped[str] = mapped_column(String(20), default="medium")
    description: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    verification_status: Mapped[str] = mapped_column(String(30), default="unverified")
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    affected_url: Mapped[str] = mapped_column(String(2048), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    scan = relationship("Scan", back_populates="findings")
    analyses = relationship("AIAnalysis", back_populates="finding", cascade="all, delete-orphan")


class AIAnalysis(Base):
    __tablename__ = "ai_analyses"
    analysis_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid_str)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.finding_id"), index=True)
    explanation: Mapped[str] = mapped_column(Text, default="")
    impact: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    model_name: Mapped[str] = mapped_column(String(100), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finding = relationship("Finding", back_populates="analyses")


class Report(Base):
    __tablename__ = "reports"
    report_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid_str)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.scan_id"), index=True)
    report_path: Mapped[str] = mapped_column(String(500))
    format: Mapped[str] = mapped_column(String(10))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    scan = relationship("Scan", back_populates="reports")
