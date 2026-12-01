"""SQLAlchemy models for the scanner platform."""

from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..extensions import db


def utcnow():
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid4())


class User(db.Model):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="analyst")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    targets = relationship("Target", back_populates="owner", cascade="all, delete-orphan")
    setting = relationship("UserSetting", back_populates="user", uselist=False, cascade="all, delete-orphan")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "role": self.role,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class UserSetting(db.Model):
    __tablename__ = "user_settings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), unique=True, nullable=False)
    ollama_base_url: Mapped[str] = mapped_column(String(200), default="http://127.0.0.1:11434")
    ollama_model: Mapped[str] = mapped_column(String(80), default="llama3.2")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    user = relationship("User", back_populates="setting")

    def to_dict(self) -> dict:
        return {
            "ollama_base_url": self.ollama_base_url,
            "ollama_model": self.ollama_model,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class Target(db.Model):
    __tablename__ = "targets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    domain: Mapped[str] = mapped_column(String(253), nullable=False, index=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    use_https: Mapped[bool] = mapped_column(Boolean, default=True)
    local_lab: Mapped[bool] = mapped_column(Boolean, default=False)
    authorization_accepted: Mapped[bool] = mapped_column(Boolean, default=False)
    authorization_reference: Mapped[str] = mapped_column(String(500), default="")
    authorized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    max_runtime: Mapped[int] = mapped_column(Integer, default=900)
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    owner = relationship("User", back_populates="targets")
    scopes = relationship("TargetScope", back_populates="target", cascade="all, delete-orphan")
    scans = relationship("Scan", back_populates="target", cascade="all, delete-orphan")
    assets = relationship("Asset", back_populates="target", cascade="all, delete-orphan")
    subdomains = relationship("Subdomain", back_populates="target", cascade="all, delete-orphan")
    endpoints = relationship("Endpoint", back_populates="target", cascade="all, delete-orphan")
    technologies = relationship("Technology", back_populates="target", cascade="all, delete-orphan")
    vulnerabilities = relationship("Vulnerability", back_populates="target", cascade="all, delete-orphan")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "domain": self.domain,
            "port": self.port,
            "use_https": self.use_https,
            "local_lab": self.local_lab,
            "authorization_accepted": self.authorization_accepted,
            "authorization_reference": self.authorization_reference,
            "authorized_at": self.authorized_at.isoformat() if self.authorized_at else None,
            "max_runtime": self.max_runtime,
            "notes": self.notes,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "scopes": [item.to_dict() for item in self.scopes],
        }


class TargetScope(db.Model):
    __tablename__ = "target_scopes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    host: Mapped[str] = mapped_column(String(253), nullable=False)
    rule: Mapped[str] = mapped_column(String(10), nullable=False)  # include or exclude
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    target = relationship("Target", back_populates="scopes")

    def to_dict(self) -> dict:
        return {"id": self.id, "host": self.host, "rule": self.rule}


class Scan(db.Model):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    scan_type: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    progress: Mapped[int] = mapped_column(Integer, default=0)
    current_stage: Mapped[str] = mapped_column(String(80), default="queued")
    tools_json: Mapped[str] = mapped_column(Text, default="[]")
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    target = relationship("Target", back_populates="scans")
    tasks = relationship("ScanTask", back_populates="scan", cascade="all, delete-orphan")
    logs = relationship("ScanLog", back_populates="scan", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="scan", cascade="all, delete-orphan")

    def to_dict(self, include_tasks: bool = False) -> dict:
        data = {
            "id": self.id,
            "user_id": self.user_id,
            "target_id": self.target_id,
            "target_name": self.target.name if self.target else "",
            "domain": self.target.domain if self.target else "",
            "scan_type": self.scan_type,
            "status": self.status,
            "progress": self.progress,
            "current_stage": self.current_stage,
            "tools": self.tools_json,
            "error": self.error,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
        }
        if include_tasks:
            data["tasks"] = [task.to_dict() for task in self.tasks]
        return data


class ScanTask(db.Model):
    __tablename__ = "scan_tasks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    tool_name: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="queued")
    message: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    scan = relationship("Scan", back_populates="tasks")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "tool_name": self.tool_name,
            "status": self.status,
            "message": self.message,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
        }


class Asset(db.Model):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("target_id", "url", name="uq_asset_url"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False)
    host: Mapped[str] = mapped_column(String(253), nullable=False)
    ip: Mapped[str] = mapped_column(String(64), default="")
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    url: Mapped[str] = mapped_column(String(500), nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_live: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    target = relationship("Target", back_populates="assets")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "host": self.host,
            "ip": self.ip,
            "port": self.port,
            "url": self.url,
            "status_code": self.status_code,
            "is_live": self.is_live,
        }


class Subdomain(db.Model):
    __tablename__ = "subdomains"
    __table_args__ = (UniqueConstraint("target_id", "hostname", name="uq_subdomain"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False)
    hostname: Mapped[str] = mapped_column(String(253), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(40), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    target = relationship("Target", back_populates="subdomains")

    def to_dict(self) -> dict:
        return {"id": self.id, "hostname": self.hostname, "source": self.source, "scan_id": self.scan_id}


class Endpoint(db.Model):
    __tablename__ = "endpoints"
    __table_args__ = (UniqueConstraint("target_id", "url", name="uq_endpoint"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False)
    url: Mapped[str] = mapped_column(String(500), nullable=False)
    method: Mapped[str] = mapped_column(String(10), default="GET")
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source: Mapped[str] = mapped_column(String(40), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    target = relationship("Target", back_populates="endpoints")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "url": self.url,
            "method": self.method,
            "status_code": self.status_code,
            "source": self.source,
        }


class Technology(db.Model):
    __tablename__ = "technologies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False)
    host: Mapped[str] = mapped_column(String(253), default="")
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    version: Mapped[str] = mapped_column(String(40), default="")
    source: Mapped[str] = mapped_column(String(40), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    target = relationship("Target", back_populates="technologies")

    def to_dict(self) -> dict:
        return {"id": self.id, "host": self.host, "name": self.name, "version": self.version, "source": self.source}


class Vulnerability(db.Model):
    __tablename__ = "vulnerabilities"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    vuln_key: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    affected_url: Mapped[str] = mapped_column(String(500), default="")
    detection_tool: Mapped[str] = mapped_column(String(40), default="")
    owasp_web: Mapped[str] = mapped_column(String(120), default="")
    owasp_api: Mapped[str] = mapped_column(String(120), default="")
    confidence: Mapped[str] = mapped_column(String(20), default="medium")
    remediation: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(30), default="open", index=True)
    notes: Mapped[str] = mapped_column(Text, default="")
    first_detected: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_detected: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    target = relationship("Target", back_populates="vulnerabilities")
    evidence = relationship("VulnerabilityEvidence", back_populates="vulnerability", cascade="all, delete-orphan")
    analyses = relationship("AIAnalysis", back_populates="vulnerability", cascade="all, delete-orphan")

    def to_dict(self, detailed: bool = False) -> dict:
        data = {
            "id": self.id,
            "target_id": self.target_id,
            "scan_id": self.scan_id,
            "target_name": self.target.name if self.target else "",
            "vuln_key": self.vuln_key,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "cvss": self.cvss,
            "affected_url": self.affected_url,
            "detection_tool": self.detection_tool,
            "owasp_web": self.owasp_web,
            "owasp_api": self.owasp_api,
            "confidence": self.confidence,
            "remediation": self.remediation,
            "status": self.status,
            "notes": self.notes,
            "first_detected": self.first_detected.isoformat() if self.first_detected else None,
            "last_detected": self.last_detected.isoformat() if self.last_detected else None,
        }
        if detailed:
            data["evidence"] = [item.to_dict() for item in self.evidence]
            data["analyses"] = [item.to_dict() for item in self.analyses]
        return data


class VulnerabilityEvidence(db.Model):
    __tablename__ = "vulnerability_evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    vulnerability_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.id"), nullable=False, index=True)
    evidence_type: Mapped[str] = mapped_column(String(40), default="observation")
    content: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    vulnerability = relationship("Vulnerability", back_populates="evidence")

    def to_dict(self) -> dict:
        return {"id": self.id, "evidence_type": self.evidence_type, "content": self.content}


class AIAnalysis(db.Model):
    __tablename__ = "ai_analyses"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    vulnerability_id: Mapped[str | None] = mapped_column(ForeignKey("vulnerabilities.id"), nullable=True, index=True)
    scan_id: Mapped[str | None] = mapped_column(ForeignKey("scans.id"), nullable=True, index=True)
    model: Mapped[str] = mapped_column(String(80), default="")
    kind: Mapped[str] = mapped_column(String(40), default="explain")
    content: Mapped[str] = mapped_column(Text, default="")
    disclaimer: Mapped[str] = mapped_column(Text, default="")
    withheld: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    vulnerability = relationship("Vulnerability", back_populates="analyses")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "vulnerability_id": self.vulnerability_id,
            "scan_id": self.scan_id,
            "model": self.model,
            "kind": self.kind,
            "content": self.content,
            "disclaimer": self.disclaimer,
            "withheld": self.withheld,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ScanLog(db.Model):
    __tablename__ = "scan_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    level: Mapped[str] = mapped_column(String(10), default="info")
    message: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    scan = relationship("Scan", back_populates="logs")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "level": self.level,
            "message": self.message,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class Report(db.Model):
    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    format: Mapped[str] = mapped_column(String(10), nullable=False)
    file_path: Mapped[str] = mapped_column(String(500), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    scan = relationship("Scan", back_populates="reports")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "format": self.format,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "target_name": self.scan.target.name if self.scan and self.scan.target else "",
        }


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    detail: Mapped[str] = mapped_column(Text, default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "action": self.action,
            "detail": self.detail,
            "ip": self.ip,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
