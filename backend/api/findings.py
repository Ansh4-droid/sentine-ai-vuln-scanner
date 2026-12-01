from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ai.ollama_client import OllamaError, analyze_finding
from api.settings import settings_dict, settings_for
from models.models import AIAnalysis

from database.database import get_db
from models.models import Finding, Scan, User
from utils.security import current_user

router = APIRouter(tags=["findings"])


class FindingUpdate(BaseModel):
    verification_status: str


@router.get("/api/scans/{scan_id}/findings")
def scan_findings(scan_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    scan = db.get(Scan, scan_id)
    if scan is None or scan.target.user_id != user.user_id:
        raise HTTPException(status_code=404, detail="Scan not found")
    rows = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    return {"findings": [finding_dict(row) for row in rows]}


@router.get("/api/findings/{finding_id}")
def get_finding(finding_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    finding = db.get(Finding, finding_id)
    if finding is None or finding.scan.target.user_id != user.user_id:
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"finding": finding_dict(finding)}


@router.patch("/api/findings/{finding_id}")
def update_finding(finding_id: str, payload: FindingUpdate, db: Session = Depends(get_db), user: User = Depends(current_user)):
    finding = db.get(Finding, finding_id)
    if finding is None or finding.scan.target.user_id != user.user_id:
        raise HTTPException(status_code=404, detail="Finding not found")
    if payload.verification_status not in {"unverified", "verified", "false_positive", "accepted_risk"}:
        raise HTTPException(status_code=400, detail="Invalid verification status")
    finding.verification_status = payload.verification_status
    db.commit()
    return {"finding": finding_dict(finding)}


@router.post("/api/findings/{finding_id}/analyze")
async def analyze(finding_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    finding = db.get(Finding, finding_id)
    if finding is None or finding.scan.target.user_id != user.user_id:
        raise HTTPException(status_code=404, detail="Finding not found")
    configuration = settings_dict(settings_for(user, db))
    try:
        result = await analyze_finding(
            finding_dict(finding),
            base_url=configuration["ollama_url"],
            model=configuration["ollama_model"],
        )
    except OllamaError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    row = AIAnalysis(
        finding_id=finding.finding_id,
        explanation=result["explanation"],
        impact=result["impact"],
        recommendation=result["recommendation"],
        model_name=configuration["ollama_model"],
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"analysis": {
        "analysis_id": row.analysis_id,
        "explanation": row.explanation,
        "impact": row.impact,
        "recommendation": row.recommendation,
        "model_name": row.model_name,
    }}


def finding_dict(finding: Finding) -> dict:
    return {
        "finding_id": finding.finding_id,
        "scan_id": finding.scan_id,
        "title": finding.title,
        "category": finding.category,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "description": finding.description,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "verification_status": finding.verification_status,
        "affected_url": finding.affected_url,
        "cvss": finding.cvss,
    }
