from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from database.database import get_db
from core.scope_validator import ScopeError, validate_public_target
from models.models import Target, User
from reports.storage import delete_report_files
from utils.security import current_user

router = APIRouter(prefix="/api/targets", tags=["targets"])


class TargetRequest(BaseModel):
    target_url: str = Field(max_length=2048)
    authorization_status: bool
    authorization_reference: str = Field(min_length=10, max_length=500)
    local_lab: bool = False


@router.get("")
def list_targets(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.query(Target).filter(Target.user_id == user.user_id).order_by(Target.created_at.desc()).all()
    return {"targets": [target_dict(row) for row in rows]}


@router.post("", status_code=201)
def create_target(payload: TargetRequest, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if not payload.authorization_status:
        raise HTTPException(status_code=400, detail="Authorization acknowledgement is required")
    try:
        validate_public_target(payload.target_url, allow_local=payload.local_lab)
    except ScopeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    target = Target(
        user_id=user.user_id,
        target_url=str(payload.target_url).strip(),
        authorization_status=True,
        authorization_reference=payload.authorization_reference,
        local_lab=payload.local_lab,
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    return {"target": target_dict(target)}


@router.delete("/{target_id}")
def delete_target(target_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    target = db.get(Target, target_id)
    if target is None or target.user_id != user.user_id:
        raise HTTPException(status_code=404, detail="Target not found")
    if any(scan.status in {"queued", "running"} for scan in target.scans):
        raise HTTPException(status_code=409, detail="Cancel active scans and wait for them to stop before removing this target")
    report_paths = [
        report.report_path
        for scan in target.scans
        for report in scan.reports
    ]
    db.delete(target)
    db.commit()
    cleanup_failures = delete_report_files(report_paths)
    if cleanup_failures:
        raise HTTPException(
            status_code=500,
            detail="Target data was deleted, but some generated report files could not be removed",
        )
    return {"ok": True}


def target_dict(target: Target) -> dict:
    return {
        "target_id": target.target_id,
        "target_url": target.target_url,
        "authorization_status": target.authorization_status,
        "authorization_reference": target.authorization_reference,
        "local_lab": target.local_lab,
        "created_at": target.created_at.isoformat() if target.created_at else None,
    }
