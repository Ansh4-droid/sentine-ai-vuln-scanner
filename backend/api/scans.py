import asyncio
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session, sessionmaker

from database.database import get_db
from models.models import Endpoint, Finding, Scan, Target, User
from reports.storage import delete_report_files
from scanner.http_scanner import ScanCancelled, crawl_target
from utils.security import current_user

router = APIRouter(prefix="/api/scans", tags=["scans"])


class ScanRequest(BaseModel):
    target_id: str
    scan_type: Literal["web", "api"] = "web"
    max_pages: int = Field(default=30, ge=1, le=100)


@router.post("", status_code=201)
async def create_scan(payload: ScanRequest, db: Session = Depends(get_db), user: User = Depends(current_user)):
    target = db.get(Target, payload.target_id)
    if target is None or target.user_id != user.user_id:
        raise HTTPException(status_code=404, detail="Target not found")
    if not target.authorization_status:
        raise HTTPException(status_code=400, detail="Target authorization is required")
    existing = db.query(Scan).filter(Scan.target_id == target.target_id, Scan.status.in_(["queued", "running"])).first()
    if existing:
        raise HTTPException(status_code=409, detail="A scan is already running for this target")
    scan = Scan(target_id=target.target_id, scan_type=payload.scan_type, max_pages=payload.max_pages, status="running",
                started_at=datetime.now(timezone.utc))
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_session_factory = sessionmaker(bind=db.get_bind(), autoflush=False, autocommit=False)
    asyncio.create_task(run_scan(scan.scan_id, scan_session_factory))
    return {"scan": scan_dict(scan)}


@router.get("")
def list_scans(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = (
        db.query(Scan).join(Target).filter(Target.user_id == user.user_id)
        .order_by(Scan.started_at.desc()).limit(100).all()
    )
    return {"scans": [scan_dict(row) for row in rows]}


@router.get("/{scan_id}")
def get_scan(scan_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    scan = db.get(Scan, scan_id)
    if scan is None or scan.target.user_id != user.user_id:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"scan": scan_dict(scan)}


@router.post("/{scan_id}/cancel")
def cancel_scan(scan_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    scan = db.get(Scan, scan_id)
    if scan is None or scan.target.user_id != user.user_id:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status in {"completed", "failed", "cancelled"}:
        return {"scan": scan_dict(scan)}
    scan.cancel_requested = True
    db.commit()
    return {"scan": scan_dict(scan)}


@router.delete("/{scan_id}")
def delete_scan(scan_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    scan = db.get(Scan, scan_id)
    if scan is None or scan.target.user_id != user.user_id:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status in {"queued", "running"}:
        raise HTTPException(status_code=409, detail="Cancel the scan and wait for it to stop before deleting it")
    report_paths = [report.report_path for report in scan.reports]
    db.delete(scan)
    db.commit()
    cleanup_failures = delete_report_files(report_paths)
    if cleanup_failures:
        raise HTTPException(
            status_code=500,
            detail="Scan data was deleted, but some generated report files could not be removed",
        )
    return {"ok": True, "deleted_scan_id": scan_id}


async def run_scan(scan_id: str, session_factory=None) -> None:
    if session_factory is None:
        from database.database import SessionLocal
        session_factory = SessionLocal
    with session_factory() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        target_url = scan.target.target_url
        local_lab = scan.target.local_lab
        max_pages = scan.max_pages
        scan_type = scan.scan_type

    result = None
    error = ""
    try:
        result = await crawl_target(
            target_url,
            max_pages=max_pages,
            allow_local=local_lab,
            cancelled=lambda: cancellation_requested(scan_id, session_factory),
            scan_type=scan_type,
        )
        status = "completed"
    except ScanCancelled:
        status = "cancelled"
    except Exception as exc:
        status = "failed"
        error = f"{exc.__class__.__name__}: {str(exc)}"[:1000]

    with session_factory() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        if scan.cancel_requested and status == "completed":
            status = "cancelled"
        if result is not None:
            for item in result["endpoints"]:
                db.add(Endpoint(scan_id=scan.scan_id, **item))
            for item in result["findings"]:
                db.add(Finding(scan_id=scan.scan_id, **item))
        scan.status = status
        scan.progress = 100
        scan.error = error
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()


def cancellation_requested(scan_id: str, session_factory=None) -> bool:
    if session_factory is None:
        from database.database import SessionLocal
        session_factory = SessionLocal
    with session_factory() as session:
        scan = session.get(Scan, scan_id)
        return scan is None or scan.cancel_requested


def scan_dict(scan: Scan) -> dict:
    return {
        "scan_id": scan.scan_id,
        "target_id": scan.target_id,
        "target_url": scan.target.target_url if scan.target else "",
        "scan_type": scan.scan_type,
        "status": scan.status,
        "progress": scan.progress,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "error": scan.error,
    }
