from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from typing import Literal

from pydantic import BaseModel
from sqlalchemy.orm import Session

from database.database import get_db
from models.models import Finding, Report, Scan, User
from reports.html_generator import write_html
from reports.json_generator import write_json
from reports.pdf_generator import write_pdf
from reports.storage import REPORT_DIR, delete_report_files
from utils.security import current_user

router = APIRouter(prefix="/api/scans", tags=["reports"])
REPORT_DIR.mkdir(parents=True, exist_ok=True)


class ReportRequest(BaseModel):
    format: Literal["pdf", "html", "json"]


@router.post("/{scan_id}/report")
def create_report(scan_id: str, payload: ReportRequest, db: Session = Depends(get_db), user: User = Depends(current_user)):
    scan = db.get(Scan, scan_id)
    if scan is None or scan.target.user_id != user.user_id:
        raise HTTPException(status_code=404, detail="Scan not found")
    findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    report_payload = {
        "target_url": scan.target.target_url,
        "scan": {"scan_id": scan.scan_id, "status": scan.status, "scan_type": scan.scan_type},
        "findings": [{
            "title": item.title,
            "severity": item.severity,
            "affected_url": item.affected_url,
            "evidence": item.evidence,
            "remediation": item.remediation,
        } for item in findings],
    }
    row = Report(scan_id=scan_id, format=payload.format, report_path="")
    db.add(row)
    db.flush()
    path = REPORT_DIR / f"{row.report_id}.{payload.format}"
    if payload.format == "json":
        write_json(report_payload, path)
    elif payload.format == "html":
        write_html(report_payload, path)
    else:
        write_pdf(report_payload, path)
    row.report_path = str(path)
    db.commit()
    db.refresh(row)
    return {"report_id": row.report_id, "scan_id": row.scan_id, "format": row.format}


@router.get("/reports/{report_id}/download")
def download_report(report_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    report = db.get(Report, report_id)
    if report is None or report.scan.target.user_id != user.user_id:
        raise HTTPException(status_code=404, detail="Report not found")
    path = Path(report.report_path)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Report file is unavailable")
    return FileResponse(path, filename=f"sentinelai-report-{report.report_id}.{report.format}")


@router.get("/{scan_id}/report")
def get_report(scan_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    scan = db.get(Scan, scan_id)
    if scan is None or scan.target.user_id != user.user_id:
        raise HTTPException(status_code=404, detail="Scan not found")
    findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    payload = {
        "target_url": scan.target.target_url,
        "scan": {"scan_id": scan.scan_id, "status": scan.status, "scan_type": scan.scan_type},
        "findings": [{
            "title": item.title, "severity": item.severity, "affected_url": item.affected_url,
            "evidence": item.evidence, "remediation": item.remediation,
        } for item in findings],
    }
    import io
    return payload
