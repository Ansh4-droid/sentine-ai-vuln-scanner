"""Background scan orchestration. One stage at a time, with cancellation checks."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from ..extensions import db, socketio
from ..models.entities import Scan, ScanLog, ScanTask
from ..scanners import DEFAULT_TOOLS, TOOL_TIMEOUTS
from ..scanners.external import run_external
from ..scanners.normalize import sanitize_result
from ..scanners.passive import run_passive
from ..utils.scope import ScopeError, build_base_url
from .findings import persist_result


def _now():
    return datetime.now(timezone.utc)


def scope_lists(target) -> tuple[list[str], list[str]]:
    includes = [item.host for item in target.scopes if item.rule == "include"]
    excludes = [item.host for item in target.scopes if item.rule == "exclude"]
    if target.domain not in includes:
        includes.append(target.domain)
    return includes, excludes


def add_log(scan: Scan, level: str, message: str) -> None:
    db.session.add(ScanLog(scan_id=scan.id, level=level, message=message[:1000]))
    db.session.commit()
    socketio.emit(
        "scan_log",
        {"scan_id": scan.id, "level": level, "message": message[:1000]},
        room=f"scan_{scan.id}",
    )


def emit_state(scan: Scan) -> None:
    socketio.emit("scan_update", scan.to_dict(include_tasks=True), room=f"scan_{scan.id}")


def execute_scan(scan_id: str) -> None:
    scan = db.session.get(Scan, scan_id)
    if scan is None or scan.status == "cancelled":
        return
    target = scan.target
    if target is None or not target.authorization_accepted:
        scan.status = "failed"
        scan.error = "The target does not have a recorded authorization."
        scan.finished_at = _now()
        db.session.commit()
        return
    includes, excludes = scope_lists(target)
    base_url = build_base_url(target.domain, target.use_https, target.port)
    tools = json.loads(scan.tools_json or "[]")
    scan.status = "running"
    scan.started_at = _now()
    scan.current_stage = "starting"
    db.session.commit()
    emit_state(scan)
    add_log(scan, "info", f"Scan started for {target.domain}.")
    discovered_hosts = [base_url]
    deadline = scan.started_at.timestamp() + min(target.max_runtime or 900, 900)
    total = max(len(tools), 1)
    for index, tool in enumerate(tools):
        db.session.refresh(scan)
        if scan.cancel_requested:
            scan.status = "cancelled"
            scan.current_stage = "cancelled"
            add_log(scan, "warning", "Scan cancelled by the user.")
            break
        if datetime.now(timezone.utc).timestamp() > deadline:
            add_log(scan, "warning", "Scan stopped because the runtime limit was reached.")
            break
        scan.current_stage = tool
        task = ScanTask(scan_id=scan.id, tool_name=tool, status="running", started_at=_now())
        db.session.add(task)
        db.session.commit()
        emit_state(scan)
        try:
            if tool == "passive":
                raw = run_passive(base_url, target.domain, includes, excludes, target.local_lab)
            else:
                raw = run_external(
                    tool,
                    target.domain,
                    base_url,
                    discovered_hosts,
                    TOOL_TIMEOUTS.get(tool, 60),
                    api=scan.scan_type == "api",
                )
            clean = sanitize_result(raw, target.domain, includes, excludes)
            for host in clean["subdomains"]:
                url = f"{'https' if target.use_https else 'http'}://{host['hostname']}"
                if url not in discovered_hosts and len(discovered_hosts) < 25:
                    discovered_hosts.append(url)
            count = persist_result(scan, clean)
            task.status = raw.get("status") or "completed"
            task.message = (raw.get("message") or f"Stored {count} new finding records.")[:500]
            add_log(scan, "info" if task.status in {"completed", "unavailable"} else "warning", f"{tool}: {task.message}")
        except ScopeError as exc:
            task.status = "failed"
            task.message = str(exc)[:500]
            add_log(scan, "error", f"{tool} blocked by scope control: {exc}")
        except Exception as exc:  # noqa: BLE001 - a tool failure must not crash the scan
            task.status = "failed"
            task.message = exc.__class__.__name__
            add_log(scan, "error", f"{tool} failed: {exc.__class__.__name__}.")
        task.finished_at = _now()
        scan.progress = int(((index + 1) / total) * 100)
        db.session.commit()
        emit_state(scan)
    db.session.refresh(scan)
    if scan.status == "running":
        scan.status = "completed"
        scan.progress = 100
        scan.current_stage = "completed"
    scan.finished_at = _now()
    db.session.commit()
    emit_state(scan)
    add_log(scan, "info", f"Scan {scan.status}.")


def tools_for(scan_type: str, requested: list[str] | None) -> list[str]:
    from ..scanners import ALLOWED_TOOLS

    if scan_type in DEFAULT_TOOLS and scan_type not in {"selected", "custom"} and not requested:
        return list(DEFAULT_TOOLS[scan_type])
    chosen = []
    for name in requested or []:
        if name in ALLOWED_TOOLS and name not in chosen:
            chosen.append(name)
    return chosen
