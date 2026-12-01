"""Start a scan without blocking the HTTP request."""

import threading

from ..services.orchestrator import execute_scan


def launch_scan(app, scan_id: str) -> None:
    if app.config.get("SYNC_SCANS"):
        execute_scan(scan_id)
        return
    app_obj = app._get_current_object()

    def runner():
        with app_obj.app_context():
            execute_scan(scan_id)

    threading.Thread(target=runner, name=f"scan-{scan_id[:8]}", daemon=True).start()
