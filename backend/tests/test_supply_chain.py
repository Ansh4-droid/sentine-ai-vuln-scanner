import json
import subprocess
from pathlib import Path

from integrations.supply_chain import osv_scanner


def test_osv_audit_is_limited_to_project_manifests_and_validates_reports(tmp_path, monkeypatch):
    (tmp_path / "backend").mkdir()
    (tmp_path / "frontend").mkdir()
    (tmp_path / "backend" / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    (tmp_path / "frontend" / "package-lock.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(osv_scanner, "REPOSITORY_ROOT", tmp_path)
    monkeypatch.setattr(osv_scanner.shutil, "which", lambda _: "osv-scanner")

    commands = []

    def fake_run(command, cwd, check):
        commands.append(command)
        output_path = Path(command[command.index("--output-file") + 1])
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "components": [{"name": "example"}],
            "vulnerabilities": [],
        }), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(osv_scanner.subprocess, "run", fake_run)

    assert osv_scanner.main() == 0
    assert len(commands) == 2
    assert {command[command.index("-L") + 1] for command in commands} == {
        "backend/requirements.txt",
        "frontend/package-lock.json",
    }
    assert all("cyclonedx-1-6" in command for command in commands)
