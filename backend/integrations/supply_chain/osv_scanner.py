from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
DEPENDENCY_FILES = (
    ("backend", Path("backend/requirements.txt")),
    ("frontend", Path("frontend/package-lock.json")),
)
OUTPUT_DIRECTORY = Path(".scanner-output/supply-chain")


def _validate_cyclonedx_report(path: Path) -> tuple[int, int]:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read CycloneDX report at {path}: {exc}") from exc

    if not isinstance(report, dict) or report.get("bomFormat") != "CycloneDX":
        raise ValueError(f"OSV-Scanner output is not a CycloneDX report: {path}")

    components = report.get("components", [])
    vulnerabilities = report.get("vulnerabilities", [])
    if not isinstance(components, list) or not isinstance(vulnerabilities, list):
        raise ValueError(f"CycloneDX report has invalid components or vulnerabilities: {path}")
    return len(components), len(vulnerabilities)


def main() -> int:
    local_binary = REPOSITORY_ROOT / ".tools" / "osv-scanner.exe"
    osv_scanner = shutil.which("osv-scanner") or (
        str(local_binary) if local_binary.is_file() else None
    )
    if not osv_scanner:
        print(
            "OSV-Scanner was not found. Install it from "
            "https://github.com/google/osv-scanner and retry.",
            file=sys.stderr,
        )
        return 2

    output_directory = REPOSITORY_ROOT / OUTPUT_DIRECTORY
    output_directory.mkdir(parents=True, exist_ok=True)
    failed = False

    for label, dependency_file in DEPENDENCY_FILES:
        manifest = REPOSITORY_ROOT / dependency_file
        if not manifest.is_file():
            print(f"Dependency manifest not found: {manifest}", file=sys.stderr)
            failed = True
            continue

        report_path = output_directory / f"{label}.cdx.json"
        try:
            report_path.unlink()
        except FileNotFoundError:
            pass

        command = [
            osv_scanner,
            "scan",
            "-L",
            dependency_file.as_posix(),
            "--format",
            "cyclonedx-1-6",
            "--all-packages",
            "--output-file",
            str(report_path),
        ]
        print(f"Auditing {label} dependencies...")
        try:
            result = subprocess.run(command, cwd=REPOSITORY_ROOT, check=False)
        except OSError as exc:
            print(f"Could not run OSV-Scanner: {exc}", file=sys.stderr)
            failed = True
            continue

        if not report_path.is_file():
            print(f"OSV-Scanner did not create its report for {label}.", file=sys.stderr)
            failed = True
        else:
            try:
                components, vulnerabilities = _validate_cyclonedx_report(report_path)
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                failed = True
            else:
                print(
                    f"{label}: {components} components, {vulnerabilities} vulnerability records. "
                    f"Report: {report_path.relative_to(REPOSITORY_ROOT)}"
                )

        if result.returncode != 0:
            print(
                f"OSV-Scanner exited with status {result.returncode} for {label}; "
                "review its output and the generated report.",
                file=sys.stderr,
            )
            failed = True

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
