import logging
from pathlib import Path

REPORT_DIR = (Path(__file__).resolve().parents[2] / "reports").resolve()
logger = logging.getLogger(__name__)


def delete_report_files(paths: list[str]) -> list[str]:
    failures = []
    for raw_path in paths:
        path = Path(raw_path).resolve()
        if REPORT_DIR not in path.parents:
            logger.warning("Skipped report cleanup outside report directory: %s", path.name)
            continue
        try:
            path.unlink(missing_ok=True)
        except OSError:
            logger.exception("Could not remove report file %s", path.name)
            failures.append(path.name)
    return failures
