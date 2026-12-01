import json
from pathlib import Path


def write_json(payload: dict, path: Path) -> str:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return str(path)
