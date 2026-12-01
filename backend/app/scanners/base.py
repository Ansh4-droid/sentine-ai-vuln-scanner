"""Safe subprocess wrapper. Commands are argument lists and never a shell string."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


class ToolError(RuntimeError):
    pass


@dataclass
class CommandResult:
    status: str
    stdout: str
    stderr: str
    returncode: int | None = None


def tool_path(binary: str, override: str | None = None) -> str | None:
    if override:
        candidate = Path(override)
        if candidate.is_file():
            return str(candidate)
        return None
    return shutil.which(binary)


def run_command(args: list[str], timeout: int, cwd: str | None = None) -> CommandResult:
    if not args or not isinstance(args, list):
        raise ToolError("A scanner command must be a list of arguments.")
    if any(not isinstance(item, str) or "\x00" in item for item in args):
        raise ToolError("Scanner arguments must be plain strings.")
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
            shell=False,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", "replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", "replace")
        return CommandResult("timeout", stdout[:200_000], (stderr or "The tool timed out.")[:20_000], None)
    except OSError as exc:
        return CommandResult("failed", "", str(exc)[:500], None)
    status = "completed" if completed.returncode == 0 else "failed"
    return CommandResult(status, (completed.stdout or "")[:200_000], (completed.stderr or "")[:20_000], completed.returncode)
