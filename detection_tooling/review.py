"""Terminal viewers and persistent records of tool runs."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO

from . import TOOL_ROOT, ToolError

GREEN = "32"
RED = "31"
YELLOW = "33"
CYAN = "36"
DIM = "2"
DEFAULT_CHANGELOG_DIR = TOOL_ROOT / "changelogs"


def paint(text: str, style: str, color: bool) -> str:
    return f"\033[{style}m{text}\033[0m" if color else text


def is_interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def supports_color() -> bool:
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"


def show_changelog(text: str) -> None:
    """Keep the review on a separate screen until the user presses q."""
    show_text(text, title="Changelog")


def show_text(text: str, *, title: str = "Report") -> None:
    """Show colored text on a scrollable screen, restoring the terminal on q."""
    pager = shutil.which("less")
    if not pager:
        raise ToolError("interactive viewing requires less; install less or redirect output to a file")
    try:
        result = subprocess.run(
            [pager, "-R", "-+F", "-+E", "-+X", "-P",
             f"{title} | arrows or PgUp/PgDn to scroll | / to search | q to return"],
            input=text, text=True, encoding="utf-8",
            # Ignore personal auto-exit options: even a short review needs q.
            env={**os.environ, "LESS": ""},
        )
    except OSError as exc:
        raise ToolError(f"could not open the {title.lower()} viewer: {exc}") from exc
    if result.returncode:
        raise ToolError(f"{title.lower()} viewer exited with status {result.returncode}")


class Tee:
    """Keep application output visible while recording it in the run log."""

    def __init__(self, screen: TextIO, log: TextIO):
        self.screen = screen
        self.log = log

    def write(self, text: str) -> int:
        self.log.write(text)
        self.log.flush()
        return self.screen.write(text)

    def flush(self) -> None:
        self.log.flush()
        self.screen.flush()


def open_changelog(directory: Path, text: str) -> TextIO:
    """Create a unique run log and persist the full plan before any writes."""
    try:
        directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        log = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", prefix=f"push-{stamp}-", suffix=".log",
            dir=directory, delete=False,
        )
        try:
            log.write(text)
            log.write("\nApplication results\n===================\n")
            log.flush()
        except BaseException:
            log.close()
            raise
    except OSError as exc:
        raise ToolError(f"could not write the push changelog in {directory}: {exc}") from exc
    return log
