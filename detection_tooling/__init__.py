"""Reusable Kibana detection-rule tooling."""

__version__ = "0.1.0"

import logging
import sys
from pathlib import Path

logging.getLogger("detection_tooling").addHandler(logging.NullHandler())

TOOL_ROOT = Path(__file__).resolve().parent.parent
# One Elastic detection-rules checkout per Elastic version, external/elastic/detection-rules-<version>,
# and the committed file that pins each version's commit.
ELASTIC_ROOT = TOOL_ROOT / "external" / "elastic"
UPSTREAM_LOCK = TOOL_ROOT / "upstream.lock"


class ToolError(Exception):
    """A failure reported to the user as a single error line."""


_elastic_library: Path | None = None


def use_elastic_library(checkout: Path) -> None:
    """Load Elastic's detection-rules library, and its bundled KQL and Kibana packages, from ``checkout``.

    The upstream package metadata references KQL and Kibana from an unpinned Git branch, so the
    pinned checkout is put on the import path instead of being installed. A process can use one
    Elastic version only: its modules stay loaded.
    """
    global _elastic_library
    if _elastic_library == checkout:
        return
    if _elastic_library is not None:
        raise ToolError(f"this process already uses the Elastic library in {_elastic_library}, not {checkout}")
    for path in (checkout / "lib" / "kibana", checkout / "lib" / "kql", checkout):
        sys.path.insert(0, str(path))
    _elastic_library = checkout


def elastic_library() -> Path:
    """The checkout use_elastic_library loaded."""
    if _elastic_library is None:
        raise ToolError("no Elastic library has been loaded yet")
    return _elastic_library
