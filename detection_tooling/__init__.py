"""Shared code for the detection-tooling scripts."""

import sys
from pathlib import Path

TOOL_ROOT = Path(__file__).resolve().parent.parent
ELASTIC_RULES_ROOT = TOOL_ROOT / "external" / "elastic" / "detection-rules"

# The upstream package metadata references KQL and Kibana from an unpinned Git
# branch. Load the pinned rule library from this repository's submodule instead;
# requirements.txt installs its bundled KQL and Kibana packages explicitly.
if ELASTIC_RULES_ROOT.is_dir() and str(ELASTIC_RULES_ROOT) not in sys.path:
    sys.path.insert(0, str(ELASTIC_RULES_ROOT))


class ToolError(Exception):
    """A failure reported to the user as a single error line."""
