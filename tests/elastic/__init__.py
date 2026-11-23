"""Bootstrap only the tests that need the pinned Elastic checkout."""

import atexit
import shutil
import sys
import tempfile
from pathlib import Path

from detection_tooling import ELASTIC_ROOT, TOOL_ROOT, UPSTREAM_LOCK, ToolError, rules, upstream, use_elastic_library
from detection_tooling import config as config_module
from detection_tooling.config import UpstreamConfig
from detection_tooling.workspace import Workspace

# Tests that need Elastic's library or rules use the newest Elastic version pinned in
# upstream.lock, or without a lock file the newest checkout on disk (which gets pinned), also
# through configs that name no version. Run them in a virtualenv with that version's packages
# (external/elastic/requirements-<version>.txt).
_VERSIONS = list(upstream.read_lock(UPSTREAM_LOCK)) or [
    path.name.removeprefix("detection-rules-") for path in ELASTIC_ROOT.glob("detection-rules-*") if path.is_dir()]
if not _VERSIONS:
    raise SystemExit("tests/elastic need an Elastic version: neither upstream.lock nor external/elastic has one; "
                     "run python sync.py update to fetch and pin the newest rules")
config_module.DEFAULT_ELASTIC_BRANCH = max(_VERSIONS, key=upstream.branch_order)
_UPSTREAM = UpstreamConfig(workspace=Workspace(TOOL_ROOT), elastic_root=ELASTIC_ROOT, elastic_lock=UPSTREAM_LOCK)
ELASTIC_CHECKOUT = _UPSTREAM.elastic_directory
try:
    upstream.ensure_checkout(_UPSTREAM)
except ToolError as exc:
    print(f"WARNING: tests that need Elastic's rules will fail: {exc}", file=sys.stderr)
use_elastic_library(ELASTIC_CHECKOUT)


def isolate_cli(testcase, root):
    """Command tests use temp state and the already-loaded test library, without a new fetch."""
    from unittest.mock import patch
    from detection_tooling import cli
    from detection_tooling.workspace import Workspace
    for name, value in (
        ("workspace_for", lambda args: Workspace(root)),
        ("ensure_checkout", lambda config: ELASTIC_CHECKOUT),
        ("check_requirements", lambda config: None),
    ):
        patcher = patch.object(cli, name, value)
        patcher.start()
        testcase.addCleanup(patcher.stop)
