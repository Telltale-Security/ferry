"""Tests for detection-tooling."""

import atexit
import shutil
import sys
import tempfile
from pathlib import Path

from detection_tooling import UPSTREAM_LOCK, ToolError, rules, upstream, use_elastic_library
from detection_tooling import config as config_module
from detection_tooling.config import UpstreamConfig

# Tests never read or write the real rule cache in .cache/.
_CACHE = tempfile.mkdtemp(prefix="detection-tooling-tests-")
atexit.register(shutil.rmtree, _CACHE, ignore_errors=True)
rules.CACHE_DIR = Path(_CACHE)

# Tests that need Elastic's library or rules use the newest Elastic version pinned in
# upstream.lock, also through configs that name no version. Run them in a virtualenv with
# that version's packages (external/elastic/requirements-<version>.txt).
config_module.DEFAULT_ELASTIC_BRANCH = max(upstream.read_lock(UPSTREAM_LOCK), key=upstream.branch_order)
ELASTIC_CHECKOUT = UpstreamConfig().elastic_directory
try:
    upstream.ensure_checkout(UpstreamConfig())
except ToolError as exc:
    print(f"WARNING: tests that need Elastic's rules will fail: {exc}", file=sys.stderr)
use_elastic_library(ELASTIC_CHECKOUT)
