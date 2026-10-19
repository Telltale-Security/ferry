"""Tests for detection-tooling."""

import atexit
import shutil
import tempfile
from pathlib import Path

from detection_tooling import rules

# Tests never read or write the real rule cache in .cache/.
_CACHE = tempfile.mkdtemp(prefix="detection-tooling-tests-")
atexit.register(shutil.rmtree, _CACHE, ignore_errors=True)
rules.CACHE_DIR = Path(_CACHE)
