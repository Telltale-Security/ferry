#!/usr/bin/env python3
"""Compatibility entry point for detection_tooling.commands.build_profile."""

import sys
from detection_tooling.commands import build_profile as _command

if __name__ == "__main__":
    from detection_tooling.cli import run
    run(_command.main)
else:
    sys.modules[__name__] = _command
