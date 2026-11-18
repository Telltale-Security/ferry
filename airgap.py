#!/usr/bin/env python3
"""Prepare or set up an offline bundle; setup needs only the standard library."""

import sys
from detection_tooling.commands import airgap as _command

if __name__ == "__main__":
    _command.entrypoint()
else:
    sys.modules[__name__] = _command
