#!/usr/bin/env python3
"""Compatibility entry point for ferry_rules.commands.validate."""

import sys
from ferry_rules.commands import validate as _command

if __name__ == "__main__":
    from ferry_rules.cli import run
    run(_command.main)
else:
    sys.modules[__name__] = _command
