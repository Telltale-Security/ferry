"""Command-line plumbing shared by the scripts."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

import dotenv

from . import TOOL_ROOT, ToolError, use_elastic_library
from .config import Config, check_rule_dirs, load_config
from .profiles import Profile, ProfileError, load_profile
from .upstream import check_requirements, ensure_checkout


def add_common_arguments(parser: argparse.ArgumentParser, *, profile: bool = True) -> None:
    parser.add_argument(
        "--config", help="environment config file (default: config.yml next to the scripts)",
    )
    if profile:
        parser.add_argument("--profile", help="profile to apply (default: the config's profile)")
    parser.add_argument(
        "--rules-dir", dest="rule_dirs", action="append", metavar="PATH",
        help="rule directory; repeat to combine repositories (replaces the config's rule_dirs)",
    )
    parser.add_argument(
        "--no-cache", dest="use_cache", action="store_false",
        help="parse and validate every rule file again instead of using the rule cache",
    )


def load(args: argparse.Namespace) -> Config:
    """The config for commands that work with rules, with its Elastic version's library loaded.

    The checkout of that version is fetched at its pinned commit first when it is missing or at
    another commit, so its rule directories can live inside it.
    """
    config = load_config(
        args.config,
        rule_dirs=getattr(args, "rule_dirs", None),
        profile=getattr(args, "profile", None),
        validate_rule_dirs=False,
    )
    checkout = ensure_checkout(config.upstream)
    check_rule_dirs(config)
    check_requirements(config.upstream)
    use_elastic_library(checkout)
    return config


def selected_profile(config: Config) -> Profile | None:
    if config.profile is None:
        return None
    profile = load_profile(config.profile)
    print(f"Using profile {profile.path}\n  {profile.summary()}\n")
    return profile


def resolve_cli_path(value: str) -> Path:
    return (Path.cwd() / Path(value).expanduser()).resolve()


def run(main: Callable[[Sequence[str] | None], int | None]) -> None:
    """Run a script's main function and turn known failures into exit codes."""
    dotenv.load_dotenv(TOOL_ROOT / ".env")
    try:
        code = main(None)
    except (ToolError, ProfileError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        code = 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        code = 130
    sys.exit(code or 0)
