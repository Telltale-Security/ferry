"""Command-line plumbing shared by the scripts."""

from __future__ import annotations

import argparse
import sys
from contextvars import ContextVar
from importlib import import_module
from collections.abc import Callable, Sequence
from pathlib import Path

from . import ToolError, __version__, use_elastic_library
from .config import Config, check_rule_dirs, load_config
from .profiles import Profile, ProfileError, load_profile
from .upstream import check_requirements, ensure_checkout
from .workspace import Workspace

_ACTIVE_WORKSPACE: ContextVar[Workspace | None] = ContextVar("detection_tooling_workspace", default=None)


def add_workspace_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--workspace", metavar="PATH",
                        help="runtime data root (else DETECTION_TOOLING_HOME, the checkout or current directory)")


def workspace_for(args: argparse.Namespace) -> Workspace:
    value = getattr(args, "workspace", None)
    return Workspace.resolve(value) if value is not None else (_ACTIVE_WORKSPACE.get() or Workspace.resolve())


def add_common_arguments(parser: argparse.ArgumentParser, *, profile: bool = True) -> None:
    add_workspace_argument(parser)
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


def load(args: argparse.Namespace, *, elastic: bool = True) -> Config:
    """The config for commands that work with rules, with its Elastic version's library loaded.

    The checkout of that version is fetched at its pinned commit first when it is missing or at
    another commit, so its rule directories can live inside it.
    """
    config = load_config(
        args.config,
        rule_dirs=getattr(args, "rule_dirs", None),
        profile=getattr(args, "profile", None),
        validate_rule_dirs=False,
        workspace=workspace_for(args),
    )
    if not elastic:
        return config
    checkout = ensure_checkout(config.upstream)
    check_rule_dirs(config)
    check_requirements(config.upstream)
    use_elastic_library(checkout)
    return config


def read_connection(config: Config):
    """Adapt CLI settings to a read client and retain concise configuration errors."""
    from .connection import ElasticConnection

    try:
        return ElasticConnection.from_config(config)
    except ValueError as exc:
        raise ToolError(str(exc)) from None


def selected_profile(config: Config) -> Profile | None:
    if config.profile is None:
        return None
    profile = load_profile(config.profile)
    print(f"Using profile {profile.path}\n  {profile.summary()}\n")
    return profile


def resolve_cli_path(value: str) -> Path:
    return (Path.cwd() / Path(value).expanduser()).resolve()


def _workspace_options(argv: Sequence[str]) -> tuple[list[str], str | None]:
    """Accept --workspace before or after any console subcommand."""
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--workspace")
    options, remaining = parser.parse_known_args(argv)
    return remaining, options.workspace


def console_main(argv: Sequence[str] | None = None) -> int:
    """Dispatch without importing commands or their optional dependencies up front."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(prog="detection-tooling")
    add_workspace_argument(parser)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("command", choices=("build-profile", "sync", "validate", "airgap"))
    parser.add_argument("arguments", nargs=argparse.REMAINDER, help=argparse.SUPPRESS)
    args = parser.parse_args(arguments)
    command = import_module(f"detection_tooling.commands.{args.command.replace('-', '_')}")
    if args.command == "airgap":
        return command.main(["--workspace", str(workspace_for(args).root), *args.arguments])
    return command.main(args.arguments)


def run(main: Callable[[Sequence[str] | None], int | None], argv: Sequence[str] | None = None) -> None:
    """Resolve CLI state, load .env and turn known failures into exit codes."""
    arguments, workspace_value = _workspace_options(list(sys.argv[1:] if argv is None else argv))
    workspace = Workspace.resolve(workspace_value)
    token = _ACTIVE_WORKSPACE.set(workspace)
    try:
        try:
            import dotenv
        except ImportError:
            raise ToolError("CLI dependencies are missing; install detection-tooling[cli]") from None
        dotenv.load_dotenv(workspace.root / ".env")
        code = main(arguments)
    except (ToolError, ProfileError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        code = 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        code = 130
    finally:
        from .browser_auth import close_browser_sessions

        close_browser_sessions()
        _ACTIVE_WORKSPACE.reset(token)
    sys.exit(code or 0)


def entrypoint() -> None:
    run(console_main)
