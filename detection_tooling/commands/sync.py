"""Sync Elastic detection rules and optional Fleet policies with Kibana.

pull     saves new custom rules and exception lists from Kibana locally.
push     reviews the changes that make Kibana match the local rules and profile,
         then asks before applying them (--force for unattended runs). Never deletes rules.
update   fetches the newest Elastic rules for the config's version and pins them
         in upstream.lock. Add --publish to publish a review branch as well.
publish  publishes the pinned Elastic rules to a review branch in a separate
         rules repository.
"""

from __future__ import annotations

import argparse
import copy
import io
import sys
import tomllib
from collections.abc import Sequence
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from detection_tooling import ToolError
from detection_tooling.cli import add_common_arguments, add_workspace_argument, load, resolve_cli_path, run, selected_profile, workspace_for
from detection_tooling.config import Config, load_config
from detection_tooling.diff import describe_change
from detection_tooling import exceptions as exception_sync
from detection_tooling import fleet as fleet_sync
from detection_tooling import rule_settings
from detection_tooling.fleet_client import fleet_client
from detection_tooling import ml_jobs
from detection_tooling.ml_client import ml_client
from detection_tooling import upstream
from detection_tooling.elastic import (
    export_custom_rules,
    fetch_rules,
    import_rules,
    kibana_client,
    kibana_target,
    set_enabled,
)
from detection_tooling.profiles import apply_profile, is_enabled, load_profile, profile_tracked_states
from detection_tooling.review import (
    CYAN, DEFAULT_CHANGELOG_DIR, DIM, GREEN, RED, YELLOW,
    Tee, is_interactive, open_changelog, paint, show_changelog, supports_color,
)
from detection_tooling.rules import LocalRule, changed_fields, differences, load_rules, payloads, schema_error

LIST_LIMIT = 20
SECTION_COLORS = {"Create": GREEN, "Update": YELLOW, "Enable": GREEN, "Disable": RED}


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = parser.add_subparsers(dest="command", required=True)

    pull_parser = commands.add_parser("pull", help="add Kibana's new custom rules to the local rules")
    add_common_arguments(pull_parser, profile=False)
    pull_parser.add_argument(
        "--directory",
        help="where new rules are written (default: the config's pull_directory, "
        "or <rules-dir>/pulled with a single rule directory)",
    )
    pull_parser.add_argument("--yes", action="store_true", help="add every new rule without asking")
    _add_exception_arguments(pull_parser, "pull")

    push_parser = commands.add_parser("push", help="review and push local detection rules to Kibana")
    push_parser.add_argument("target", nargs="?", choices=("elastic",),
                            help="optional compatibility target (default: elastic)")
    add_common_arguments(push_parser)
    push_parser.add_argument(
        "--all", dest="push_all", action="store_true",
        help="push every local rule; rules the profile disables are pushed disabled "
        "(default: only push the rules the profile enables)",
    )
    missing = push_parser.add_mutually_exclusive_group()
    missing.add_argument(
        "--create-missing", dest="create_missing", action="store_true", default=None,
        help="also create every local rule that is missing from Kibana; new rules start disabled unless the "
        "profile enables them, whatever their rule file says (default: the config's create_missing)",
    )
    missing.add_argument(
        "--no-create-missing", dest="create_missing", action="store_false",
        help="only create the missing rules the profile enables this run (overrides create_missing)",
    )
    ml = push_parser.add_mutually_exclusive_group()
    ml.add_argument(
        "--start-ml-jobs", dest="start_ml_jobs", action="store_true", default=None,
        help="set up and start the jobs of enabled machine learning rules; the review lists them first "
             "(default: the config's start_ml_jobs, false)",
    )
    ml.add_argument(
        "--no-start-ml-jobs", dest="start_ml_jobs", action="store_false",
        help="leave machine learning jobs alone this run (overrides start_ml_jobs)",
    )
    mode = push_parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--force", action="store_true", help="apply changes without the viewer or confirmation",
    )
    mode.add_argument(
        "--dry-run", action="store_true", help="review changes without offering to apply them",
    )
    push_parser.add_argument(
        "--changelog-dir", metavar="PATH",
        help="directory for applied-run changelogs (default: changelogs/ next to the scripts)",
    )
    push_parser.add_argument(
        "-v", "--verbose", action="store_true",
        help=f"list every rule instead of the first {LIST_LIMIT} per section",
    )
    push_parser.add_argument(
        "--diff", action="store_true",
        help="show every changed line and list item of the rules push updates",
    )
    _add_exception_arguments(push_parser, "push")
    _add_fleet_arguments(push_parser)
    for name, description in (("update", "refresh and pin the Elastic rules"),
                              ("publish", "commit and push Elastic rules to a review branch")):
        command = commands.add_parser(name, help=description)
        add_workspace_argument(command)
        if name == "update":
            command.add_argument("target", nargs="?", choices=("elastic",),
                                 help="optional compatibility target (default: elastic)")
        command.add_argument("--config", help="environment config file (default: config.yml next to the scripts)")
        if name == "update":
            command.add_argument(
                "--publish", action="store_true",
                help="also commit and push a review branch with the updated Elastic rules",
            )
        command.add_argument("--branch", help="new branch name (default: upstream.publish.branch or update-YYYY-MM-DD)")
        mode = command.add_mutually_exclusive_group()
        mode.add_argument("--no-push", action="store_true", help="commit and retain a local checkout without pushing")
        mode.add_argument("--dry-run", action="store_true", help="compare with the destination without committing or pushing")
    args = parser.parse_args(argv)
    if args.command == "update" and not args.publish and (args.branch or args.no_push or args.dry_run):
        parser.error("--branch, --no-push and --dry-run on update require --publish")
    return args


def _add_exception_arguments(parser: argparse.ArgumentParser, command: str) -> None:
    parser.add_argument(
        "--no-exceptions", dest="exceptions", action="store_false",
        help=f"do not sync exception lists this run (overrides {command}_exceptions and sync_exceptions)",
    )
    parser.add_argument(
        "--exceptions-directory", metavar="PATH",
        help="directory of the exception list files (default: the config's exceptions_directory, "
        "or exceptions/<Kibana host>/<space> next to the scripts)",
    )
    if command == "push":
        parser.add_argument(
            "--recreate-exceptions", dest="recreate_exceptions", action="store_true", default=None,
            help="recreate exception lists and items deleted in Kibana since the last sync "
                 "(default: the config's recreate_exceptions, false)",
        )
        parser.add_argument(
            "--no-recreate-exceptions", dest="recreate_exceptions", action="store_false",
            help="skip them this run (overrides recreate_exceptions: true)",
        )


def _recreate_exceptions(config: Config, args: argparse.Namespace) -> bool:
    value = getattr(args, "recreate_exceptions", None)
    return config.recreate_exceptions if value is None else value


def _exceptions_directory(config: Config, args: argparse.Namespace) -> Path:
    if args.exceptions_directory:
        return resolve_cli_path(args.exceptions_directory)
    return config.exceptions_directory or exception_sync.default_directory(config)


def _add_fleet_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--no-fleet", dest="fleet", action="store_false",
        help="do not sync Fleet policies this run (overrides sync_fleet)",
    )
    parser.add_argument(
        "--fleet-profile", metavar="PATH",
        help="Fleet policy profile for this run (requires sync_fleet: true in the config)",
    )
    parser.add_argument(
        "--install-integrations", dest="install_integrations", action="store_true", default=None,
        help="install the integrations the Fleet policies need that Fleet doesn't have; the review lists them "
             "first (default: the config's install_integrations, true)",
    )
    parser.add_argument(
        "--no-install-integrations", dest="install_integrations", action="store_false",
        help="stop instead of installing missing integrations this run (overrides install_integrations)",
    )


def _fleet_enabled(config: Config, args: argparse.Namespace) -> bool:
    return config.sync_fleet and getattr(args, "fleet", True)


def _create_missing(config: Config, args: argparse.Namespace) -> bool:
    value = getattr(args, "create_missing", None)
    return config.create_missing if value is None else value


def _start_ml_jobs(config: Config, args: argparse.Namespace) -> bool:
    value = getattr(args, "start_ml_jobs", None)
    return config.start_ml_jobs if value is None else value


def _install_integrations(config: Config, args: argparse.Namespace) -> bool:
    value = getattr(args, "install_integrations", None)
    return config.install_integrations if value is None else value


def _fleet_profile(config: Config, args: argparse.Namespace) -> Path:
    value = getattr(args, "fleet_profile", None)
    return resolve_cli_path(value) if value else fleet_sync.default_profile(config)


FLEET_PROFILE_HINT = (
    "Fleet policies aren't pulled: build_profile.py builds the Fleet profile, "
    "and --fleet-base PATH --overwrite refreshes it."
)


# ---------------------------------------------------------------------------
# push
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FieldChange:
    field: str
    kibana: Any  # None when the field is not set in Kibana
    local: Any  # the value push writes; None when not set locally
    from_profile: bool = False  # the local value comes from a profile override


@dataclass(frozen=True)
class Change:
    rule_id: str
    name: str
    enabled: bool  # the state after the push
    prebuilt: bool = False
    # For updates: what differs, and the context needed to explain why.
    changes: tuple[FieldChange, ...] = ()
    kibana_version: int | None = None
    local_version: int | None = None
    customized: bool = False  # an Elastic prebuilt rule that was edited in Kibana

    @property
    def fields(self) -> tuple[str, ...]:
        return tuple(change.field for change in self.changes)

    @property
    def reason(self) -> str:
        """Why Kibana's copy differs, most important first."""
        versions = self.kibana_version is not None and self.local_version is not None
        if self.customized:
            return "edited in Kibana"
        if versions and self.kibana_version > self.local_version:
            return "newer in Kibana"
        if self.changes and all(change.from_profile for change in self.changes):
            return "profile overrides"
        if versions and self.local_version > self.kibana_version:
            return "newer locally"
        if versions:
            return "same version"
        return "content differs"


@dataclass
class PushPlan:
    create: list[Change] = field(default_factory=list)
    update: list[Change] = field(default_factory=list)
    enable: list[Change] = field(default_factory=list)
    disable: list[Change] = field(default_factory=list)
    unchanged: int = 0
    # Disabled by the profile and absent from Kibana; only pushed with --all.
    not_pushed: list[Change] = field(default_factory=list)
    # In Kibana but not in the rule directories; push leaves them alone.
    unmanaged: list[Change] = field(default_factory=list)
    exceptions: exception_sync.ExceptionPlan = field(default_factory=exception_sync.ExceptionPlan)
    fleet: Any = None
    fleet_client: Any = field(default=None, repr=False)
    fleet_profile: Path | None = None
    ml: Any = None
    ml_client: Any = field(default=None, repr=False)

    @property
    def is_empty(self) -> bool:
        return (not (self.create or self.update or self.enable or self.disable)
                and self.exceptions.is_empty and (self.fleet is None or self.fleet.is_empty)
                and (self.ml is None or self.ml.is_empty))


def _version(payload: dict[str, Any]) -> int | None:
    version = payload.get("version")
    return version if isinstance(version, int) and not isinstance(version, bool) else None


def _update(
    payload: dict[str, Any], existing: dict[str, Any], base: dict[str, Any] | None, enabled: bool,
) -> Change | None:
    """Describe how Kibana's copy of a rule differs from the local one, if at all."""
    found = differences(payload, existing)
    if not found:
        return None
    # Fields whose local value differs from the rule file come from the profile.
    profiled = set(field for field, _, _ in differences(payload, base)) if base else set()
    source = existing.get("rule_source")
    return Change(
        payload["rule_id"],
        str(payload.get("name") or ""),
        enabled,
        prebuilt=bool(existing.get("immutable")),
        changes=tuple(
            FieldChange(field, kibana, local, field in profiled) for field, kibana, local in found
        ),
        kibana_version=_version(existing),
        local_version=_version(payload),
        customized=isinstance(source, dict) and source.get("is_customized") is True,
    )


def prepare_push_payloads(
    local: list[dict[str, Any]], remote: dict[str, dict[str, Any]], *, preserve_exceptions: bool = True,
    file_attachments: dict[str, set[tuple[str, str]]] | None = None,
) -> list[dict[str, Any]]:
    """Keep existing exception attachments in the payloads used to plan and import.

    A missing exceptions_list in an imported rule removes its attachments.
    New rules use their local references; existing rules keep Kibana's exact
    references unless preservation is explicitly disabled. Even then, the
    attachments that local exception files declare (``file_attachments``, by
    rule_id) are kept, so pushing rules never undoes pushing exceptions.
    Inputs are unchanged.
    """
    prepared = []
    for payload in local:
        rule = payload.copy()
        existing = remote.get(rule["rule_id"])
        if preserve_exceptions and existing is not None:
            rule["exceptions_list"] = copy.deepcopy(existing.get("exceptions_list") or [])
        elif existing is not None and file_attachments and rule["rule_id"] in file_attachments:
            own = list(rule.get("exceptions_list") or [])
            for reference in existing.get("exceptions_list") or []:
                key = (reference.get("list_id"), reference.get("namespace_type") or "single")
                if key in file_attachments[rule["rule_id"]] and not exception_sync.references(own, key):
                    own.append(copy.deepcopy(reference))
            rule["exceptions_list"] = own
        prepared.append(rule)
    return prepared


def profile_assigned_states(
    local: list[dict[str, Any]], profile: dict[str, Any] | None,
) -> dict[str, bool]:
    """Whether the profile itself enables each rule, by rule_id.

    ``local`` holds the rules before the profile is applied. Their own
    ``enabled`` values are ignored, so a rule is enabled only when the
    profile's defaults, a match entry or a per-rule override enables it.
    Without a profile, nothing is enabled.
    """
    if not profile:
        return {payload["rule_id"]: False for payload in local}
    rows = profile_tracked_states(
        [{key: value for key, value in payload.items() if key != "enabled"} for payload in local], profile,
    )
    return {row["rule_id"]: row.get("enabled") is True for row in rows}


def plan_push(
    local: list[dict[str, Any]],
    remote: dict[str, dict[str, Any]],
    *,
    push_all: bool,
    create_missing: bool = False,
    base: dict[str, dict[str, Any]] | None = None,
) -> PushPlan:
    """Work out what push changes, given prepared import payloads and Kibana's rules.

    ``create_missing`` creates every rule that is not in Kibana in the state
    its payload has, even when that is disabled. ``base`` maps rule_id to the
    rule before the profile was applied; it is used to point out which
    differences come from profile overrides.
    """
    base = base or {}
    plan = PushPlan()
    for payload in local:
        rule_id = payload["rule_id"]
        name = str(payload.get("name") or "")
        enabled = is_enabled(payload)
        in_scope = push_all or enabled
        existing = remote.get(rule_id)
        if existing is None:
            created = in_scope or create_missing
            (plan.create if created else plan.not_pushed).append(Change(rule_id, name, enabled))
            continue

        prebuilt = bool(existing.get("immutable"))
        updated = False
        if in_scope:
            update = _update(payload, existing, base.get(rule_id), enabled)
            if update:
                plan.update.append(update)
                updated = True
        if enabled and not existing["enabled"]:
            plan.enable.append(Change(rule_id, name, True, prebuilt=prebuilt))
        elif not enabled and existing["enabled"]:
            plan.disable.append(Change(rule_id, name, False, prebuilt=prebuilt))
        elif not updated:
            plan.unchanged += 1

    local_ids = {payload["rule_id"] for payload in local}
    plan.unmanaged = [
        Change(rule_id, str(rule.get("name") or ""), rule["enabled"], prebuilt=bool(rule.get("immutable")))
        for rule_id, rule in remote.items()
        if rule_id not in local_ids
    ]
    for changes in (plan.create, plan.update, plan.enable, plan.disable, plan.not_pushed, plan.unmanaged):
        changes.sort(key=lambda change: (change.name.lower(), change.rule_id))
    return plan


def _shown(changes: list[Change], verbose: bool) -> list[Change]:
    return changes if verbose else changes[:LIST_LIMIT]


def _print_more(changes: list[Change], shown: list[Change]) -> None:
    if len(shown) < len(changes):
        print(f"  ... and {len(changes) - len(shown)} more (use --verbose to list all)")


def _print_section(title: str, changes: list[Change], verbose: bool, describe, color: bool) -> None:
    if not changes:
        return
    style = SECTION_COLORS.get(title, DIM)
    print("\n" + paint(f"{title} ({len(changes)}):", style, color))
    shown = _shown(changes, verbose)
    for change in shown:
        print(paint(f"  [{change.rule_id}] {change.name}{describe(change)}", style, color))
    _print_more(changes, shown)


def describe_origin(change: Change) -> str:
    """One line on what kind of rule this is and why Kibana's copy differs."""
    parts = ["Elastic prebuilt rule" if change.prebuilt else "custom rule"]
    kibana, local = change.kibana_version, change.local_version
    if kibana is not None and local is not None:
        if kibana == local:
            parts.append(f"same version ({kibana}) in Kibana and locally")
        elif kibana < local:
            parts.append(f"version {kibana} in Kibana, {local} locally")
        else:
            parts.append(f"Kibana has a newer version ({kibana}) than the local rule ({local})")
    elif kibana is not None:
        parts.append(f"version {kibana} in Kibana")
    if change.customized:
        parts.append("edited in Kibana; push discards those edits")
    elif change.reason == "profile overrides":
        parts.append("only the profile's overrides differ")
    return "; ".join(parts)


def _print_updates(updates: list[Change], verbose: bool, full_diff: bool, color: bool) -> None:
    if not updates:
        return
    print(
        "\n" + paint(f"Update ({len(updates)}): push replaces Kibana's copy with the local rule.", YELLOW, color) +
        "\n  Per field: Kibana's value -> the value push writes; + is added and - removed by the push."
    )
    shown = _shown(updates, verbose)
    for change in shown:
        print("\n" + paint(f"  [{change.rule_id}] {change.name}", YELLOW, color))
        print(f"      {describe_origin(change)}")
        width = max(len(item.field) for item in change.changes)
        for item in change.changes:
            lines = describe_change(item.field, item.kibana, item.local, full=full_diff, color=color)
            note = "  (set by the profile)" if item.from_profile else ""
            print(f"      {item.field:<{width}}  {lines[0]}{note}")
            for line in lines[1:]:
                print(f"      {'':<{width}}  {line}")
    _print_more(updates, shown)
    if any(change.prebuilt for change in updates):
        print("  Kibana may mark updated Elastic prebuilt rules as customized.")
    if not full_diff:
        print("  Use --diff to see every changed line and list item.")


def _update_summary(updates: list[Change]) -> str:
    reasons: dict[str, int] = {}
    for change in updates:
        reasons[change.reason] = reasons.get(change.reason, 0) + 1
    order = ("edited in Kibana", "newer in Kibana", "profile overrides", "newer locally", "same version", "content differs")
    breakdown = ", ".join(f"{reasons[reason]} {reason}" for reason in order if reason in reasons)
    return "existing rules push overwrites with the local version" + (f": {breakdown}" if breakdown else "")


def print_plan(
    plan: PushPlan, *, push_all: bool, has_profile: bool, verbose: bool, full_diff: bool = False,
    color: bool = False, create_missing: bool = False,
) -> None:
    def state(enabled: bool) -> str:
        return "enabled" if enabled else "disabled"

    created_enabled = sum(change.enabled for change in plan.create)
    rows = [
        ("Create", len(plan.create),
         f"new rules ({created_enabled} enabled, {len(plan.create) - created_enabled} disabled)"),
        ("Update", len(plan.update), _update_summary(plan.update)),
        ("Enable", len(plan.enable), "rules that are disabled in Kibana"),
        ("Disable", len(plan.disable), "rules that are enabled in Kibana"),
        ("Unchanged", plan.unchanged, "rules need no change"),
    ]
    if plan.not_pushed:
        rows.append(("Not pushed", len(plan.not_pushed),
                     "rules the profile disables that are not in Kibana "
                     "(--all or --create-missing creates them disabled)"))
    if plan.unmanaged:
        rows.append(("Untouched", len(plan.unmanaged), "Kibana rules that are not in the rule directories"))
    exception_plan = plan.exceptions
    if not exception_plan.is_empty or exception_plan.skipped:
        rows.append((
            "Exceptions", len(exception_plan.changes) + len(exception_plan.attach),
            exception_sync.summary(exception_plan),
        ))
    if plan.fleet is not None:
        rows.append(("Fleet", len(plan.fleet.changes) + len(plan.fleet.installs), plan.fleet.summary()))
    if plan.ml is not None:
        rows.append(("ML jobs", len(plan.ml.starts), plan.ml.summary()))

    scope = "every local rule" if push_all else "the rules the profile enables (--all pushes every rule)"
    print(f"Pushing {scope}")
    if create_missing:
        print("Creating every rule that is not in Kibana: disabled unless the profile enables it")
    if not has_profile:
        if create_missing:
            print("No profile selected: new rules are created disabled; the other rules count as enabled "
                  "unless their own definition disables them.")
        else:
            print("No profile selected: every rule counts as enabled unless its own definition disables it.")
    print()
    for label, count, text in rows:
        print(paint(f"  {label:<10} {count:>5}  {text}", SECTION_COLORS.get(label, DIM), color))

    _print_section("Create", plan.create, verbose, lambda change: f"  ({state(change.enabled)})", color)
    _print_updates(plan.update, verbose, full_diff, color)
    _print_section("Enable", plan.enable, verbose, lambda change: "", color)
    _print_section("Disable", plan.disable, verbose, lambda change: "", color)
    if not exception_plan.is_empty or exception_plan.skipped:
        print("\n" + paint(
            f"Exceptions: push creates and updates exception lists from {exception_plan.directory}", CYAN, color,
        ))
        for line in exception_sync.describe_plan(exception_plan, verbose=verbose):
            print(line)
    if plan.fleet is not None and plan.fleet.installs:
        print("\n" + paint(
            f"Fleet integrations to install ({len(plan.fleet.installs)}): Kibana downloads them from its package "
            "registry before push writes any Fleet policy.", CYAN, color,
        ))
        for line in plan.fleet.describe_installs(color=color):
            print(line)
    if plan.fleet is not None and (plan.fleet.changes or plan.fleet.skipped):
        print("\n" + paint(
            f"Fleet policies ({len(plan.fleet.changes)}): push merges the Fleet profile into Fleet; "
            "local profile values win conflicts.", CYAN, color,
        ))
        print("  Per setting: Fleet's value -> the value push writes. Unrelated policies, inputs and streams"
              " stay as they are.")
        if plan.fleet.skipped:
            print(f"  Skipped ({len(plan.fleet.skipped)}), listed last: changes Fleet refuses because the policy is "
                  "managed. Change such a policy where it is defined, such as kibana.yml or Elastic Cloud; to stop "
                  "listing it, remove it from the Fleet profile (that never deletes it in Fleet) or give it "
                  "Fleet's values there.")
        for line in plan.fleet.describe(full=full_diff, color=color):
            print(line)
        if not full_diff:
            print("  Use --diff to see every changed setting, line and list item.")
    if plan.fleet is not None and plan.fleet.unlisted:
        print("\n" + paint(
            f"Fleet integration policies not in the profile ({len(plan.fleet.unlisted)}): the profile's agent "
            "policies keep them next to the profile's integrations.", CYAN, color,
        ))
        print("  Push never removes or detaches an integration. Remove one in Kibana if its agent policy should "
              "have only the profile's integrations, or add it to the Fleet profile to manage it there.")
        for line in plan.fleet.describe_unlisted():
            print(line)
    if plan.ml is not None and (plan.ml.starts or plan.ml.problems):
        print("\n" + paint(
            f"Machine learning jobs ({len(plan.ml.starts)}): push sets up and starts the jobs enabled machine "
            "learning rules use, before it pushes rules. It never stops a job.", CYAN, color,
        ))
        for line in plan.ml.describe(color=color):
            print(line)
    if verbose:
        _print_section("Not pushed", plan.not_pushed, verbose, lambda change: "", color)
        _print_section("Untouched", plan.unmanaged, verbose, lambda change: f"  ({state(change.enabled)})", color)

def render_changelog(
    config: Config, plan: PushPlan, *, push_all: bool, generated_at: str,
    verbose: bool = True, full_diff: bool = True, color: bool = False, create_missing: bool = False,
) -> str:
    output = io.StringIO()
    with redirect_stdout(output):
        print(paint("Push changelog", CYAN, color))
        print(f"Generated: {generated_at}")
        print(f"Target: {kibana_target(config)}")
        print(f"Config: {config.path or '(environment / command line)'}")
        print(f"Profile: {config.profile or '(none)'}")
        print(f"Fleet profile: {plan.fleet_profile or '(not synced)'}")
        policy = ("preserve existing Kibana attachments" if config.preserve_exceptions else
                  "use local definitions (existing attachments may be removed)")
        print(f"Exception attachments: {policy}")
        directory = plan.exceptions.directory
        print(f"Exception lists: {f'pushed from {directory}' if directory else 'not pushed'}")
        print("Rule directories:")
        for directory in config.rule_dirs:
            print(f"  {directory}")
        if color:
            print("\nColors: " + paint("added / enabled", GREEN, True) + ", " +
                  paint("removed / disabled", RED, True) + ", " + paint("updated", YELLOW, True))
        print()
        print_plan(
            plan, push_all=push_all, has_profile=config.profile is not None,
            verbose=verbose, full_diff=full_diff, color=color, create_missing=create_missing,
        )
    return output.getvalue()


def confirm_push(changelog: str) -> bool:
    while True:
        try:
            answer = input("Apply changes? [y] yes / [n] cancel / [r] read changelog again: ").strip().lower()
        except EOFError:
            return False
        if answer == "y":
            return True
        if answer == "n":
            return False
        if answer == "r":
            show_changelog(changelog)
        else:
            print("Choose y, n, or r.")


def apply_plan(
    kibana: Any, plan: PushPlan, local: list[dict[str, Any]], *, preserve_exceptions: bool = True,
    rule_state: Path | None = None,
) -> bool:
    """Change exception lists, import new and changed rules, attach exception
    lists to rules, then set enabled states. Returns success.

    With ``rule_state``, records there what Kibana holds afterwards (see
    rule_settings.RuleState), so pull and build_profile.py --update can tell
    which rules were changed in Kibana since.
    """
    if plan.fleet is not None:
        print("Applying Fleet policy changes ...")
        if not fleet_sync.apply_plan(plan.fleet_client, plan.fleet):
            return False
    ml_succeeded = True
    if plan.ml is not None and not plan.ml.is_empty:
        # Before the rules, so enabled rules find their jobs running.
        print("Starting machine learning jobs ...")
        ml_succeeded = ml_jobs.apply_ml_jobs(plan.ml_client, plan.ml)
    if kibana is None:
        return ml_succeeded
    by_id = {payload["rule_id"]: payload for payload in local}
    succeeded = ml_succeeded
    exceptions_done: list[exception_sync.ExceptionChange] = []
    if plan.exceptions.changes:
        # Before the rule import, so imported rules can refer to new lists.
        print("Applying exception list changes ...")
        exceptions_done, succeeded = exception_sync.apply_exception_changes(kibana, plan.exceptions)

    to_import = [by_id[change.rule_id] for change in plan.create + plan.update]
    if to_import:
        if preserve_exceptions:
            # The user may spend time reviewing the plan. Preserve attachments
            # as they exist now, including those on rules created in the meantime.
            print("Refreshing exception attachments from Kibana ...")
            to_import = prepare_push_payloads(to_import, fetch_rules(kibana))
        print(f"Importing {len(to_import)} rule(s) ...")
        for payload in to_import:
            payload["enabled"] = is_enabled(payload)
        result = import_rules(kibana, to_import, progress=print)
        print(f"Imported {len(result.imported)} rule(s)")
        if result.errors:
            succeeded = False
            print(f"{len(result.errors)} rule(s) failed to import:", file=sys.stderr)
            for error in result.errors:
                print(f"  {error}", file=sys.stderr)

    # Read Kibana again: imports may not keep the enabled state, and new rules
    # only get their Kibana ids now.
    current = fetch_rules(kibana)
    changed_since = False  # whether Kibana changed after it was read
    if plan.exceptions.attach:
        succeeded = exception_sync.attach_exception_lists(kibana, plan.exceptions, current) and succeeded
        changed_since = True
    candidates = plan.create + plan.update + plan.enable + plan.disable
    for enabled in (True, False):
        # An updated rule can also be listed under enable or disable.
        ids = list(dict.fromkeys(
            current[change.rule_id]["id"]
            for change in candidates
            if change.enabled is enabled
            and change.rule_id in current
            and current[change.rule_id]["enabled"] is not enabled
        ))
        if not ids:
            continue
        action = "Enabling" if enabled else "Disabling"
        print(f"{action} {len(ids)} rule(s) ...", end=" ", flush=True)
        outcome = set_enabled(kibana, ids, enabled)
        changed_since = True
        print(f"{outcome.succeeded} done, {outcome.failed} failed")
        if outcome.failed or outcome.errors:
            succeeded = False
            for error in outcome.errors:
                print(f"  {error}", file=sys.stderr)
    if rule_state is not None:
        rule_settings.record_push(rule_state, local, fetch_rules(kibana) if changed_since else current)
    if exceptions_done:
        exception_sync.record_pushed(kibana, plan.exceptions, exceptions_done)
    return succeeded


def push(config: Config, args: argparse.Namespace) -> int:
    sync_fleet = _fleet_enabled(config, args)
    create_missing = _create_missing(config, args)
    if not config.rule_dirs and not sync_fleet:
        config.require_rule_dirs()
    rules = (load_rules(config.rule_dirs, use_cache=args.use_cache,
                        cache_dir=config.workspace.rules_cache, progress=print) if config.rule_dirs else [])
    profile = selected_profile(config) if rules else None
    if not rules and not sync_fleet:
        print("No rules to push.")
        return 0
    local = payloads(rules)
    base = {}
    if profile:
        base = {payload["rule_id"]: copy.deepcopy(payload) for payload in local}
        apply_profile(local, profile.data)

    kibana = kibana_client(config) if rules else None
    target = kibana_target(config)
    if kibana is not None:
        print(f"Reading the rules in {target} ...")
    remote = fetch_rules(kibana) if kibana is not None else {}
    push_exceptions = bool(rules) and config.push_exceptions and args.exceptions
    exception_files: dict[tuple[str, str], exception_sync.LocalList] = {}
    if push_exceptions:
        exceptions_directory = _exceptions_directory(config, args)
        exception_files = exception_sync.load_local_lists(exceptions_directory)
    local = prepare_push_payloads(
        local, remote, preserve_exceptions=config.preserve_exceptions,
        file_attachments=exception_sync.attachment_map(exception_files),
    )
    if create_missing:
        # New rules take their state from the profile alone: rule files that
        # leave enabled out would otherwise count as enabled.
        assigned = profile_assigned_states(payloads(rules), profile.data if profile else None)
        for payload in local:
            if payload["rule_id"] not in remote:
                payload["enabled"] = assigned[payload["rule_id"]]
    plan = plan_push(local, remote, push_all=args.push_all, create_missing=create_missing, base=base)
    if push_exceptions:
        if exception_files:
            print(f"Reading the exception lists of {len(exception_files)} local file(s) in Kibana ...")
        created = {change.rule_id for change in plan.create}
        plan.exceptions = exception_sync.plan_exception_push(
            kibana, exception_files, exceptions_directory, remote,
            {payload["rule_id"]: payload for payload in local if payload["rule_id"] in created},
            state=exception_sync.state_for(config, exceptions_directory),
            recreate_missing=_recreate_exceptions(config, args),
        )
    if kibana is not None and _start_ml_jobs(config, args):
        enabled_ml_rules = ml_jobs.ml_rules(local)
        if enabled_ml_rules:
            plan.ml_client = ml_client(config)
            print(f"Reading the machine learning jobs of {len(enabled_ml_rules)} enabled rule(s) in {target} ...")
            plan.ml = ml_jobs.plan_ml_jobs(plan.ml_client, enabled_ml_rules,
                                           install_missing=_install_integrations(config, args))
    if sync_fleet:
        plan.fleet_profile = _fleet_profile(config, args)
        profile_data = fleet_sync.load_profile(plan.fleet_profile)
        plan.fleet_client = fleet_client(config)
        print(f"Reading Fleet policies in {target} ...")
        plan.fleet = fleet_sync.plan_push(plan.fleet_client, profile_data,
                                          install_missing=_install_integrations(config, args),
                                          destination=fleet_sync.source_of(config))
    print()
    interactive = is_interactive()
    paged = interactive and not args.force and not plan.is_empty
    generated_at = datetime.now(timezone.utc).isoformat()
    changelog = render_changelog(
        config, plan, push_all=args.push_all, generated_at=generated_at,
        verbose=paged or args.verbose, full_diff=paged or args.diff, color=interactive and supports_color(),
        create_missing=create_missing,
    )
    if paged:
        show_changelog(changelog)
    else:
        print(changelog)

    if plan.is_empty:
        if plan.exceptions.skipped:
            print(f"Nothing to push; {len(plan.exceptions.skipped)} exception change(s) were skipped (see above).")
        elif plan.ml is not None and plan.ml.problems:
            print(f"Nothing to push; {len(plan.ml.problems)} machine learning job(s) can't be started (see above).")
        elif plan.fleet is not None and plan.fleet.skipped:
            print(f"Nothing to push; {len(plan.fleet.skipped)} Fleet policy change(s) were skipped (see above).")
        elif plan.fleet is not None and plan.fleet.unlisted:
            print(f"Nothing to push; the profile's agent policies keep {len(plan.fleet.unlisted)} integration "
                  "policy(ies) the profile doesn't list (see above).")
        else:
            print("Kibana already matches; nothing to push.")
        return 0
    if args.dry_run or (not interactive and not args.force):
        print("Dry run: nothing was changed. Use an interactive terminal or --force to apply these changes.")
        return 0
    if not args.force and not confirm_push(changelog):
        print("Cancelled: nothing was changed.")
        return 0

    directory = resolve_cli_path(args.changelog_dir) if args.changelog_dir else config.workspace.changelogs
    full_changelog = render_changelog(config, plan, push_all=args.push_all, generated_at=generated_at,
                                      create_missing=create_missing)
    with open_changelog(directory, full_changelog) as log:
        print(f"Changelog written to: {log.name}")
        with redirect_stdout(Tee(sys.stdout, log)), redirect_stderr(Tee(sys.stderr, log)):
            print(f"Applying changes to {target} ...", flush=True)
            try:
                succeeded = apply_plan(kibana, plan, local, preserve_exceptions=config.preserve_exceptions,
                                       rule_state=exception_sync.state_path(config, "rules"))
            except (Exception, KeyboardInterrupt) as exc:
                print(f"\nPush stopped ({type(exc).__name__}): {exc}. Some changes may have been applied.",
                      file=sys.stderr)
                raise
            if not succeeded:
                print("\nPush finished with errors.", file=sys.stderr)
                return 1
            print("\nPush complete.")
    return 0


# ---------------------------------------------------------------------------
# pull
# ---------------------------------------------------------------------------
def _local_stack_metadata(rule: LocalRule) -> dict[str, Any]:
    """Read the validation floor lost by Kibana's API-format rule export."""
    try:
        with rule.path.open("rb") as stream:
            metadata = tomllib.load(stream).get("metadata", {})
    except (OSError, ValueError) as exc:
        raise ToolError(f"could not read local rule metadata for pull validation: {rule.path}: {exc}") from exc
    if not isinstance(metadata, dict):
        raise ToolError(f"{rule.path}: local rule metadata must be a table")
    # Do not inherit query_schema_validation=False: the exported query may have
    # changed, so it must go through validation before the existing fallback.
    return {key: metadata[key] for key in ("min_stack_version", "min_stack_comments") if key in metadata}


def convert_exported_rules(
    exported: list[dict[str, Any]], *, local_rules: dict[str, LocalRule] | None = None,
) -> tuple[list[Any], dict[str, str], list[str]]:
    """Turn exported Kibana rules into TOML rules.

    Matching local rules supply their minimum Stack metadata, which Kibana
    exports omit. Rules that fail query validation are converted with that validation
    turned off. Returns the rules, a warning per such rule, and messages for
    rules that could not be converted at all.
    """
    import marshmallow
    from detection_rules.rule import TIME_NOW, TOMLRule, TOMLRuleContents

    converted: list[Any] = []
    warnings: dict[str, str] = {}
    skipped: list[str] = []
    local_rules = local_rules or {}
    for raw in exported:
        resource = dict(raw)
        rule_id = str(resource.get("rule_id", "<missing rule_id>"))
        rule_name = str(resource.get("name", "<unnamed rule>"))
        # Kibana maintains these; local versions are derived by detection-rules.
        resource.pop("revision", None)
        resource.pop("version", None)
        resource["author"] = resource.get("author") or [resource.get("created_by") or "Kibana"]
        if isinstance(resource["author"], str):
            resource["author"] = [resource["author"]]
        resource.setdefault("related_integrations", [])
        metadata = {
            "creation_date": TIME_NOW,
            "updated_date": TIME_NOW,
            "maturity": "development",
            "integration": [item["package"] for item in resource["related_integrations"]],
        }
        if rule_id in local_rules:
            metadata.update(_local_stack_metadata(local_rules[rule_id]))
        try:
            contents = TOMLRuleContents.from_dict(
                {"metadata": metadata, "rule": resource, "transforms": None},
                unknown=marshmallow.EXCLUDE,
            )
        except Exception as exc:
            try:
                contents = TOMLRuleContents.from_dict(
                    {"metadata": {**metadata, "query_schema_validation": False}, "rule": resource, "transforms": None},
                    unknown=marshmallow.EXCLUDE,
                )
            except Exception as fallback_exc:
                skipped.append(f"[{rule_id}] {rule_name}: could not be converted: {schema_error(fallback_exc)}")
                continue
            warnings[rule_id] = f"Query-schema validation was bypassed during pull:\n{schema_error(exc)}"
        converted.append(TOMLRule(contents=contents))
    return converted, warnings, skipped


def _select_new_rules(rules: list[Any], assume_yes: bool) -> list[Any]:
    if not rules:
        return []
    if assume_yes:
        return rules
    if not sys.stdin.isatty():
        print("No rules added: interactive input is unavailable; use --yes to add all new rules.")
        return []
    while True:
        answer = input(
            "\nAdd new rules locally? Enter comma-separated numbers, 'all', or press Enter to skip: "
        ).strip()
        if not answer:
            return []
        if answer.lower() == "all":
            return rules
        try:
            selected = {int(value.strip()) for value in answer.split(",")}
        except ValueError:
            print("Invalid selection. Use numbers separated by commas, or 'all'.")
            continue
        if not selected or min(selected) < 1 or max(selected) > len(rules):
            print(f"Invalid selection. Choose numbers from 1 through {len(rules)}.")
            continue
        return [rule for index, rule in enumerate(rules, start=1) if index in selected]


def pull_directory(directory: str | None, config: Config) -> Path:
    """Where new rules are written."""
    if directory:
        return resolve_cli_path(directory)
    if config.pull_directory:
        return config.pull_directory
    if len(config.rule_dirs) == 1:
        return config.rule_dirs[0] / "pulled"
    raise ToolError("several rule directories are configured; set pull_directory in the config or pass --directory")


def _rule_path(rule: Any, directory: Path) -> Path:
    from detection_rules.utils import rulename_to_filename

    threat = rule.contents.to_api_format().get("threat") or []
    tactic = threat[0].get("tactic", {}).get("name") if threat else None
    return directory / rulename_to_filename(rule.name, tactic_name=tactic)


WARNING_STEPS = (
    "Resolution requirements:",
    "1. Verify the query fields against the target Kibana data mappings.",
    "2. Add or correct the rule integration metadata when applicable.",
    "3. Remove query_schema_validation = false from the TOML metadata.",
    "4. Run `validate.py rules` and resolve all failures.",
    "5. Remove this .warnings file after validation passes.",
)


def pull(config: Config, args: argparse.Namespace) -> int:
    if not config.rule_dirs and config.sync_fleet:
        raise ToolError("no rule directories configured, so there is nothing to pull. " + FLEET_PROFILE_HINT)
    local_rules = load_rules(config.require_rule_dirs(), use_cache=args.use_cache,
                       cache_dir=config.workspace.rules_cache, progress=print)
    local_by_id = {rule.id: rule for rule in local_rules}

    kibana = kibana_client(config)
    print(f"Pulling custom rules from {kibana_target(config)} ...")
    remote_rules, warnings, skipped = convert_exported_rules(export_custom_rules(kibana), local_rules=local_by_id)
    remote_by_id = {rule.id: rule for rule in remote_rules}
    if len(remote_by_id) != len(remote_rules):
        raise ToolError("Kibana returned duplicate rule_id values")

    if warnings or skipped:
        print(f"\nWarnings: {len(warnings) + len(skipped)} pulled rule(s) need attention:")
        for message in skipped:
            print(f"  {message}")
        for rule in remote_rules:
            if rule.id in warnings:
                print(f"  [{rule.id}] {rule.name}\n    {warnings[rule.id]}")

    def by_name(rule: Any) -> str:
        return rule.name.lower()

    new_rules = sorted((rule for rule in remote_rules if rule.id not in local_by_id), key=by_name)
    changed: list[tuple[Any, list[str]]] = []
    unchanged = 0
    for rule in sorted((rule for rule in remote_rules if rule.id in local_by_id), key=by_name):
        fields = changed_fields(local_by_id[rule.id].payload, rule.contents.to_api_format())
        if fields:
            changed.append((rule, fields))
        else:
            unchanged += 1
    local_only = sorted((rule for rule in local_rules if rule.id not in remote_by_id), key=by_name)

    print(
        f"\nComparison: {len(new_rules)} new, {len(changed)} changed, "
        f"{unchanged} unchanged, {len(local_only)} local-only"
    )
    if new_rules:
        print("\nNew in Kibana:")
        for index, rule in enumerate(new_rules, start=1):
            print(f"  {index}. [{rule.id}] {rule.name}")
    if changed:
        print("\nChanged in Kibana (local files are not overwritten):")
        for rule, fields in changed:
            print(f"  [{rule.id}] {rule.name}  ({', '.join(fields)})")
    if local_only:
        print(f"\nLocal only: {len(local_only)} rule(s) are not custom rules in Kibana")

    selected = _select_new_rules(new_rules, args.yes)
    status = _save_new_rules(selected, warnings, args.directory, config) if selected else 0
    every_rule = fetch_rules(kibana)  # custom and prebuilt
    _pull_rule_settings(config, local_rules, every_rule)
    if config.pull_exceptions and args.exceptions:
        status = max(status, _pull_exceptions(kibana, config, args, every_rule))
    if config.sync_fleet:
        print("\n" + FLEET_PROFILE_HINT)
    return status


def _save_new_rules(selected: list[Any], warnings: dict[str, str], directory: str | None, config: Config) -> int:
    output_dir = pull_directory(directory, config)
    output_dir.mkdir(parents=True, exist_ok=True)
    saved = 0
    for rule in selected:
        target = _rule_path(rule, output_dir)
        warning = warnings.get(str(rule.id))
        warning_target = target.with_suffix(".warnings")
        existing = [path for path in (target, warning_target if warning else None) if path and path.exists()]
        if existing:
            print(f"ERROR: refusing to overwrite existing file: {existing[0]}", file=sys.stderr)
            continue
        rule.path = target
        rule.save_toml()
        if warning:
            warning_target.write_text(
                "\n".join([
                    f"Rule: {rule.name}", f"Rule ID: {rule.id}", "",
                    "Warnings to resolve:", warning, "", *WARNING_STEPS, "",
                ]),
                encoding="utf-8",
            )
        saved += 1
        print(f"Added [{rule.id}] {rule.name} -> {target}")
        if warning:
            print(f"  Warnings -> {warning_target}")

    print(f"\n{saved} rule(s) added locally")
    return 0 if saved == len(selected) else 1


def _pull_rule_settings(config: Config, local_rules: list[LocalRule], remote: dict[str, dict[str, Any]]) -> None:
    """Report the settings analysts changed on prebuilt rules in Kibana. Only build_profile.py writes the profile."""
    profile = load_profile(config.profile) if config.profile is not None and config.profile.is_file() else None
    local = payloads(local_rules)
    if profile is not None:
        apply_profile(local, profile.data)
    revisions = rule_settings.RuleState.load(exception_sync.state_path(config, "rules")).revisions
    found = rule_settings.customized_settings(local, remote, revisions=revisions)
    if found.is_empty:
        return
    print("\nRule settings changed in Kibana (rule file and profile value -> Kibana's):")
    for setting in found.settings + found.cleared:
        lines = describe_change(setting.field, setting.local, setting.kibana)
        print(f"  [{setting.rule_id}] {setting.rule_name}: {setting.field}  {lines[0]}")
        for line in lines[1:]:
            print(f"      {line}")
    for setting in found.cleared:
        print(f"  Not kept: {setting.rule_name}: {setting.field} was removed in Kibana, which a profile "
              "can't express; push sets it again")
    if found.unnamed:
        print(f"  Not kept: this Kibana doesn't say which fields of {len(found.unnamed)} customized rule(s) "
              f"changed ({', '.join(found.unnamed[:3])}{' ...' if len(found.unnamed) > 3 else ''})")
    if not found.settings:
        return
    update = "build_profile.py --update" if profile is not None else "build_profile.py"
    print(f"  Push reverts these unless the profile keeps them: {update} adds them as per-rule overrides, "
          "or add these to its rules: yourself:")
    print("    " + rule_settings.overrides_yaml(found.settings).replace("\n", "\n    ").rstrip())


def _pull_exceptions(kibana: Any, config: Config, args: argparse.Namespace,
                     every_rule: dict[str, dict[str, Any]]) -> int:
    """Bring the local exception files up to date with Kibana (any rule, custom or prebuilt)."""
    directory = _exceptions_directory(config, args)
    print(f"\nPulling exception lists attached to rules in {kibana_target(config)} ...")
    result = exception_sync.pull_exception_lists(kibana, every_rule, directory,
                                                 exception_sync.state_for(config, directory))
    print("\n".join(exception_sync.describe(result, directory, recreate=config.recreate_exceptions)))
    return 0


def upstream_command(args: argparse.Namespace) -> int:
    """update [--publish] and publish: refresh and/or publish Elastic detection rules."""
    config = load_config(args.config, validate_rule_dirs=False, workspace=workspace_for(args))
    publishing = args.command == "publish" or args.publish
    try:
        if publishing:
            upstream.check_publish_repository(config.upstream)
        if args.command == "update":
            upstream.pull(config.upstream)
        if publishing:
            upstream.publish(config.upstream, branch=args.branch,
                             no_push=args.no_push, dry_run=args.dry_run)
    except OSError as exc:
        raise ToolError(str(exc)) from None
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if args.command in ("update", "publish"):
        return upstream_command(args)
    config = load(args, elastic=False)
    if getattr(config, "rule_dirs", ()) or not getattr(config, "sync_fleet", False):
        config = load(args)
    if args.command == "push":
        return push(config, args)
    return pull(config, args)


if __name__ == "__main__":
    run(main)
