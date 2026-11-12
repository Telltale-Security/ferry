#!/usr/bin/env python3
"""Sync detection rules with Kibana and update upstream rule sources in Git.

pull  compares Kibana's custom rules with the local rules and adds new ones locally.
push  sends rules to their destinations. There is no default: name a target.
        push elastic    shows what it takes to make Kibana match the local rules and
                        profile, and asks before applying it (--force for unattended
                        runs). Never deletes rules.
        push suricata   publishes the downloaded ET Open rules to a review branch in
                        your rules repository.
        push all        both.

pull and push elastic also sync the exception lists attached to rules with local
files (sync_exceptions in the config).

update   refreshes upstream rules. There is no default: name a target.
           update suricata   downloads ET Open.
           update elastic    fetches the newest Elastic rules and pins them in upstream.lock.
           update all        both.
         --publish also commits and pushes the refreshed rules to a new branch in
         a separate rules repository. Each config's Elastic version has its own
         checkout and pin; the other commands fetch the pinned commit when needed.
publish  publishes the already-downloaded upstream rules for review.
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
from detection_tooling.cli import add_common_arguments, load, resolve_cli_path, run, selected_profile
from detection_tooling.config import Config, load_config
from detection_tooling.diff import describe_change
from detection_tooling import exceptions as exception_sync
from detection_tooling import upstream
from detection_tooling.elastic import (
    export_custom_rules,
    fetch_rules,
    import_rules,
    kibana_client,
    kibana_target,
    set_enabled,
)
from detection_tooling.profiles import ProfileError, apply_profile, is_enabled
from detection_tooling.review import (
    CYAN, DEFAULT_CHANGELOG_DIR, DIM, GREEN, RED, YELLOW,
    Tee, is_interactive, open_changelog, paint, show_changelog, supports_color,
)
from detection_tooling.rules import LocalRule, changed_fields, differences, load_rules, payloads, schema_error

LIST_LIMIT = 20
SECTION_COLORS = {"Create": GREEN, "Update": YELLOW, "Enable": GREEN, "Disable": RED}

# What update and push work on. Neither command has a default.
TARGETS = upstream.TARGETS
TARGET_GUIDES = {
    "update": """\
sync.py update needs to know what to update. There is no default, so nothing was changed.

  python sync.py update suricata   download the Suricata ET Open rules
  python sync.py update elastic    fetch the newest Elastic rules for the config's version and pin them
  python sync.py update all        both

Run `python sync.py update --help` for the other options.
""",
    "push": """\
sync.py push needs to know what to push. There is no default, so nothing was changed.

  python sync.py push suricata   publish the Suricata rules to a review branch in your rules repository
  python sync.py push elastic    push the Elastic rules to Kibana
  python sync.py push all        both

Run `python sync.py push --help` for the other options.
""",
}
# Options that only configure the Kibana push, by argparse destination.
KIBANA_PUSH_OPTIONS = {
    "push_all": "--all", "force": "--force", "verbose": "--verbose", "diff": "--diff",
    "changelog_dir": "--changelog-dir", "exceptions": "--no-exceptions",
    "exceptions_directory": "--exceptions-directory", "profile": "--profile",
    "rule_dirs": "--rules-dir", "use_cache": "--no-cache",
}


class CommandParser(argparse.ArgumentParser):
    """Lists the targets, rather than argparse's terse error, when one is missing or unknown."""

    guide = ""

    def error(self, message: str):
        if self.guide and message.startswith("the following arguments are required"):
            self.exit(2, self.guide)
        if self.guide and "invalid choice" in message:
            self.exit(2, f"{self.prog}: error: {message}\n\n{self.guide}")
        super().error(message)


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = parser.add_subparsers(dest="command", required=True, parser_class=CommandParser)

    pull_parser = commands.add_parser("pull", help="add Kibana's new custom rules to the local rules")
    add_common_arguments(pull_parser, profile=False)
    pull_parser.add_argument(
        "--directory",
        help="where new rules are written (default: the config's pull_directory, "
        "or <rules-dir>/pulled with a single rule directory)",
    )
    pull_parser.add_argument("--yes", action="store_true", help="add every new rule without asking")
    _add_exception_arguments(pull_parser, "pull")

    push_parser = commands.add_parser(
        "push", help="push Elastic rules to Kibana and publish Suricata rules to your rules repository",
    )
    push_parser.guide = TARGET_GUIDES["push"]
    push_parser.add_argument(
        "target", choices=TARGETS, metavar="{suricata,elastic,all}",
        help="suricata: publish the downloaded ET Open rules to a review branch in your rules repository; "
        "elastic: review and apply the changes that make Kibana match the local rules; all: both",
    )
    add_common_arguments(push_parser)
    push_parser.add_argument(
        "--all", dest="push_all", action="store_true",
        help="push every local rule; rules the profile disables are pushed disabled "
        "(default: only push the rules the profile enables)",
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
    push_parser.add_argument(
        "--branch", help="suricata, all: new branch name for the published rules "
        "(default: upstream.publish.branch or update-YYYY-MM-DD)",
    )
    push_parser.add_argument(
        "--no-push", action="store_true",
        help="suricata, all: commit the Suricata rules and retain a local checkout without pushing",
    )
    for name, description in (("update", "refresh ET Open and the Elastic rules"),
                              ("publish", "commit and push upstream rules to a review branch")):
        command = commands.add_parser(name, help=description)
        if name == "update":
            command.guide = TARGET_GUIDES["update"]
            command.add_argument(
                "target", choices=TARGETS, metavar="{suricata,elastic,all}",
                help="suricata: download the ET Open rules; elastic: fetch the newest Elastic rules for the "
                     "config's version and pin them in upstream.lock; all: both",
            )
        command.add_argument("--config", help="environment config file (default: config.yml next to the scripts)")
        if name == "update":
            command.add_argument(
                "--publish", action="store_true",
                help="also commit and push a review branch with the sources this run updated",
            )
        command.add_argument("--branch", help="new branch name (default: upstream.publish.branch or update-YYYY-MM-DD)")
        mode = command.add_mutually_exclusive_group()
        mode.add_argument("--no-push", action="store_true", help="commit and retain a local checkout without pushing")
        mode.add_argument("--dry-run", action="store_true", help="compare with the destination without committing or pushing")
    args = parser.parse_args(argv)
    if args.command == "update" and not args.publish and (args.branch or args.no_push or args.dry_run):
        parser.error("--branch, --no-push and --dry-run on update require --publish")
    if args.command == "push":
        _check_push_options(push_parser, args)
    return args


def _check_push_options(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Reject options that have no effect on the chosen target instead of ignoring them."""
    if args.dry_run and args.no_push:
        parser.error("--dry-run and --no-push cannot be combined")
    if args.target == "suricata":
        defaults = vars(parser.parse_args(["all"]))
        given = [flag for dest, flag in KIBANA_PUSH_OPTIONS.items() if getattr(args, dest) != defaults[dest]]
        if given:
            parser.error(f"{', '.join(given)}: only valid with the elastic or all target "
                         "(they configure the Kibana push; suricata publishes to your rules repository)")
    given = [flag for flag, value in (("--branch", args.branch), ("--no-push", args.no_push)) if value]
    if args.target == "elastic" and given:
        parser.error(f"{', '.join(given)}: only valid with the suricata or all target "
                     "(they configure publishing the Suricata rules)")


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


def _exceptions_directory(config: Config, args: argparse.Namespace) -> Path:
    if args.exceptions_directory:
        return resolve_cli_path(args.exceptions_directory)
    return config.exceptions_directory or exception_sync.default_directory(config)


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

    @property
    def is_empty(self) -> bool:
        return not (self.create or self.update or self.enable or self.disable) and self.exceptions.is_empty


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


def plan_push(
    local: list[dict[str, Any]],
    remote: dict[str, dict[str, Any]],
    *,
    push_all: bool,
    base: dict[str, dict[str, Any]] | None = None,
) -> PushPlan:
    """Work out what push changes, given prepared import payloads and Kibana's rules.

    ``base`` maps rule_id to the rule before the profile was applied; it is
    used to point out which differences come from profile overrides.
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
            (plan.create if in_scope else plan.not_pushed).append(Change(rule_id, name, enabled))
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
    color: bool = False,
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
                     "rules the profile disables that are not in Kibana (--all creates them disabled)"))
    if plan.unmanaged:
        rows.append(("Untouched", len(plan.unmanaged), "Kibana rules that are not in the rule directories"))
    exception_plan = plan.exceptions
    if not exception_plan.is_empty or exception_plan.skipped:
        rows.append((
            "Exceptions", len(exception_plan.changes) + len(exception_plan.attach),
            exception_sync.summary(exception_plan),
        ))

    scope = "every local rule" if push_all else "the rules the profile enables (--all pushes every rule)"
    print(f"Pushing {scope}")
    if not has_profile:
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
    if verbose:
        _print_section("Not pushed", plan.not_pushed, verbose, lambda change: "", color)
        _print_section("Untouched", plan.unmanaged, verbose, lambda change: f"  ({state(change.enabled)})", color)


def render_changelog(
    config: Config, plan: PushPlan, *, push_all: bool, generated_at: str,
    verbose: bool = True, full_diff: bool = True, color: bool = False,
) -> str:
    output = io.StringIO()
    with redirect_stdout(output):
        print(paint("Push changelog", CYAN, color))
        print(f"Generated: {generated_at}")
        print(f"Target: {kibana_target(config)}")
        print(f"Config: {config.path or '(environment / command line)'}")
        print(f"Profile: {config.profile or '(none)'}")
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
            verbose=verbose, full_diff=full_diff, color=color,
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
) -> bool:
    """Change exception lists, import new and changed rules, attach exception
    lists to rules, then set enabled states. Returns success."""
    by_id = {payload["rule_id"]: payload for payload in local}
    succeeded = True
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
        result = import_rules(kibana, to_import)
        print(f"Imported {len(result.imported)} rule(s)")
        if result.errors:
            succeeded = False
            print(f"{len(result.errors)} rule(s) failed to import:", file=sys.stderr)
            for error in result.errors:
                print(f"  {error}", file=sys.stderr)

    # Read Kibana again: imports may not keep the enabled state, and new rules
    # only get their Kibana ids now.
    current = fetch_rules(kibana)
    if plan.exceptions.attach:
        succeeded = exception_sync.attach_exception_lists(kibana, plan.exceptions, current) and succeeded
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
        print(f"{outcome.succeeded} done, {outcome.failed} failed")
        if outcome.failed or outcome.errors:
            succeeded = False
            for error in outcome.errors:
                print(f"  {error}", file=sys.stderr)
    if exceptions_done:
        exception_sync.record_pushed(kibana, plan.exceptions, exceptions_done)
    return succeeded


def push(config: Config, args: argparse.Namespace) -> int:
    profile = selected_profile(config)
    rules = load_rules(config.require_rule_dirs(), use_cache=args.use_cache)
    if not rules:
        print("No rules to push.")
        return 0
    local = payloads(rules)
    base = {}
    if profile:
        base = {payload["rule_id"]: copy.deepcopy(payload) for payload in local}
        apply_profile(local, profile.data)

    kibana = kibana_client(config)
    target = kibana_target(config)
    print(f"Reading the rules in {target} ...")
    remote = fetch_rules(kibana)
    push_exceptions = config.push_exceptions and args.exceptions
    exception_files: dict[tuple[str, str], exception_sync.LocalList] = {}
    if push_exceptions:
        exceptions_directory = _exceptions_directory(config, args)
        exception_files = exception_sync.load_local_lists(exceptions_directory)
    local = prepare_push_payloads(
        local, remote, preserve_exceptions=config.preserve_exceptions,
        file_attachments=exception_sync.attachment_map(exception_files),
    )
    plan = plan_push(local, remote, push_all=args.push_all, base=base)
    if push_exceptions:
        if exception_files:
            print(f"Reading the exception lists of {len(exception_files)} local file(s) in Kibana ...")
        created = {change.rule_id for change in plan.create}
        plan.exceptions = exception_sync.plan_exception_push(
            kibana, exception_files, exceptions_directory, remote,
            {payload["rule_id"]: payload for payload in local if payload["rule_id"] in created},
        )
    print()
    interactive = is_interactive()
    paged = interactive and not args.force and not plan.is_empty
    generated_at = datetime.now(timezone.utc).isoformat()
    changelog = render_changelog(
        config, plan, push_all=args.push_all, generated_at=generated_at,
        verbose=paged or args.verbose, full_diff=paged or args.diff, color=interactive and supports_color(),
    )
    if paged:
        show_changelog(changelog)
    else:
        print(changelog)

    if plan.is_empty:
        if plan.exceptions.skipped:
            print(f"Nothing to push; {len(plan.exceptions.skipped)} exception change(s) were skipped (see above).")
        else:
            print("Kibana already matches; nothing to push.")
        return 0
    if args.dry_run or (not interactive and not args.force):
        print("Dry run: nothing was changed. Use an interactive terminal or --force to apply these changes.")
        return 0
    if not args.force and not confirm_push(changelog):
        print("Cancelled: nothing was changed.")
        return 0

    directory = resolve_cli_path(args.changelog_dir) if args.changelog_dir else DEFAULT_CHANGELOG_DIR
    full_changelog = render_changelog(config, plan, push_all=args.push_all, generated_at=generated_at)
    with open_changelog(directory, full_changelog) as log:
        print(f"Changelog written to: {log.name}")
        with redirect_stdout(Tee(sys.stdout, log)), redirect_stderr(Tee(sys.stderr, log)):
            print(f"Applying changes to {target} ...", flush=True)
            try:
                succeeded = apply_plan(kibana, plan, local, preserve_exceptions=config.preserve_exceptions)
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
    local_rules = load_rules(config.require_rule_dirs(), use_cache=args.use_cache)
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
    if config.pull_exceptions and args.exceptions:
        status = max(status, _pull_exceptions(kibana, config, args))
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


def _pull_exceptions(kibana: Any, config: Config, args: argparse.Namespace) -> int:
    """Bring the local exception files up to date with Kibana (any rule, custom or prebuilt)."""
    directory = _exceptions_directory(config, args)
    print(f"\nPulling exception lists attached to rules in {kibana_target(config)} ...")
    result = exception_sync.pull_exception_lists(kibana, fetch_rules(kibana), directory)
    print("\n".join(exception_sync.describe(result, directory)))
    return 0


def upstream_command(args: argparse.Namespace) -> int:
    """update <target> [--publish] and publish: refresh and/or publish upstream rule sources."""
    config = load_config(args.config, validate_rule_dirs=False)
    # publish has no target and covers every enabled source; --publish follows update's target.
    sources = upstream.resolve_sources(config.upstream, getattr(args, "target", None))
    publishing = args.command == "publish" or args.publish
    try:
        if publishing:
            upstream.check_publish_repository(config.upstream)
        if args.command == "update":
            upstream.pull(config.upstream, sources)
        if publishing:
            upstream.publish(config.upstream, sources=sources, branch=args.branch,
                             no_push=args.no_push, dry_run=args.dry_run)
    except OSError as exc:
        raise ToolError(str(exc)) from None
    return 0


def publish_suricata(args: argparse.Namespace, *, named: bool) -> int:
    """push suricata: publish only the downloaded ET Open rules to a review branch.

    With ``all`` (``named`` false) a disabled Suricata is skipped, as in ``update all``;
    naming it explicitly while it is disabled is an error.
    """
    config = load_config(args.config, validate_rule_dirs=False)
    if not named and not config.upstream.suricata_enabled:
        print("Suricata updates are disabled; skipping the Suricata publication.")
        return 0
    sources = upstream.resolve_sources(config.upstream, "suricata")
    try:
        upstream.check_publish_repository(config.upstream)
        upstream.publish(config.upstream, sources=sources, branch=args.branch,
                         no_push=args.no_push, dry_run=args.dry_run)
    except OSError as exc:
        raise ToolError(str(exc)) from None
    return 0


def push_command(args: argparse.Namespace) -> int:
    """push <target>. With all, each part runs even if the other fails; the exit code covers both."""
    parts = []
    if args.target in ("elastic", "all"):
        parts.append(("Elastic rules -> Kibana", lambda: push(load(args), args)))
    if args.target in ("suricata", "all"):
        parts.append(("Suricata rules -> rules repository",
                      lambda: publish_suricata(args, named=args.target == "suricata")))
    if len(parts) == 1:
        return parts[0][1]()
    status = 0
    for label, action in parts:
        print(f"\n=== {label} ===")
        try:
            status = max(status, action())
        except (ToolError, ProfileError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            status = max(status, 1)
    if status:
        print("\nPart of the push did not complete; see the messages above.", file=sys.stderr)
    return status


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if args.command in ("update", "publish"):
        return upstream_command(args)
    if args.command == "push":
        return push_command(args)
    return pull(load(args), args)


if __name__ == "__main__":
    run(main)
