#!/usr/bin/env python3
"""Sync rules between the local rule directories and Kibana.

pull  compares Kibana's custom rules with the local rules and adds new ones locally.
push  shows what it takes to make Kibana match the local rules and profile, and
      asks before applying it. Use --force for unattended runs. Push never deletes rules.
"""

from __future__ import annotations

import argparse
import copy
import io
import sys
from collections.abc import Sequence
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from detection_tooling import ToolError
from detection_tooling.cli import add_common_arguments, load, resolve_cli_path, run, selected_profile
from detection_tooling.config import Config
from detection_tooling.diff import describe_change
from detection_tooling.elastic import (
    export_custom_rules,
    fetch_rules,
    import_rules,
    kibana_client,
    kibana_target,
    set_enabled,
)
from detection_tooling.profiles import apply_profile, is_enabled
from detection_tooling.review import (
    CYAN, DEFAULT_CHANGELOG_DIR, DIM, GREEN, RED, YELLOW,
    Tee, is_interactive, open_changelog, paint, show_changelog, supports_color,
)
from detection_tooling.rules import changed_fields, differences, load_rules, payloads, schema_error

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

    push_parser = commands.add_parser(
        "push", help="review and apply the changes that make Kibana match the local rules",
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
    return parser.parse_args(argv)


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

    @property
    def is_empty(self) -> bool:
        return not (self.create or self.update or self.enable or self.disable)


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
) -> list[dict[str, Any]]:
    """Keep existing exception attachments in the payloads used to plan and import.

    A missing exceptions_list in an imported rule removes its attachments.
    New rules use their local references; existing rules keep Kibana's exact
    references unless preservation is explicitly disabled. Inputs are unchanged.
    """
    prepared = []
    for payload in local:
        rule = payload.copy()
        existing = remote.get(rule["rule_id"])
        if preserve_exceptions and existing is not None:
            rule["exceptions_list"] = copy.deepcopy(existing.get("exceptions_list") or [])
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
    """Import new and changed rules, then set enabled states. Returns success."""
    by_id = {payload["rule_id"]: payload for payload in local}
    succeeded = True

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
    local = prepare_push_payloads(local, remote, preserve_exceptions=config.preserve_exceptions)
    plan = plan_push(local, remote, push_all=args.push_all, base=base)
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
def convert_exported_rules(exported: list[dict[str, Any]]) -> tuple[list[Any], dict[str, str], list[str]]:
    """Turn exported Kibana rules into TOML rules.

    Rules that fail query validation are converted with that validation
    turned off. Returns the rules, a warning per such rule, and messages for
    rules that could not be converted at all.
    """
    import marshmallow
    from detection_rules.rule import TIME_NOW, TOMLRule, TOMLRuleContents

    converted: list[Any] = []
    warnings: dict[str, str] = {}
    skipped: list[str] = []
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
        try:
            contents = TOMLRuleContents.from_rule_resource(rule=resource, maturity="development")
        except Exception as exc:
            metadata = {
                "creation_date": TIME_NOW,
                "updated_date": TIME_NOW,
                "maturity": "development",
                "integration": [item["package"] for item in resource["related_integrations"]],
                "query_schema_validation": False,
            }
            try:
                contents = TOMLRuleContents.from_dict(
                    {"metadata": metadata, "rule": resource, "transforms": None},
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
    remote_rules, warnings, skipped = convert_exported_rules(export_custom_rules(kibana))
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
    if not selected:
        return 0

    output_dir = pull_directory(args.directory, config)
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


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    config = load(args)
    if args.command == "pull":
        return pull(config, args)
    return push(config, args)


if __name__ == "__main__":
    run(main)
