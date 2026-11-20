"""Build profiles from Kibana: which detection rules are enabled, and Fleet's policies.

Without output options, the rule profile goes to the config's profile and,
with sync_fleet: true, the Fleet profile to the config's Fleet profile path.
An existing file is only replaced with --overwrite. --base and --fleet-base
refresh a profile, keeping what was edited in it. --merge combines existing
rule profiles into one file without reading Kibana.
"""

from __future__ import annotations

import argparse
import copy
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from detection_tooling import ToolError
from detection_tooling import fleet as fleet_sync
from detection_tooling.cli import add_common_arguments, load, read_connection, resolve_cli_path, run
from detection_tooling.build import build_profile_from_states
from detection_tooling.client import fetch_rules, kibana_client
from detection_tooling.config import Config
from detection_tooling.elastic import kibana_target
from detection_tooling.fleet_client import fleet_client
from detection_tooling.grouping import describe_where
from detection_tooling.profile_merge import Choices, merge_profiles
from detection_tooling.profiles import PROFILE_HEADER, apply_profile, load_profile, profile_enabled_states, write_profile
from detection_tooling import rule_settings
from detection_tooling.rules import load_rules, payloads

HEADER = (
    "# Generated from Kibana detection rule enablement.\n"
    "# Per-rule enabled overrides take precedence over match entries.\n"
)


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    rules = parser.add_argument_group("rule profile")
    rules.add_argument(
        "--output", metavar="PATH",
        help="rule profile to write; required for --merge (otherwise defaults to the config's profile)",
    )
    rules.add_argument(
        "--merge", nargs="+", metavar="PROFILE",
        help="combine at least two rule profiles; requires --output and prompts on conflicts",
    )
    rules.add_argument(
        "--base", metavar="PATH", help="existing rule profile whose match entries, defaults and tuning are kept",
    )
    rules.add_argument(
        "--name", help="profile name (default: the base profile's name or the output file name)",
    )
    rules.add_argument(
        "--no-group", action="store_true",
        help="keep an explicit enabled/disabled override for every captured rule",
    )
    rules.add_argument(
        "--keep-missing", action="store_true",
        help="let local rules that are absent from Kibana keep the state their rule file and the base "
             "profile give them, usually enabled (default: disable them, as Kibana does not run them)",
    )
    fleet = parser.add_argument_group("Fleet profile")
    fleet.add_argument(
        "--fleet-output", metavar="PATH",
        help="Fleet profile to write (default with sync_fleet: true: the config's fleet_profile, "
             "else fleet-profiles/<Kibana host>/<space>.yml)",
    )
    fleet.add_argument(
        "--fleet-base", metavar="PATH",
        help="existing Fleet profile, built from the same Kibana and space, whose local edits are kept; "
             "Fleet's current policies fill in the rest",
    )
    add_common_arguments(parser, profile=False)
    parser.add_argument(
        "--overwrite", action="store_true",
        help="replace existing output files; refreshing a profile in place with --base or --fleet-base needs it too",
    )
    args = parser.parse_args(argv)
    if args.merge:
        if len(args.merge) < 2 or not args.output:
            parser.error("--merge needs at least two profiles and --output PATH")
        if args.base or args.fleet_output or args.fleet_base or args.no_group or args.keep_missing:
            parser.error("--merge cannot be used with --base, --fleet-output, --fleet-base, --no-group or --keep-missing")
    return args


def _outputs(args: argparse.Namespace, config: Config) -> tuple[Path | None, Path | None]:
    """Which profiles to build, and where: the options given, else the config's paths."""
    rule_options = args.output is not None or args.base is not None
    fleet_options = args.fleet_output is not None or args.fleet_base is not None
    implicit = not rule_options and not fleet_options
    rules_output = fleet_output = None
    if rule_options or (implicit and config.profile is not None):
        rules_output = resolve_cli_path(args.output) if args.output else config.profile
        if rules_output is None:
            raise ToolError("no rule profile to write: pass --output or set profile in the config")
    if fleet_options or (implicit and config.sync_fleet):
        fleet_output = resolve_cli_path(args.fleet_output) if args.fleet_output else fleet_sync.default_profile(config)
    if rules_output is None and fleet_output is None:
        raise ToolError(
            "nothing to build: pass --output for a rule profile or --fleet-output for a Fleet profile, "
            "or set profile or sync_fleet: true in the config"
        )
    if rules_output is not None and rules_output == fleet_output:
        raise ToolError(f"the rule profile and the Fleet profile need separate files, not both {rules_output}")
    return rules_output, fleet_output


def _check_output(path: Path, label: str, base_option: str | None, overwrite: bool) -> None:
    if path.is_dir():
        raise ToolError(f"{label} output is a directory: {path}")
    if path.exists() and not overwrite:
        hint = "use --overwrite to replace it"
        if base_option:
            hint = f"use --overwrite to build a new one, or {base_option} {path} --overwrite to refresh it"
        raise ToolError(f"{label} already exists: {path}; {hint}")


def _merge_rules(args: argparse.Namespace) -> int:
    output = resolve_cli_path(args.output)
    _check_output(output, "rule profile", None, args.overwrite)
    profiles = [load_profile(resolve_cli_path(path)) for path in args.merge]
    local_rules = []
    if any(profile.data.get("match") for profile in profiles):
        config = load(args, elastic=False)
        if not config.rule_dirs:
            raise ToolError("merging profiles with match entries needs rule directories; pass --rules-dir "
                            "or set rule_dirs in the config")
        config = load(args)
        local_rules = load_rules(config.rule_dirs, use_cache=args.use_cache,
                                 cache_dir=config.workspace.rules_cache, progress=print)
        if not local_rules:
            raise ToolError("no local rule definitions were found for the profiles' match entries")
        local_ids = {rule.id for rule in local_rules}
        outside_catalog = {rule_id for profile in profiles for rule_id in (profile.data.get("rules") or {})} - local_ids
        print(f"Evaluating match entries for {len(local_rules)} local rule(s).")
        if outside_catalog:
            print(f"Keeping defaults and per-rule assignments for {len(outside_catalog)} rule ID(s) "
                  "outside the local rule directories.")

    enable_remaining = False

    def resolve(scope: str, field: str, choices: Choices) -> int:
        nonlocal enable_remaining
        preferred = next((index for index, (value, _) in enumerate(choices) if value is True), None)
        if field != "enabled":
            preferred = None
        if enable_remaining and preferred is not None:
            return preferred
        print(f"\nConflict for {scope}, field {field!r}")
        options = {}
        for index, (value, paths) in enumerate(choices):
            number = str(index + 1)
            options[number] = index
            recommendation = " (default)" if index == preferred else ""
            print(f"  {number}. {json.dumps(value, sort_keys=True)} from {', '.join(str(path) for path in paths)}"
                  f"{recommendation}")
        prompt = "Choose a number or [q] cancel: "
        if preferred is not None:
            prompt = "Choose a number, Enter to enable, [a] enable all remaining, or [q] cancel: "
        while True:
            try:
                answer = input(prompt).strip().lower()
            except EOFError:
                raise ToolError("input ended before all profile conflicts were resolved; no profile was written") from None
            if answer == "q":
                raise ToolError("profile merge cancelled; no profile was written")
            if answer in options:
                return options[answer]
            if preferred is not None and answer in ("", "a"):
                enable_remaining = answer == "a"
                return preferred
            print("Choose one of the listed options.")

    data = merge_profiles(profiles, name=args.name or output.stem,
                          catalog={rule.id: rule.payload for rule in local_rules}, resolve=resolve)
    try:
        write_profile(output, data, overwrite=args.overwrite,
                      rule_names={rule.id: rule.name for rule in local_rules}, header=PROFILE_HEADER)
    except OSError as exc:
        raise ToolError(f"could not write the rule profile {output}: {exc}") from exc
    print(f"Combined {len(profiles)} profiles into {output}")
    return 0


def _build_rules(args: argparse.Namespace, config: Config, output: Path) -> Callable[[], None]:
    """Capture Kibana's rule states; returns the function that writes the profile."""
    base = load_profile(resolve_cli_path(args.base)) if args.base else None
    if args.keep_missing and not config.rule_dirs:
        raise ToolError("--keep-missing requires local rule directories")
    if config.rule_dirs:
        config = load(args)
    local_rules = load_rules(config.rule_dirs, use_cache=args.use_cache,
                             cache_dir=config.workspace.rules_cache, progress=print) if config.rule_dirs else []
    local_ids = {rule.id for rule in local_rules}

    kibana = kibana_client(read_connection(config))
    print(f"Loading detection rule states from {kibana_target(config)} ...")
    snapshot = fetch_rules(kibana)
    if not snapshot:
        raise ToolError("Kibana returned no detection rules; no profile was written")
    states = {rule_id: rule["enabled"] for rule_id, rule in snapshot.items()}

    base_data = base.data if base else {}
    name = args.name or base_data.get("name") or output.stem
    catalog = {
        rule_id: {key: rule[key] for key in ("rule_id", "name", "enabled", "tags", "type", "severity", "risk_score")
                  if key in rule}
        for rule_id, rule in snapshot.items()
    }
    catalog.update({rule.id: copy.deepcopy(rule.payload) for rule in local_rules})
    result = build_profile_from_states(states, catalog=catalog, base=base, name=name,
                                       local_ids=local_ids, disable_missing=not args.keep_missing,
                                       group=not args.no_group)
    data, missing_ids = result.data, result.missing_ids
    if local_rules:
        # Settings analysts changed on prebuilt rules in Kibana become per-rule overrides.
        effective = payloads(local_rules)
        apply_profile(effective, data)
        settings = rule_settings.customized_settings(effective, snapshot).settings
        if settings:
            data = rule_settings.with_settings(data, settings)
            print(f"Rule settings changed in Kibana: {len(settings)}, kept as per-rule overrides")
            for setting in settings:
                print(f"  {setting.rule_name}: {setting.field}")
    if not args.no_group:
        print(
            f"Enablement policy: {len(result.matches)} category match(es), "
            f"{result.exception_count} individual override(s)"
        )
        if result.default is not None:
            print(f"  default  {'enabled' if result.default else 'disabled'}")
        for entry in result.matches:
            action = "enable " if entry["set"]["enabled"] else "disable"
            print(f"  {action}  {describe_where(entry['where'])}")

    enabled_count = result.enabled_count
    print(
        f"Captured {len(states)} Kibana rule(s): {enabled_count} enabled, "
        f"{len(states) - enabled_count} disabled"
    )
    if config.rule_dirs:
        remote_only = states.keys() - local_ids
        print(f"Matched {len(states.keys() & local_ids)} rule(s) to local rules")
        if remote_only:
            print(
                f"Note: {len(remote_only)} Kibana rule(s) are not in the rule directories; "
                "their states are saved, but push only manages local rules."
            )
        if missing_ids:
            if args.keep_missing:
                enabled = sum(
                    profile_enabled_states([catalog[rule_id] for rule_id in sorted(missing_ids)], data)
                )
                behavior = f"kept their rule-file state, {enabled} enabled"
            else:
                behavior = "disabled in the profile (--keep-missing keeps their rule-file state)"
            print(f"Local-only rules: {len(missing_ids)} absent from Kibana; {behavior}.")
    else:
        print("No rule directories configured; grouped using the tags Kibana returned.")

    # Local definitions are what gets pushed, so their names take priority.
    rule_names: dict[str, Any] = {rule_id: rule.get("name") for rule_id, rule in snapshot.items()}
    rule_names.update({rule.id: rule.name for rule in local_rules})

    def write() -> None:
        write_profile(output, data, overwrite=args.overwrite, rule_names=rule_names, header=HEADER)

    return write


def _build_fleet(args: argparse.Namespace, config: Config, output: Path) -> Callable[[], None]:
    """Capture Fleet's policies; returns the function that writes the profile and its snapshot."""
    source = fleet_sync.source_of(config)
    base = baseline = None
    if args.fleet_base:
        base, baseline = fleet_sync.load_base(resolve_cli_path(args.fleet_base))
        fleet_sync.check_source(base, source)  # before reading Fleet at all
    print(f"Reading Fleet policies from {kibana_target(config)} ...")
    build = fleet_sync.build_fleet_profile(fleet_client(config), source=source, base=base, baseline=baseline)
    for line in build.describe():
        print(line)

    def write() -> None:
        if output.exists() and not args.overwrite:
            raise ToolError(f"Fleet profile already exists: {output}; use --overwrite to replace it")
        fleet_sync.write_build(output, build)

    return write


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if args.merge:
        return _merge_rules(args)
    config = load(args, elastic=False)
    rules_output, fleet_output = _outputs(args, config)
    if rules_output is not None:
        _check_output(rules_output, "rule profile", "--base", args.overwrite)
    if fleet_output is not None:
        _check_output(fleet_output, "Fleet profile", "--fleet-base", args.overwrite)

    # Build everything before writing anything, so a failure leaves no half-updated pair.
    writes: list[tuple[str, Path, Callable[[], None]]] = []
    if rules_output is not None:
        writes.append(("Rule profile", rules_output, _build_rules(args, config, rules_output)))
    if fleet_output is not None:
        if writes:
            print()
        writes.append(("Fleet profile", fleet_output, _build_fleet(args, config, fleet_output)))
    for label, path, write in writes:
        try:
            write()
        except OSError as exc:
            raise ToolError(f"could not write the {label.lower()} {path}: {exc}") from exc
        print(f"{label} written to {path}")
    return 0


if __name__ == "__main__":
    run(main)
