#!/usr/bin/env python3
"""Build a profile from the enabled/disabled state of the rules in Kibana."""

from __future__ import annotations

import argparse
import copy
from collections.abc import Sequence

from detection_tooling import ToolError
from detection_tooling.cli import add_common_arguments, load, resolve_cli_path, run
from detection_tooling.elastic import fetch_rules, kibana_client, kibana_target
from detection_tooling.grouping import describe_where, group_profile
from detection_tooling.profiles import SCHEMA_VERSION, load_profile, write_profile
from detection_tooling.rules import load_rules

HEADER = (
    "# Generated from Kibana detection rule enablement.\n"
    "# Per-rule enabled overrides take precedence over match entries.\n"
)


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="profile file to write")
    parser.add_argument(
        "--base", help="existing profile whose match entries, defaults and tuning are kept",
    )
    parser.add_argument(
        "--name", help="profile name (default: the base profile's name or the output file name)",
    )
    add_common_arguments(parser, profile=False)
    parser.add_argument(
        "--no-group", action="store_true",
        help="keep an explicit enabled/disabled override for every captured rule",
    )
    parser.add_argument(
        "--disable-missing", action="store_true",
        help="disable local rules that are absent from Kibana (default: leave them unchanged)",
    )
    parser.add_argument("--overwrite", action="store_true", help="replace an existing output file")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    output = resolve_cli_path(args.output)
    if output.is_dir():
        raise ToolError(f"output is a directory: {output}")
    if output.exists() and not args.overwrite:
        raise ToolError(f"output already exists: {output}; use --overwrite to replace it")

    config = load(args)
    base = load_profile(resolve_cli_path(args.base)) if args.base else None
    if args.disable_missing and not config.rule_dirs:
        raise ToolError("--disable-missing requires local rule directories")
    local_rules = load_rules(config.rule_dirs, use_cache=args.use_cache) if config.rule_dirs else []
    local_ids = {rule.id for rule in local_rules}

    kibana = kibana_client(config)
    print(f"Loading detection rule states from {kibana_target(config)} ...")
    snapshot = fetch_rules(kibana)
    if not snapshot:
        raise ToolError("Kibana returned no detection rules; no profile was written")
    states = {rule_id: rule["enabled"] for rule_id, rule in snapshot.items()}

    base_data = copy.deepcopy(base.data) if base else {}
    name = args.name or base_data.get("name") or output.stem
    data = {
        "schema_version": SCHEMA_VERSION,
        "name": name,
        **{key: value for key, value in base_data.items() if key not in ("schema_version", "name")},
    }

    missing_ids = local_ids - states.keys()
    overrides = data.get("rules") or {}
    captured_states = dict(states)
    if args.disable_missing:
        captured_states.update(dict.fromkeys(missing_ids, False))
    for rule_id, enabled in sorted(captured_states.items()):
        overrides[rule_id] = {**overrides.get(rule_id, {}), "enabled": enabled}
    data["rules"] = dict(sorted(overrides.items()))

    if not args.no_group:
        # Local metadata is authoritative for rules that will be pushed from
        # TOML; Kibana-only rules are grouped using Kibana's tags.
        catalog = {
            rule_id: {
                key: rule[key]
                for key in ("rule_id", "name", "enabled", "tags", "type", "severity", "risk_score")
                if key in rule
            }
            for rule_id, rule in snapshot.items()
        }
        catalog.update({rule.id: copy.deepcopy(rule.payload) for rule in local_rules})
        try:
            data, default, matches, exception_count = group_profile(data, catalog, captured_states)
        except (TypeError, ValueError) as exc:
            raise ToolError(f"could not group profile: {exc}") from exc
        print(
            f"Enablement policy: {len(matches)} category match(es), "
            f"{exception_count} individual override(s)"
        )
        if default is not None:
            print(f"  default  {'enabled' if default else 'disabled'}")
        for entry in matches:
            action = "enable " if entry["set"]["enabled"] else "disable"
            print(f"  {action}  {describe_where(entry['where'])}")

    # Local definitions are what gets pushed, so their names take priority.
    rule_names = {rule_id: rule.get("name") for rule_id, rule in snapshot.items()}
    rule_names.update({rule.id: rule.name for rule in local_rules})
    try:
        write_profile(output, data, overwrite=args.overwrite, rule_names=rule_names, header=HEADER)
    except OSError as exc:
        raise ToolError(f"could not write profile: {exc}") from exc

    enabled_count = sum(states.values())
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
            behavior = "disabled in the profile" if args.disable_missing else "left unchanged"
            print(f"Local-only rules: {len(missing_ids)} absent from Kibana; {behavior}.")
    else:
        print("No rule directories configured; grouped using the tags Kibana returned.")
    print(f"Profile written to {output}")
    return 0


if __name__ == "__main__":
    run(main)
