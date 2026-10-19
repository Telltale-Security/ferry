#!/usr/bin/env python3
"""Validate rules: schema and query checks, or required fields against live telemetry."""

from __future__ import annotations

import argparse
import textwrap
from collections.abc import Sequence

from detection_tooling import ToolError
from detection_tooling.cli import add_common_arguments, load, run, selected_profile
from detection_tooling.config import Config
from detection_tooling.elastic import (
    elasticsearch_client,
    fetch_enabled_rules,
    kibana_client,
    kibana_target,
)
from detection_tooling.profiles import apply_profile, is_enabled
from detection_tooling.rules import describe_load, load_rule_files, load_rules, payloads, print_sources


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    rules_parser = commands.add_parser("rules", help="run the Elastic schema and query validators")
    add_common_arguments(rules_parser)

    telemetry_parser = commands.add_parser(
        "telemetry", help="check each enabled rule's required fields against recent data",
    )
    add_common_arguments(telemetry_parser)
    telemetry_parser.add_argument(
        "--from-kibana", action="store_true",
        help="check the rules currently enabled in Kibana instead of the local rules and profile",
    )
    telemetry_parser.add_argument(
        "--fallback-index-pattern", dest="fallback_index_patterns", action="append", metavar="PATTERN",
        help="index pattern for rules without index metadata; repeat as needed",
    )
    telemetry_parser.add_argument("--lookback", help="observation window, e.g. 7d (default: 24h)")
    telemetry_parser.add_argument("--timestamp-field", help="timestamp field (default: @timestamp)")
    telemetry_parser.add_argument("--timeout", type=int, default=60, help="Elasticsearch timeout in seconds")
    return parser.parse_args(argv)


def check_rules(config: Config, args: argparse.Namespace) -> int:
    profile = selected_profile(config)
    dirs = config.require_rule_dirs()
    print_sources(dirs)
    # Loading parses and validates every rule's schema and query, and lists
    # every file that fails rather than stopping at the first one.
    result = load_rule_files(dirs, use_cache=args.use_cache)
    print(describe_load(result) + "\n")
    rules, failures = result.rules, result.failures
    if not rules and not failures:
        print("No rules found.")
        return 0

    if profile and rules:
        effective = payloads(rules)
        disabled, modified = apply_profile(effective, profile.data)
        print(f"Profile: {modified} rule(s) modified, {disabled} disabled")
        unmatched = set(profile.data.get("rules") or {}) - {rule.id for rule in rules}
        if unmatched:
            print(f"Profile: {len(unmatched)} rule ID(s) in the profile are not in the rule directories")
        print()

    total = len(rules) + len(failures)
    print(f"Results: {len(rules)} passed, {len(failures)} failed out of {total} rules")
    if result.cached:
        print(
            f"  {result.cached} unchanged rule(s) passed these checks before with the same "
            "Elastic library; use --no-cache to check them again"
        )
    if failures:
        print("\nFailures:")
        for path, message in failures:
            print(f"  {path}")
            print(textwrap.indent(message.rstrip(), "    ") + "\n")
        return 1
    return 0


def check_telemetry(config: Config, args: argparse.Namespace) -> int:
    from detection_tooling.telemetry import print_disabled_rule_warnings, print_report, validate_telemetry

    profile = None
    if args.from_kibana:
        print(f"Loading enabled detection rules from {kibana_target(config)} ...")
        rule_dicts = fetch_enabled_rules(kibana_client(config))
        print(f"Checking {len(rule_dicts)} enabled Kibana rule(s); the profile is not used\n")
    else:
        profile = selected_profile(config)
        rule_dicts = payloads(load_rules(config.require_rule_dirs(), use_cache=args.use_cache))
        if profile:
            disabled, modified = apply_profile(rule_dicts, profile.data)
            print(f"Profile: {modified} rule(s) modified, {disabled} disabled")
        enabled = sum(1 for rule in rule_dicts if is_enabled(rule))
        print(f"Checking {enabled} enabled rule(s)\n")

    settings = config.telemetry
    fallback_patterns = args.fallback_index_patterns or settings.fallback_index_patterns
    lookback = args.lookback or settings.lookback
    timestamp_field = args.timestamp_field or settings.timestamp_field

    # With a profile, disabled rules are checked too, to point out disabled
    # rules whose telemetry is already available.
    checked = rule_dicts if profile else [rule for rule in rule_dicts if is_enabled(rule)]
    client = elasticsearch_client(config, timeout=args.timeout)
    try:
        with client:
            checks = validate_telemetry(
                checked,
                client,
                fallback_index_patterns=fallback_patterns,
                lookback=lookback,
                timestamp_field=timestamp_field,
            )
    except Exception as exc:
        raise ToolError(f"telemetry validation failed: {exc}") from exc

    if profile:
        print_disabled_rule_warnings(checked, checks)
        checks = [check for rule, check in zip(checked, checks, strict=True) if is_enabled(rule)]
    if not checks:
        print("Result: UNKNOWN - there are no enabled rules to validate.")
        return 1
    return 0 if print_report(checks, lookback=lookback, timestamp_field=timestamp_field) else 1


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    config = load(args)
    if args.command == "rules":
        return check_rules(config, args)
    return check_telemetry(config, args)


if __name__ == "__main__":
    run(main)
