"""Validate rules: schema and query checks, or required fields against live telemetry."""

from __future__ import annotations

import argparse
import sys
import textwrap
import time
import warnings
from collections.abc import Sequence

from detection_tooling import ToolError
from detection_tooling.cli import add_common_arguments, load, read_connection, resolve_cli_path, run, selected_profile
from detection_tooling.config import Config
from detection_tooling.client import elasticsearch_client, fetch_enabled_rules, kibana_client
from detection_tooling.elastic import kibana_target
from detection_tooling.profiles import apply_profile, is_enabled
from detection_tooling.rules import describe_load, load_rule_files, load_rules, payloads, print_sources


def _nonnegative_int(value: str) -> int:
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be an integer >= 0")
    return number


def _positive_int(value: str) -> int:
    number = _nonnegative_int(value)
    if number == 0:
        raise argparse.ArgumentTypeError("must be an integer >= 1")
    return number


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
    telemetry_parser.add_argument("--workers", type=_positive_int, help="concurrent mapping requests/searches (default: 4)")
    telemetry_parser.add_argument("--msearch-batch-size", type=_positive_int, help="scopes per search request (default: 20)")
    telemetry_parser.add_argument(
        "--enabled-only", action=argparse.BooleanOptionalAction, default=None,
        help="skip disabled-rule telemetry advice (default: false)",
    )
    telemetry_parser.add_argument(
        "--mapping-cache-ttl", type=_nonnegative_int, metavar="SECONDS",
        help="reuse mapping results this long; 0 disables mapping cache (default: 300)",
    )
    telemetry_parser.add_argument("--refresh-mappings", action="store_true", help="refresh cached mappings for this run")
    telemetry_parser.add_argument("--report-dir", metavar="PATH", help="directory for saved telemetry reports (default: reports/telemetry)")
    return parser.parse_args(argv)


def check_rules(config: Config, args: argparse.Namespace) -> int:
    profile = selected_profile(config)
    dirs = config.require_rule_dirs()
    print_sources(dirs)
    # Loading parses and validates every rule's schema and query, and lists
    # every file that fails rather than stopping at the first one.
    result = load_rule_files(dirs, use_cache=args.use_cache, cache_dir=config.workspace.rules_cache, progress=print)
    print(describe_load(result) + "\n")
    print(f"Timings: rule loading {result.seconds:.2f}s\n")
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
    if not config.ignore_ssl_errors:
        return _check_telemetry(config, args)

    from urllib3.exceptions import InsecureRequestWarning

    # Both client creation and individual requests warn about the same setting.
    # Keep one clear notice for this run, and restore normal filters afterwards.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", InsecureRequestWarning)
        print(
            "WARNING: TLS certificate verification is disabled (ignore_ssl_errors=true).",
            file=sys.stderr,
        )
        return _check_telemetry(config, args)


def _check_telemetry(config: Config, args: argparse.Namespace) -> int:
    from detection_tooling.telemetry import TelemetrySettings, TelemetryStats, validate_telemetry
    from detection_tooling.telemetry_cache import MappingCache
    from detection_tooling.telemetry_report import present_telemetry_report

    # This command searches Elasticsearch directly. Check before starting a
    # Kibana browser login that would not authenticate those searches.
    config.require_api_key()
    started = time.perf_counter()
    profile = None
    connection = read_connection(config)
    if args.from_kibana:
        print(f"Loading enabled detection rules from {kibana_target(config)} ...")
        rule_dicts = fetch_enabled_rules(kibana_client(connection))
        print(f"Checking {len(rule_dicts)} enabled Kibana rule(s); the profile is not used\n")
    else:
        profile = selected_profile(config)
        rule_dicts = payloads(load_rules(config.require_rule_dirs(), use_cache=args.use_cache,
                                         cache_dir=config.workspace.rules_cache, progress=print))
        if profile:
            disabled, modified = apply_profile(rule_dicts, profile.data)
            print(f"Profile: {modified} rule(s) modified, {disabled} disabled")
        enabled = sum(1 for rule in rule_dicts if is_enabled(rule))
        print(f"Checking {enabled} enabled rule(s)\n")
    load_seconds = time.perf_counter() - started

    settings = config.telemetry
    fallback_patterns = args.fallback_index_patterns or settings.fallback_index_patterns
    lookback = args.lookback or settings.lookback
    timestamp_field = args.timestamp_field or settings.timestamp_field
    workers = args.workers if args.workers is not None else settings.workers
    batch_size = args.msearch_batch_size if args.msearch_batch_size is not None else settings.msearch_batch_size
    cache_ttl = args.mapping_cache_ttl if args.mapping_cache_ttl is not None else settings.mapping_cache_ttl
    enabled_only = args.enabled_only if args.enabled_only is not None else settings.enabled_only

    options = TelemetrySettings(lookback=lookback, timestamp_field=timestamp_field,
                                fallback_index_patterns=tuple(fallback_patterns), workers=workers,
                                msearch_batch_size=batch_size, enabled_only=enabled_only)

    # With a profile, disabled rules are checked too, to point out disabled
    # rules whose telemetry is already available.
    checked = rule_dicts if profile and not enabled_only else [rule for rule in rule_dicts if is_enabled(rule)]
    stats = TelemetryStats()
    mapping_cache = MappingCache(
        endpoint=config.elasticsearch_url, cloud_id=config.cloud_id,
        api_key=config.require_api_key(), directory=config.workspace.telemetry_cache,
        ttl=cache_ttl, refresh=args.refresh_mappings,
    )
    client = elasticsearch_client(connection, timeout=args.timeout)
    try:
        with client:
            checks = validate_telemetry(
                checked,
                client,
                **options.validation_options(),
                mapping_cache=mapping_cache,
                stats=stats,
            )
    except Exception as exc:
        raise ToolError(f"telemetry validation failed: {exc}") from exc

    extra_lines = (
        f"Timings: rule loading {load_seconds:.2f}s, mapping checks {stats.mapping_seconds:.2f}s, "
        f"document searches {stats.search_seconds:.2f}s",
        f"Telemetry work: {stats.scopes} index scopes, {stats.mapping_requests} mapping requests, "
        f"{stats.mapping_cache_hits} mapping cache hits, {stats.search_requests} multi-search requests "
        f"(up to {workers} concurrent searches, {batch_size} scopes per batch)",
    )
    return 0 if present_telemetry_report(
        config, checked, checks, from_kibana=args.from_kibana,
        include_disabled=bool(profile) and not enabled_only,
        lookback=lookback, timestamp_field=timestamp_field, extra_lines=extra_lines,
        report_dir=resolve_cli_path(args.report_dir) if args.report_dir else config.workspace.telemetry_reports,
    ) else 1


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    config = load(args, elastic=not (args.command == "telemetry" and args.from_kibana))
    if args.command == "rules":
        return check_rules(config, args)
    return check_telemetry(config, args)


if __name__ == "__main__":
    run(main)
