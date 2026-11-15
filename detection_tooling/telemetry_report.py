"""Colored telemetry reports, terminal presentation, and saved run results."""

from __future__ import annotations

import io
import tempfile
from collections.abc import Sequence
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import ToolError
from .config import Config
from .elastic import kibana_target
from .review import CYAN, DIM, GREEN, RED, YELLOW, is_interactive, paint, show_text, supports_color
from .telemetry import RuleTelemetryCheck, summarize

def _enabled_checks(rules: list[dict[str, Any]], checks: list[RuleTelemetryCheck]) -> list[RuleTelemetryCheck]:
    return [check for rule, check in zip(rules, checks, strict=True) if rule.get("enabled") is not False]


def render_telemetry_report(
    config: Config,
    rules: list[dict[str, Any]],
    checks: list[RuleTelemetryCheck],
    *,
    from_kibana: bool,
    include_disabled: bool,
    lookback: str,
    timestamp_field: str,
    generated_at: str,
    extra_lines: Sequence[str] = (),
    color: bool = False,
) -> str:
    """Render a complete run without changing validation results or rule order."""
    output = io.StringIO()
    enabled = _enabled_checks(rules, checks)
    with redirect_stdout(output):
        print(paint("Telemetry validation report", CYAN, color))
        print(f"Generated: {generated_at}")
        print(f"Elasticsearch: {config.elasticsearch_url or 'Elastic Cloud'}")
        print(f"Config: {config.path or '(environment / command line)'}")
        if from_kibana:
            print(f"Rule source: {kibana_target(config)}")
            print("Profile: (not applied to Kibana rules)")
        else:
            print("Rule source: local rule directories")
            for directory in config.rule_dirs:
                print(f"  {directory}")
            print(f"Profile: {config.profile or '(none)'}")
        print(f"Disabled rule readiness: {'included' if include_disabled else 'not checked'}")
        if extra_lines:
            print()
            for line in extra_lines:
                print(paint(line, DIM, color))
        print()
        if include_disabled:
            print_disabled_rule_warnings(rules, checks, color=color)
        if enabled:
            print_report(enabled, lookback=lookback, timestamp_field=timestamp_field, color=color)
        else:
            print(f"Observation window: {lookback} using {timestamp_field}\n")
            print(paint("Result: UNKNOWN - there are no enabled rules to validate.", YELLOW, color))
    return output.getvalue()


def save_telemetry_report(directory: Path, text: str) -> Path:
    """Write one full plain-text report per run without replacing older runs."""
    try:
        directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", prefix=f"telemetry-{stamp}-", suffix=".txt",
            dir=directory, delete=False,
        ) as report:
            report.write(text)
            return Path(report.name)
    except OSError as exc:
        raise ToolError(f"could not write the telemetry report in {directory}: {exc}") from exc


def present_telemetry_report(
    config: Config,
    rules: list[dict[str, Any]],
    checks: list[RuleTelemetryCheck],
    *,
    from_kibana: bool,
    include_disabled: bool,
    lookback: str,
    timestamp_field: str,
    generated_at: str | None = None,
    extra_lines: Sequence[str] = (),
    report_dir: Path | None = None,
) -> bool:
    """Save the run, show it in a pager on terminals, and return validation success."""
    generated_at = generated_at or datetime.now(timezone.utc).isoformat()
    options = dict(
        from_kibana=from_kibana, include_disabled=include_disabled, lookback=lookback,
        timestamp_field=timestamp_field, generated_at=generated_at, extra_lines=extra_lines,
    )
    plain = render_telemetry_report(config, rules, checks, **options)
    path = save_telemetry_report(report_dir if report_dir is not None else config.workspace.telemetry_reports, plain)
    try:
        if is_interactive():
            colored = render_telemetry_report(config, rules, checks, **options, color=supports_color())
            show_text(colored, title="Telemetry report")
        else:
            print(plain, end="")
    finally:
        print(f"Telemetry report written to: {path}")
    enabled = _enabled_checks(rules, checks)
    return summarize(enabled).verdict == "Yes"


def print_report(
    checks: list[RuleTelemetryCheck],
    *,
    lookback: str,
    timestamp_field: str,
    color: bool = False,
) -> bool:
    """Print a human-readable report and return whether every rule passed."""
    summary = summarize(checks)
    available = [check for check in checks if check.status == "available"]
    unavailable = [check for check in checks if check.status == "unavailable"]
    unknown = [check for check in checks if check.status == "unknown"]

    print(
        "Telemetry results: " + paint(f"{len(available)} available", GREEN, color) + ", "
        + paint(f"{len(unavailable)} unavailable", RED, color) + ", "
        + paint(f"{len(unknown)} unknown", YELLOW, color) + f" out of {len(checks)} enabled rules"
    )
    print(paint(f"Observation window: {lookback} using {timestamp_field}", CYAN, color) + "\n")

    if unavailable:
        print(paint("Unavailable:", RED, color))
        for check in sorted(unavailable, key=lambda item: item.rule_name.lower()):
            print(paint(f"  [{check.rule_id}] {check.rule_name}", RED, color))
            print(f"    Indices: {', '.join(check.index_patterns)}")
            for field in check.fields:
                if field.status == "available":
                    continue
                if field.status == "missing":
                    detail = "not mapped"
                elif field.status == "type_mismatch":
                    actual = ", ".join(field.actual_types)
                    detail = f"expected {field.expected_type}, mapped as {actual}"
                else:
                    detail = f"mapped as {field.expected_type}, not observed recently"
                print(paint(f"    - {field.name}: {detail}", RED, color))
        print()

    if unknown:
        print(paint("Unknown:", YELLOW, color))
        for check in sorted(unknown, key=lambda item: item.rule_name.lower()):
            print(paint(f"  [{check.rule_id}] {check.rule_name}: {check.reason}", YELLOW, color))
        print()

    if unavailable:
        print(paint("Result: NO - required telemetry is unavailable for one or more rules.", RED, color))
    elif unknown:
        print(paint("Result: UNKNOWN - rule metadata, index scope or telemetry checks are incomplete.", YELLOW, color))
    else:
        print(paint("Result: YES - required telemetry is available for every enabled rule.", GREEN, color))
    return summary.verdict == "Yes"


def print_disabled_rule_warnings(
    rules: list[dict[str, Any]],
    checks: list[RuleTelemetryCheck],
    *,
    color: bool = False,
) -> int:
    """Warn about effective disabled rules whose required telemetry is available."""
    ready = summarize(checks, rules=rules).disabled_ready
    if not ready:
        return 0

    print(paint(
        "WARNING: the effective profile disables rules whose required telemetry "
        "is available:", YELLOW, color,
    ))
    for check in sorted(ready, key=lambda item: item.rule_name.lower()):
        print(paint(f"  [{check.rule_id}] {check.rule_name}", YELLOW, color))
    print()
    return len(ready)
