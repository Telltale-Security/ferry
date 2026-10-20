"""Colored telemetry reports, terminal presentation, and saved run results."""

from __future__ import annotations

import io
import tempfile
from collections.abc import Sequence
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import TOOL_ROOT, ToolError
from .config import Config
from .elastic import kibana_target
from .review import CYAN, DIM, YELLOW, is_interactive, paint, show_text, supports_color
from .telemetry import RuleTelemetryCheck, print_disabled_rule_warnings, print_report

DEFAULT_REPORT_DIR = TOOL_ROOT / "reports" / "telemetry"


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
    path = save_telemetry_report(report_dir if report_dir is not None else DEFAULT_REPORT_DIR, plain)
    try:
        if is_interactive():
            colored = render_telemetry_report(config, rules, checks, **options, color=supports_color())
            show_text(colored, title="Telemetry report")
        else:
            print(plain, end="")
    finally:
        print(f"Telemetry report written to: {path}")
    enabled = _enabled_checks(rules, checks)
    return bool(enabled) and all(check.status == "available" for check in enabled)
