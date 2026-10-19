"""Repository-agnostic detection rule manager."""

import argparse
import copy
import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import dotenv
import yaml

TOOL_ROOT = Path(__file__).resolve().parent
ELASTIC_RULES_ROOT = TOOL_ROOT / "external" / "elastic" / "detection-rules"

# The upstream package metadata references KQL and Kibana from an unpinned Git
# branch. Load the pinned rule library from this repository's submodule instead;
# requirements.txt installs its bundled KQL and Kibana packages explicitly.
for source_root in (ELASTIC_RULES_ROOT,):
    if source_root.is_dir() and str(source_root) not in sys.path:
        sys.path.insert(0, str(source_root))


@dataclass(frozen=True)
class Profile:
    """A loaded profile and the path used to resolve its relative paths."""

    path: Path
    data: dict[str, Any]


def _resolve_path(value: str, base: Path) -> Path:
    """Resolve a user-configured path against a documented base directory."""
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = base / path
    return path.resolve()


def _resolve_dirs(args: argparse.Namespace, profile: Profile | None) -> list[Path]:
    """Resolve rule sources from CLI, environment, or the selected profile."""
    configured: list[str]
    base: Path

    if args.rule_dirs:
        configured = args.rule_dirs
        base = Path.cwd()
    elif os.environ.get("RULE_DIRS"):
        configured = [
            value.strip()
            for value in os.environ["RULE_DIRS"].split(os.pathsep)
            if value.strip()
        ]
        base = Path.cwd()
    elif profile:
        configured = profile.data.get("rule_dirs") or []
        base = profile.path.parent
    else:
        configured = []
        base = Path.cwd()

    if not configured:
        print(
            "ERROR: no rule directories configured; use --rules-dir, RULE_DIRS, "
            "or profile rule_dirs",
            file=sys.stderr,
        )
        sys.exit(1)

    resolved: list[Path] = []
    for value in configured:
        path = _resolve_path(value, base)
        if path not in resolved:
            resolved.append(path)

    missing = [path for path in resolved if not path.is_dir()]
    if missing:
        print("ERROR: configured rule directories do not exist:", file=sys.stderr)
        for path in missing:
            print(f"  - {path}", file=sys.stderr)
        sys.exit(1)
    return resolved


def _load_rules(dirs: list[Path]) -> list:
    """Load all rules from the configured directories."""
    from detection_rules.rule_loader import RuleCollection

    rc = RuleCollection()
    print(f"Loading rules from {len(dirs)} directories ...")
    for d in dirs:
        print(f"  - {d}")
    rc.load_directories(dirs)
    rc.freeze()

    rules = list(rc)
    print(f"Loaded {len(rules)} rules\n")
    return rules


def _load_active_kibana_rules(kibana: Any) -> list[dict[str, Any]]:
    """Load all currently enabled detection rules directly from Kibana."""
    from kibana import RuleResource

    print("Loading enabled detection rules from Kibana ...")
    with kibana:
        resources = list(
            RuleResource.find(
                per_page=100,
                filter="alert.attributes.enabled:true",
            )
        )
    rules = [dict(resource) for resource in resources if resource.get("enabled") is True]
    print(f"Loaded {len(rules)} enabled rules from Kibana\n")
    return rules


# ---------------------------------------------------------------------------
# Profile overlay
# ---------------------------------------------------------------------------
def _load_profile(path: str) -> Profile:
    """Load and validate a YAML profile."""
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = Path.cwd() / p
    p = p.resolve()
    if not p.is_file():
        print(f"ERROR: profile not found: {p}", file=sys.stderr)
        sys.exit(1)
    with p.open(encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        print("ERROR: profile root must be a mapping", file=sys.stderr)
        sys.exit(1)
    if data.get("rules") is not None and not isinstance(data["rules"], dict):
        print(f"ERROR: 'rules' key in profile must be a mapping", file=sys.stderr)
        sys.exit(1)
    if data.get("match") is not None and not isinstance(data["match"], list):
        print(f"ERROR: 'match' key in profile must be a list", file=sys.stderr)
        sys.exit(1)
    if data.get("defaults") is not None and not isinstance(data["defaults"], dict):
        print("ERROR: 'defaults' key in profile must be a mapping", file=sys.stderr)
        sys.exit(1)
    if data.get("rule_dirs") is not None:
        rule_dirs = data["rule_dirs"]
        if not isinstance(rule_dirs, list) or not all(
            isinstance(value, str) and value.strip() for value in rule_dirs
        ):
            print(
                "ERROR: 'rule_dirs' key in profile must be a list of paths",
                file=sys.stderr,
            )
            sys.exit(1)
    if data.get("pull_directory") is not None:
        pull_directory = data["pull_directory"]
        if not isinstance(pull_directory, str) or not pull_directory.strip():
            print(
                "ERROR: 'pull_directory' key in profile must be a path",
                file=sys.stderr,
            )
            sys.exit(1)
    if data.get("telemetry") is not None:
        telemetry = data["telemetry"]
        if not isinstance(telemetry, dict):
            print("ERROR: 'telemetry' key in profile must be a mapping", file=sys.stderr)
            sys.exit(1)
        fallback_patterns = telemetry.get("fallback_index_patterns")
        if fallback_patterns is not None and (
            not isinstance(fallback_patterns, list)
            or not all(
                isinstance(value, str) and value.strip()
                for value in fallback_patterns
            )
        ):
            print(
                "ERROR: telemetry fallback_index_patterns must be a list of patterns",
                file=sys.stderr,
            )
            sys.exit(1)
        for key in ("lookback", "timestamp_field"):
            value = telemetry.get(key)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                print(f"ERROR: telemetry {key} must be a string", file=sys.stderr)
                sys.exit(1)
    return Profile(path=p, data=data)


def _rule_matches_where(rd: dict[str, Any], where: dict[str, Any]) -> bool:
    """Check if a rule API dict matches all conditions in a 'where' clause."""
    rule_tags = set(rd.get("tags") or [])

    for condition, value in where.items():
        if condition == "tags_contain_any":
            if not rule_tags & set(value):
                return False
        elif condition == "tags_contain_all":
            if not set(value) <= rule_tags:
                return False
        elif condition == "tags_not_contain":
            if rule_tags & set(value):
                return False
        elif condition == "type":
            types = value if isinstance(value, list) else [value]
            if rd.get("type") not in types:
                return False
        elif condition == "severity":
            severities = value if isinstance(value, list) else [value]
            if rd.get("severity") not in severities:
                return False
        elif condition == "risk_score_above":
            if (rd.get("risk_score") or 0) <= value:
                return False
        elif condition == "risk_score_below":
            if (rd.get("risk_score") or 0) >= value:
                return False
        else:
            print(f"WARNING: unknown match condition '{condition}', skipping", file=sys.stderr)

    return True


def _apply_overrides(rd: dict[str, Any], overrides: dict[str, Any]) -> None:
    """Apply a set of overrides to a single rule API dict in-place."""
    for key, value in overrides.items():
        if key == "tags_append":
            rd.setdefault("tags", []).extend(value)
        else:
            rd[key] = copy.deepcopy(value)


def _apply_profile(
    rule_dicts: list[dict[str, Any]],
    profile: dict[str, Any],
) -> tuple[int, int]:
    """Patch rule API dicts in-place using profile overrides.

    Defaults apply to every rule first, then match rules (in order), then
    per-rule overrides on top. Returns (disabled_count, modified_count).
    """
    defaults: dict[str, Any] = profile.get("defaults") or {}
    match_rules: list[dict[str, Any]] = profile.get("match") or []
    per_rule: dict[str, dict[str, Any]] = profile.get("rules") or {}
    modified_ids: set[str] = set()

    for rd in rule_dicts:
        rid = rd.get("rule_id", "")

        if defaults:
            _apply_overrides(rd, defaults)
            modified_ids.add(rid)

        # Apply match-based overrides in order; later entries take precedence.
        for match_rule in match_rules:
            where = match_rule.get("where", {})
            overrides = match_rule.get("set", {})
            if where and overrides and _rule_matches_where(rd, where):
                _apply_overrides(rd, overrides)
                modified_ids.add(rid)

        # Per-rule overrides take precedence (applied last)
        if rid in per_rule:
            _apply_overrides(rd, per_rule[rid])
            modified_ids.add(rid)

    disabled = sum(1 for rd in rule_dicts if rd.get("enabled") is False)
    return disabled, len(modified_ids)


# ---------------------------------------------------------------------------
# Profile selection
# ---------------------------------------------------------------------------
def _get_profile(args: argparse.Namespace) -> Profile | None:
    """Resolve profile from --profile arg or PROFILE env var."""
    path = getattr(args, "profile", None) or os.environ.get("PROFILE")
    if not path:
        return None
    profile = _load_profile(path)
    n_dirs = len(profile.data.get("rule_dirs") or [])
    n_match = len(profile.data.get("match") or [])
    n_rules = len(profile.data.get("rules") or {})
    print(
        f"Using profile: {profile.path} ({n_dirs} rule source(s), "
        f"{n_match} match rule(s), {n_rules} per-rule override(s))\n"
    )
    return profile


# ---------------------------------------------------------------------------
# build-profile subcommand
# ---------------------------------------------------------------------------
def _load_kibana_rule_snapshot(kibana: Any) -> dict[str, dict[str, Any]]:
    """Read states and grouping metadata for all installed detection rules."""
    from kibana import RuleResource

    snapshot: dict[str, dict[str, Any]] = {}
    with kibana:
        resources = RuleResource.find(per_page=100)
        for resource in resources:
            rule_id = resource.get("rule_id")
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise ValueError("Kibana returned a rule without a valid rule_id")
            if rule_id in snapshot:
                raise ValueError(f"Kibana returned duplicate rule_id: {rule_id}")
            enabled = resource.get("enabled")
            if not isinstance(enabled, bool):
                raise ValueError(f"Kibana rule {rule_id} has no boolean enabled state")
            snapshot[rule_id] = {
                key: resource[key]
                for key in ("rule_id", "name", "enabled", "tags", "type", "severity", "risk_score")
                if key in resource
            }
        total = getattr(resources, "total", None)
        if isinstance(total, int) and len(snapshot) != total:
            raise ValueError(
                f"Incomplete Kibana rule snapshot: expected {total} rules, received {len(snapshot)}"
            )
    if not snapshot:
        raise ValueError("Kibana returned no detection rules; no profile was written")
    return snapshot


def _group_profile(
    data: dict[str, Any],
    catalog: dict[str, dict[str, Any]],
    captured_states: dict[str, bool],
) -> tuple[dict[str, Any], bool | None, list[dict[str, Any]], int]:
    """Replace captured enablement overrides with equivalent tag categories.

    Returns the grouped profile, the generated default state (or None), the
    generated match entries, and the number of individual enabled overrides
    that remain.
    """
    from profile_grouping import group_rule_states

    rule_ids = list(catalog)
    expected = copy.deepcopy(list(catalog.values()))
    _apply_profile(expected, data)
    desired = {
        rule_id: rule.get("enabled") is not False
        for rule_id, rule in zip(rule_ids, expected, strict=True)
    }

    # Generated matches run after the base defaults and matches but before
    # per-rule tuning. Use the tags visible at precisely that point, including
    # tags_append edits. A generated default runs before the base matches, so
    # it only reaches rules they leave unassigned.
    base_defaults = data.get("defaults") or {}
    before_groups = copy.deepcopy(list(catalog.values()))
    for rule in before_groups:
        rule.pop("enabled", None)
    _apply_profile(before_groups, {"defaults": base_defaults, "match": data.get("match")})
    rule_tags: dict[str, frozenset[str]] = {}
    for rule_id, rule in zip(rule_ids, before_groups, strict=True):
        tags = rule.get("tags")
        rule_tags[rule_id] = frozenset(
            tag for tag in tags if isinstance(tag, str)
        ) if isinstance(tags, list) else frozenset()
    default, matches, exceptions = group_rule_states(
        rule_tags,
        {rule_id: desired[rule_id] for rule_id in captured_states},
        {rule_id: enabled for rule_id, enabled in desired.items() if rule_id not in captured_states},
        {
            rule_id: rule["enabled"]
            for rule_id, rule in zip(rule_ids, before_groups, strict=True)
            if isinstance(rule.get("enabled"), bool)
        },
        # An existing default is preserved like the base match entries.
        allow_default="enabled" not in base_defaults,
    )

    grouped = copy.deepcopy(data)
    overrides = grouped["rules"]
    for rule_id in captured_states:
        overrides[rule_id].pop("enabled", None)
        if not overrides[rule_id]:
            del overrides[rule_id]
    for rule_id, enabled in exceptions.items():
        overrides.setdefault(rule_id, {})["enabled"] = enabled
    grouped["rules"] = dict(sorted(overrides.items()))
    if default is not None:
        grouped["defaults"] = {**base_defaults, "enabled": default}
    if matches:
        grouped["match"] = (grouped.get("match") or []) + matches
    # Write the policy from broad to specific: defaults, matches, exceptions.
    order = {"defaults": 1, "match": 2, "rules": 3}
    grouped = {key: grouped[key] for key in sorted(grouped, key=lambda key: order.get(key, 0))}

    actual = copy.deepcopy(list(catalog.values()))
    _apply_profile(actual, grouped)
    for rule_id, before, after in zip(rule_ids, expected, actual, strict=True):
        before_enabled = before.pop("enabled", True) is not False
        after_enabled = after.pop("enabled", True) is not False
        if before_enabled != after_enabled or before != after:
            raise ValueError(f"Grouping changed effective rule {rule_id}; no profile was written")
    exception_count = sum(isinstance(overrides.get("enabled"), bool) for overrides in grouped["rules"].values())
    return grouped, default, matches, exception_count


def _dump_profile(data: dict[str, Any], rule_names: dict[str, str] | None = None) -> str:
    """Render a profile as YAML, naming each per-rule override in a comment."""
    def dump(value: Any) -> str:
        return yaml.safe_dump(value, sort_keys=False, allow_unicode=True)

    rules = data.get("rules")
    if not rule_names or not isinstance(rules, dict) or not rules:
        return dump(data)
    # PyYAML cannot emit comments, so render each override separately and
    # annotate its key line. Block mappings concatenate to the same document.
    parts = []
    for key, value in data.items():
        if key != "rules":
            parts.append(dump({key: value}))
            continue
        lines = ["rules:"]
        for rule_id, overrides in rules.items():
            entry = dump({rule_id: overrides}).splitlines()
            name = " ".join(str(rule_names.get(rule_id) or "").split())
            if name and entry[0].startswith("? "):
                entry.insert(0, f"# {name}")  # long keys span several lines
            elif name:
                entry[0] += f"  # {name}"
            lines += [f"  {line}" for line in entry]
        parts.append("\n".join(lines) + "\n")
    annotated = "".join(parts)
    # Comments must never change the profile itself.
    return annotated if yaml.safe_load(annotated) == data else dump(data)


def _write_profile(
    path: Path, data: dict[str, Any], *, overwrite: bool, rule_names: dict[str, str] | None = None,
) -> None:
    """Publish a complete YAML file without truncating an existing profile."""
    content = (
        "# Generated from Kibana detection rule enablement.\n"
        "# Per-rule enabled overrides take precedence over match entries.\n"
        + _dump_profile(data, rule_names)
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            stream.write(content)
        if overwrite:
            os.replace(temporary_path, path)
        else:
            # Linking also refuses an existing destination created during the fetch.
            os.link(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def cmd_build_profile(args: argparse.Namespace) -> None:
    """Capture Kibana's enabled/disabled rule choices as profile overrides."""
    output = _resolve_path(args.output, Path.cwd())
    if output.exists() and not args.overwrite:
        print(
            f"ERROR: output already exists: {output}; use --overwrite to replace it",
            file=sys.stderr,
        )
        sys.exit(1)
    if output.is_dir():
        print(f"ERROR: output is a directory: {output}", file=sys.stderr)
        sys.exit(1)

    kibana_url = args.kibana_url or os.environ.get("KIBANA_URL")
    api_key = args.api_key or os.environ.get("ELASTIC_API_KEY")
    space = args.space or os.environ.get("KIBANA_SPACE")
    if not kibana_url:
        print("ERROR: --kibana-url or KIBANA_URL environment variable is required", file=sys.stderr)
        sys.exit(1)
    if not api_key:
        print("ERROR: --api-key or ELASTIC_API_KEY environment variable is required", file=sys.stderr)
        sys.exit(1)

    profile = _get_profile(args)
    has_sources = bool(
        args.rule_dirs
        or os.environ.get("RULE_DIRS", "").strip()
        or (profile and profile.data.get("rule_dirs"))
    )
    if args.disable_missing and not has_sources:
        print("ERROR: --disable-missing requires local rule directories", file=sys.stderr)
        sys.exit(1)
    rule_dirs = _resolve_dirs(args, profile) if has_sources else []
    local_rules = _load_rules(rule_dirs) if has_sources else []
    local_ids = {rule.id for rule in local_rules}

    from detection_rules.misc import get_kibana_client

    ignore_ssl = args.ignore_ssl_errors or os.environ.get(
        "IGNORE_SSL_ERRORS", ""
    ).strip() in ("1", "true")
    print(f"Loading detection rule states from Kibana (space: {space or 'default'}) ...")
    try:
        kibana = get_kibana_client(
            api_key=api_key, kibana_url=kibana_url, space=space,
            ignore_ssl_errors=ignore_ssl,
        )
        snapshot = _load_kibana_rule_snapshot(kibana)
        states = {rule_id: rule["enabled"] for rule_id, rule in snapshot.items()}
    except Exception as exc:
        print(f"ERROR: could not read Kibana rule states: {exc}", file=sys.stderr)
        sys.exit(1)

    data = copy.deepcopy(profile.data) if profile else {}
    if has_sources:
        data["rule_dirs"] = [os.path.relpath(path, output.parent) for path in rule_dirs]
    if profile and data.get("pull_directory"):
        pull_directory = _resolve_path(data["pull_directory"], profile.path.parent)
        data["pull_directory"] = os.path.relpath(pull_directory, output.parent)

    missing_ids = local_ids - states.keys()
    overrides = data.get("rules") or {}
    captured_states = dict(states)
    if args.disable_missing:
        captured_states.update(dict.fromkeys(missing_ids, False))
    for rule_id, enabled in sorted(captured_states.items()):
        existing = overrides.get(rule_id, {})
        if not isinstance(existing, dict):
            print(f"ERROR: profile overrides for {rule_id} must be a mapping", file=sys.stderr)
            sys.exit(1)
        overrides[rule_id] = {**existing, "enabled": enabled}
    data["rules"] = dict(sorted(overrides.items()))

    if not getattr(args, "no_group", False):
        # Local metadata is authoritative for rules that will be deployed from
        # TOML; remote-only rules can still be grouped using Kibana's tags.
        catalog = dict(snapshot)
        catalog.update({rule.id: rule.contents.to_api_format() for rule in local_rules})
        try:
            data, default, matches, exception_count = _group_profile(data, catalog, captured_states)
        except (TypeError, ValueError) as exc:
            print(f"ERROR: could not group profile: {exc}", file=sys.stderr)
            sys.exit(1)
        from profile_grouping import describe_where

        print(
            f"Enablement policy: {len(matches)} category match(es), "
            f"{exception_count} individual override(s)"
        )
        if default is not None:
            print(f"  default  {'enabled' if default else 'disabled'}")
        for entry in matches:
            action = "enable " if entry["set"]["enabled"] else "disable"
            print(f"  {action}  {describe_where(entry['where'])}")

    # Local definitions are what gets deployed, so their names take priority.
    rule_names = {rule_id: rule.get("name") for rule_id, rule in snapshot.items()}
    rule_names.update({rule.id: rule.name for rule in local_rules})
    try:
        _write_profile(output, data, overwrite=args.overwrite, rule_names=rule_names)
    except OSError as exc:
        print(f"ERROR: could not write profile: {exc}", file=sys.stderr)
        sys.exit(1)

    enabled_count = sum(states.values())
    print(
        f"Captured {len(states)} Kibana rule(s): {enabled_count} enabled, "
        f"{len(states) - enabled_count} disabled"
    )
    if has_sources:
        remote_only = states.keys() - local_ids
        print(f"Matched {len(states.keys() & local_ids)} rule(s) to local sources")
        if remote_only:
            print(
                f"WARNING: {len(remote_only)} Kibana rule(s) are absent from local sources; "
                "their states are saved but deployment requires their rule definitions."
            )
        if missing_ids:
            behavior = "disabled in the profile" if args.disable_missing else "left unchanged"
            print(f"Local-only rules: {len(missing_ids)} absent from Kibana; {behavior}.")
    else:
        print("No local sources configured; supply --rules-dir when using this profile.")
    print(f"Profile written to {output}")


# ---------------------------------------------------------------------------
# test subcommand
# ---------------------------------------------------------------------------
def cmd_test(args: argparse.Namespace) -> None:
    """Validate all rules (schema + query validation)."""
    profile = _get_profile(args)
    rules = _load_rules(_resolve_dirs(args, profile))
    if not rules:
        print("No rules found.")
        return

    # Report profile impact by doing a dry-run on copies of the API dicts
    if profile:
        dry_run = [r.contents.to_api_format() for r in rules]
        disabled, modified = _apply_profile(dry_run, profile.data)
        print(f"Profile: {modified} rule(s) would be modified, {disabled} disabled on deploy")
        per_rule = profile.data.get("rules") or {}
        rule_ids = {r.id for r in rules}
        unmatched = set(per_rule) - rule_ids
        if unmatched:
            print(f"Profile: {len(unmatched)} rule ID(s) in profile not found in loaded rules")
        print()

    passed = 0
    failed = 0
    errors: list[tuple[str, str, str]] = []  # (name, id, error message)

    for rule in rules:
        try:
            validator = rule.contents.data.validator
            if validator is not None:
                validator.validate(rule.contents.data, rule.contents.metadata)
            passed += 1
        except Exception as exc:
            failed += 1
            errors.append((rule.name, rule.id, str(exc)))

    print(f"Results: {passed} passed, {failed} failed out of {len(rules)} rules")

    if errors:
        print("\nFailures:")
        for name, rule_id, msg in errors:
            print(f"  [{rule_id}] {name}")
            print(f"    {msg}\n")
        sys.exit(1)


# ---------------------------------------------------------------------------
# telemetry subcommand
# ---------------------------------------------------------------------------
def cmd_telemetry(args: argparse.Namespace) -> None:
    """Validate required fields against recently observed Elasticsearch data."""
    profile = _get_profile(args)

    elasticsearch_url = args.elasticsearch_url or os.environ.get("ELASTICSEARCH_URL")
    cloud_id = args.cloud_id or os.environ.get("ELASTIC_CLOUD_ID")
    api_key = args.api_key or os.environ.get("ELASTIC_API_KEY")
    kibana_url = args.kibana_url or os.environ.get("KIBANA_URL")
    space = args.space or os.environ.get("KIBANA_SPACE")
    if not elasticsearch_url and not cloud_id:
        print(
            "ERROR: --elasticsearch-url, ELASTICSEARCH_URL, --cloud-id, or "
            "ELASTIC_CLOUD_ID is required",
            file=sys.stderr,
        )
        sys.exit(1)
    if not api_key:
        print(
            "ERROR: --api-key or ELASTIC_API_KEY environment variable is required",
            file=sys.stderr,
        )
        sys.exit(1)

    ignore_ssl = args.ignore_ssl_errors or os.environ.get(
        "IGNORE_SSL_ERRORS", ""
    ).strip() in ("1", "true")
    local_sources_requested = bool(
        profile
        or args.rule_dirs
        or os.environ.get("RULE_DIRS", "").strip()
    )
    if local_sources_requested:
        rules = _load_rules(_resolve_dirs(args, profile))
        rule_dicts = [rule.contents.to_api_format() for rule in rules]
    else:
        if not kibana_url and not cloud_id:
            print(
                "ERROR: no local rule source is configured; --kibana-url, "
                "KIBANA_URL, or --cloud-id is required to load active rules",
                file=sys.stderr,
            )
            sys.exit(1)
        from detection_rules.misc import get_kibana_client

        kibana = get_kibana_client(
            api_key=api_key,
            cloud_id=cloud_id,
            kibana_url=kibana_url,
            space=space,
            ignore_ssl_errors=ignore_ssl,
        )
        rule_dicts = _load_active_kibana_rules(kibana)

    if profile:
        disabled, modified = _apply_profile(rule_dicts, profile.data)
    else:
        disabled = sum(1 for rule in rule_dicts if rule.get("enabled") is False)
        modified = 0
    effective_rules = [rule for rule in rule_dicts if rule.get("enabled") is not False]
    if profile:
        print(
            f"Profile applied: {modified} rule(s) modified, {disabled} disabled; "
            f"checking {len(effective_rules)} enabled rule(s)\n"
        )
    elif local_sources_requested:
        print(
            f"No profile selected: checking {len(effective_rules)} enabled rule(s), "
            f"excluding {disabled} disabled rule(s)\n"
        )
    else:
        print(f"Checking {len(effective_rules)} active Kibana rule(s)\n")

    telemetry_config = (profile.data.get("telemetry") or {}) if profile else {}
    fallback_patterns = (
        args.fallback_index_patterns
        or telemetry_config.get("fallback_index_patterns")
        or []
    )
    lookback = args.lookback or telemetry_config.get("lookback") or "24h"
    timestamp_field = (
        args.timestamp_field
        or telemetry_config.get("timestamp_field")
        or "@timestamp"
    )
    from detection_rules.misc import get_elasticsearch_client
    from telemetry import (
        print_disabled_rule_warnings,
        print_report,
        validate_telemetry,
    )

    try:
        client = get_elasticsearch_client(
            api_key=api_key,
            cloud_id=cloud_id,
            elasticsearch_url=elasticsearch_url,
            ignore_ssl_errors=ignore_ssl,
            timeout=args.timeout,
        )
        with client:
            validation_rules = rule_dicts if profile else effective_rules
            checks = validate_telemetry(
                validation_rules,
                client,
                fallback_index_patterns=fallback_patterns,
                lookback=lookback,
                timestamp_field=timestamp_field,
            )
    except Exception as exc:
        print(f"ERROR: telemetry validation failed: {exc}", file=sys.stderr)
        sys.exit(1)

    if profile:
        print_disabled_rule_warnings(rule_dicts, checks)
        effective_checks = [
            check
            for rule, check in zip(rule_dicts, checks, strict=True)
            if rule.get("enabled") is not False
        ]
    else:
        effective_checks = checks

    if not effective_checks:
        print("Result: UNKNOWN - there are no enabled rules to validate.")
        sys.exit(1)

    if not print_report(
        effective_checks,
        lookback=lookback,
        timestamp_field=timestamp_field,
    ):
        sys.exit(1)


# ---------------------------------------------------------------------------
# deploy subcommand
# ---------------------------------------------------------------------------
def cmd_deploy(args: argparse.Namespace) -> None:
    """Deploy (import) all rules to Kibana."""
    kibana_url: str | None = args.kibana_url or os.environ.get("KIBANA_URL")
    api_key: str | None = args.api_key or os.environ.get("ELASTIC_API_KEY")
    space: str | None = args.space or os.environ.get("KIBANA_SPACE")

    if not kibana_url:
        print("ERROR: --kibana-url or KIBANA_URL environment variable is required", file=sys.stderr)
        sys.exit(1)
    if not api_key:
        print(
            "ERROR: --api-key or ELASTIC_API_KEY environment variable is required",
            file=sys.stderr,
        )
        sys.exit(1)

    from detection_rules.misc import get_kibana_client
    from detection_rules.utils import CUSTOM_RULES_KQL
    from kibana import RuleResource

    profile = _get_profile(args)
    rules = _load_rules(_resolve_dirs(args, profile))
    if not rules:
        print("No rules to deploy.")
        return

    ignore_ssl = args.ignore_ssl_errors or os.environ.get("IGNORE_SSL_ERRORS", "").strip() in ("1", "true")
    kibana = get_kibana_client(api_key=api_key, kibana_url=kibana_url, space=space, ignore_ssl_errors=ignore_ssl)
    rule_dicts = [r.contents.to_api_format() for r in rules]

    if profile:
        disabled, modified = _apply_profile(rule_dicts, profile.data)
        print(f"Profile applied: {modified} rule(s) modified, {disabled} disabled")

    # Import in batches to stay under Kibana's 10 MB request size limit
    batch_size = 100
    all_successful: list[str] = []
    all_imported_resources: list[RuleResource] = []
    all_errors: list[dict[str, Any]] = []
    enabled_rule_ids = {
        rd["rule_id"] for rd in rule_dicts if rd.get("enabled") is not False
    }
    enable_summary: dict[str, Any] = {}

    with kibana:
        remote_results = RuleResource.bulk_export(query=CUSTOM_RULES_KQL)
        remote_rule_ids = {
            result["rule_id"]
            for result in remote_results
            if isinstance(result, dict) and result.get("rule_id")
        }
        rules_to_overwrite = sorted(
            (
                rule
                for rule in rule_dicts
                if rule.get("rule_id") in remote_rule_ids
            ),
            key=lambda rule: rule.get("name", "").lower(),
        )

        if rules_to_overwrite:
            print("\nWARNING: the following rules will be overwritten in Kibana:")
            for index, rule in enumerate(rules_to_overwrite, start=1):
                print(f"  {index}. [{rule['rule_id']}] {rule['name']}")

            if not args.overwrite:
                if not sys.stdin.isatty():
                    print(
                        "ERROR: overwrite confirmation requires interactive input; "
                        "use --overwrite to confirm non-interactively",
                        file=sys.stderr,
                    )
                    sys.exit(1)
                answer = input("\nContinue with these overwrites? [y/N]: ").strip().lower()
                if answer not in ("y", "yes"):
                    print("Deploy cancelled.")
                    return

        print(f"Importing {len(rule_dicts)} rules to {kibana_url} ({batch_size} per batch) ...")
        for i in range(0, len(rule_dicts), batch_size):
            batch = rule_dicts[i : i + batch_size]
            batch_num = i // batch_size + 1
            total_batches = (len(rule_dicts) + batch_size - 1) // batch_size
            print(f"  Batch {batch_num}/{total_batches} ({len(batch)} rules) ...", end=" ", flush=True)

            response, successful_rule_ids, imported_resources = RuleResource.import_rules(
                batch,
                overwrite=True,
            )
            all_successful.extend(successful_rule_ids or [])
            all_imported_resources.extend(
                resource for resource in imported_resources if resource is not None
            )
            all_errors.extend(response.get("errors") or [])
            print(f"{len(successful_rule_ids or [])} ok, {len(response.get('errors') or [])} failed")

        resource_ids_to_enable = [
            resource.id
            for resource in all_imported_resources
            if resource.get("rule_id") in enabled_rule_ids
        ]
        if resource_ids_to_enable:
            print(f"Enabling {len(resource_ids_to_enable)} imported rule(s) ...", end=" ", flush=True)
            enable_response = RuleResource.bulk_enable(rule_ids=resource_ids_to_enable)
            enable_summary = enable_response.get("attributes", {}).get("summary", {})
            print(
                f"{enable_summary.get('succeeded', 0)} enabled, "
                f"{enable_summary.get('failed', 0)} failed"
            )

    print(f"\n{len(all_successful)} rule(s) successfully imported")

    if all_errors:
        print(f"{len(all_errors)} rule(s) failed to import:")
        for error in all_errors:
            msg = error["error"]["message"]
            print(f"  [{error['rule_id']}] ({error['error']['status_code']}) {msg}")

    if enable_summary.get("failed", 0):
        print(f"{enable_summary['failed']} imported rule(s) failed to enable", file=sys.stderr)

    if not all_successful or enable_summary.get("failed", 0):
        sys.exit(1)


# ---------------------------------------------------------------------------
# pull subcommand
# ---------------------------------------------------------------------------
_COMPARE_IGNORED_FIELDS = {
    "created_at",
    "created_by",
    "enabled",
    "execution_summary",
    "revision",
    "updated_at",
    "updated_by",
    "version",
}

_COMPARE_DEFAULTS = {
    "actions": [],
    "exceptions_list": [],
    "false_positives": [],
    "max_signals": 100,
    "references": [],
    "related_integrations": [],
    "required_fields": [],
    "risk_score_mapping": [],
    "setup": "",
    "severity_mapping": [],
    "to": "now",
}


def _comparison_api(rule: Any) -> dict[str, Any]:
    """Return comparable rule content without Kibana operational fields."""
    api = rule.contents.to_api_format()
    comparable = {
        key: value
        for key, value in api.items()
        if key not in _COMPARE_IGNORED_FIELDS
    }
    for key, default in _COMPARE_DEFAULTS.items():
        if comparable.get(key) is None:
            comparable[key] = default
    return comparable


def _pull_warning_message(exc: Exception) -> str:
    """Extract the relevant rule-type validation error from a union schema error."""
    messages = getattr(exc, "messages", None)
    candidates = messages.get("rule") if isinstance(messages, dict) else None
    if isinstance(candidates, list):
        for candidate in candidates:
            candidate_messages = getattr(candidate, "messages", candidate)
            if isinstance(candidate_messages, dict) and "type" not in candidate_messages:
                return str(candidate_messages)
    return str(exc)


def _pull_custom_rules(kibana: Any) -> tuple[list[Any], list[tuple[str, str, str]]]:
    """Export custom rules, bypassing query validation with a warning when needed."""
    import marshmallow

    from detection_rules.rule import TIME_NOW, TOMLRule, TOMLRuleContents
    from detection_rules.utils import CUSTOM_RULES_KQL
    from kibana import RuleResource

    with kibana:
        results = RuleResource.bulk_export(query=CUSTOM_RULES_KQL)

    if not results:
        return [], []

    export_summary = results[-1]
    if isinstance(export_summary, dict) and "exported_rules_count" in export_summary:
        rule_resources = results[: export_summary["exported_rules_count"]]
    else:
        rule_resources = results

    pulled: list[Any] = []
    warnings: list[tuple[str, str, str]] = []
    for raw_resource in rule_resources:
        resource = dict(raw_resource)
        rule_id = resource.get("rule_id", "<missing rule_id>")
        rule_name = resource.get("name", "<unnamed rule>")

        # Kibana maintains these operational fields. Local rule versions are
        # derived by the detection-rules repository and must not include both.
        resource.pop("revision", None)
        resource.pop("version", None)
        resource["author"] = resource.get("author") or [resource.get("created_by") or "Kibana"]
        if isinstance(resource["author"], str):
            resource["author"] = [resource["author"]]
        resource.setdefault("related_integrations", [])
        try:
            contents = TOMLRuleContents.from_rule_resource(
                rule=resource,
                maturity="development",
            )
        except Exception as exc:
            warning = _pull_warning_message(exc)
            integrations = [
                integration["package"]
                for integration in resource["related_integrations"]
            ]
            metadata = {
                "creation_date": TIME_NOW,
                "updated_date": TIME_NOW,
                "maturity": "development",
                "integration": integrations,
                "query_schema_validation": False,
            }
            try:
                contents = TOMLRuleContents.from_dict(
                    {"metadata": metadata, "rule": resource, "transforms": None},
                    unknown=marshmallow.EXCLUDE,
                )
            except Exception as fallback_exc:
                warnings.append(
                    (
                        str(rule_id),
                        str(rule_name),
                        "Rule was skipped because it could not be converted even with "
                        f"query-schema validation disabled: {_pull_warning_message(fallback_exc)}",
                    )
                )
                continue
            warnings.append(
                (
                    str(rule_id),
                    str(rule_name),
                    f"Query-schema validation was bypassed during pull:\n{warning}",
                )
            )
        pulled.append(TOMLRule(contents=contents))

    return pulled, warnings


def _select_new_rules(rules: list[Any], assume_yes: bool) -> list[Any]:
    """Prompt for Kibana-only rules to add locally."""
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


def _pulled_rule_path(rule: Any, directory: Path) -> Path:
    """Build a tactic-prefixed local filename for a pulled rule."""
    from detection_rules.utils import rulename_to_filename

    api = rule.contents.to_api_format()
    threat = api.get("threat") or []
    tactic = threat[0].get("tactic", {}).get("name") if threat else None
    return directory / rulename_to_filename(rule.name, tactic_name=tactic)


def _resolve_pull_directory(
    args: argparse.Namespace,
    profile: Profile | None,
    rule_dirs: list[Path],
) -> Path:
    """Resolve where Kibana-only rules should be written."""
    if args.directory:
        return _resolve_path(args.directory, Path.cwd())
    if profile and profile.data.get("pull_directory"):
        return _resolve_path(profile.data["pull_directory"], profile.path.parent)
    if len(rule_dirs) == 1:
        return rule_dirs[0] / "pulled"

    print(
        "ERROR: multiple rule directories are configured; set --directory or "
        "profile pull_directory for pulled rules",
        file=sys.stderr,
    )
    sys.exit(1)


def cmd_pull(args: argparse.Namespace) -> None:
    """Compare Kibana custom rules with local rules and optionally add new ones."""
    kibana_url: str | None = args.kibana_url or os.environ.get("KIBANA_URL")
    api_key: str | None = args.api_key or os.environ.get("ELASTIC_API_KEY")
    space: str | None = args.space or os.environ.get("KIBANA_SPACE")

    if not kibana_url:
        print("ERROR: --kibana-url or KIBANA_URL environment variable is required", file=sys.stderr)
        sys.exit(1)
    if not api_key:
        print("ERROR: --api-key or ELASTIC_API_KEY environment variable is required", file=sys.stderr)
        sys.exit(1)

    from detection_rules.misc import get_kibana_client

    profile = _get_profile(args)
    rule_dirs = _resolve_dirs(args, profile)
    local_rules = _load_rules(rule_dirs)
    local_by_id = {rule.id: rule for rule in local_rules}

    ignore_ssl = args.ignore_ssl_errors or os.environ.get("IGNORE_SSL_ERRORS", "").strip() in ("1", "true")
    kibana = get_kibana_client(
        api_key=api_key,
        kibana_url=kibana_url,
        space=space,
        ignore_ssl_errors=ignore_ssl,
    )

    print(f"Pulling custom rules from {kibana_url} ...")
    remote_rules, pull_warnings = _pull_custom_rules(kibana)
    remote_by_id = {rule.id: rule for rule in remote_rules}

    if pull_warnings:
        print(f"\nWarnings: {len(pull_warnings)} pulled rule(s) require attention:")
        for rule_id, rule_name, message in pull_warnings:
            print(f"  [{rule_id}] {rule_name}")
            print(f"    {message}")

    if len(remote_by_id) != len(remote_rules):
        print("ERROR: Kibana returned duplicate rule_id values", file=sys.stderr)
        sys.exit(1)

    new_rules = sorted(
        (rule for rule in remote_rules if rule.id not in local_by_id),
        key=lambda rule: rule.name.lower(),
    )
    changed_rules = sorted(
        (
            rule
            for rule in remote_rules
            if rule.id in local_by_id
            and _comparison_api(rule) != _comparison_api(local_by_id[rule.id])
        ),
        key=lambda rule: rule.name.lower(),
    )
    unchanged_count = sum(
        1
        for rule in remote_rules
        if rule.id in local_by_id
        and _comparison_api(rule) == _comparison_api(local_by_id[rule.id])
    )
    local_only = sorted(
        (rule for rule in local_rules if rule.id not in remote_by_id),
        key=lambda rule: rule.name.lower(),
    )

    print(
        f"\nComparison: {len(new_rules)} new, {len(changed_rules)} changed, "
        f"{unchanged_count} unchanged, {len(local_only)} local-only"
    )

    if new_rules:
        print("\nNew in Kibana:")
        for index, rule in enumerate(new_rules, start=1):
            print(f"  {index}. [{rule.id}] {rule.name}")

    if changed_rules:
        print("\nChanged in Kibana (not overwritten):")
        for rule in changed_rules:
            print(f"  [{rule.id}] {rule.name}")

    if local_only:
        print("\nLocal only:")
        for rule in local_only:
            print(f"  [{rule.id}] {rule.name}")

    selected = _select_new_rules(new_rules, args.yes)
    if not selected:
        return

    output_dir = _resolve_pull_directory(args, profile, rule_dirs)
    output_dir.mkdir(parents=True, exist_ok=True)

    warnings_by_rule_id = {
        rule_id: message
        for rule_id, _rule_name, message in pull_warnings
        if not message.startswith("Rule was skipped")
    }
    saved = 0
    for rule in selected:
        target = _pulled_rule_path(rule, output_dir)
        warning_target = target.with_suffix(".warnings")
        warning = warnings_by_rule_id.get(str(rule.id))
        existing_paths = [
            path
            for path in (target, warning_target if warning else None)
            if path is not None and path.exists()
        ]
        if existing_paths:
            print(
                f"ERROR: refusing to overwrite existing file: {existing_paths[0]}",
                file=sys.stderr,
            )
            continue
        rule.path = target
        rule.save_toml()
        if warning:
            warning_target.write_text(
                "\n".join(
                    [
                        f"Rule: {rule.name}",
                        f"Rule ID: {rule.id}",
                        "",
                        "Warnings to resolve:",
                        warning,
                        "",
                        "Resolution requirements:",
                        "1. Verify the query fields against the target Kibana data mappings.",
                        "2. Add or correct the rule integration metadata when applicable.",
                        "3. Remove query_schema_validation = false from the TOML metadata.",
                        "4. Run the detection-tooling test command and resolve all failures.",
                        "5. Remove this .warnings file after validation passes.",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
        saved += 1
        print(f"Added [{rule.id}] {rule.name} -> {target}")
        if warning:
            print(f"  Warnings -> {warning_target}")

    print(f"\n{saved} rule(s) added locally")
    if saved != len(selected):
        sys.exit(1)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="Detection rule manager")
    sub = parser.add_subparsers(dest="command", required=True)
    dotenv.load_dotenv(TOOL_ROOT / ".env")

    # shared args
    profile_help = (
        "Path to a YAML profile containing rule sources and overrides "
        "(or set PROFILE env var)"
    )
    rules_help = (
        "Rule directory; repeat to combine repositories "
        "(overrides profile rule_dirs and RULE_DIRS)"
    )

    # --- test ---
    test_parser = sub.add_parser("test", help="Validate all rules")
    test_parser.add_argument("--profile", help=profile_help)
    test_parser.add_argument(
        "--rules-dir", dest="rule_dirs", action="append", help=rules_help
    )

    # --- build-profile ---
    build_profile_parser = sub.add_parser(
        "build-profile", help="Build a profile from Kibana rule enabled/disabled states"
    )
    build_profile_parser.add_argument("--output", required=True, help="Destination YAML profile")
    build_profile_parser.add_argument("--profile", help=profile_help)
    build_profile_parser.add_argument(
        "--rules-dir", dest="rule_dirs", action="append", help=rules_help
    )
    build_profile_parser.add_argument("--kibana-url", help="Kibana URL (or set KIBANA_URL)")
    build_profile_parser.add_argument("--api-key", help="Kibana API key (or set ELASTIC_API_KEY)")
    build_profile_parser.add_argument("--space", help="Kibana space (or set KIBANA_SPACE)")
    build_profile_parser.add_argument(
        "--no-group", action="store_true",
        help="Keep an explicit enabled/disabled override for every captured rule",
    )
    build_profile_parser.add_argument(
        "--disable-missing", action="store_true",
        help="Disable local rules absent from Kibana (default: leave them unchanged)",
    )
    build_profile_parser.add_argument(
        "--overwrite", action="store_true", help="Replace an existing output profile",
    )
    build_profile_parser.add_argument(
        "--ignore-ssl-errors", action="store_true",
        help="Ignore SSL certificate errors (or set IGNORE_SSL_ERRORS=1)",
    )

    # --- telemetry ---
    telemetry_parser = sub.add_parser(
        "telemetry", help="Validate required fields against recent telemetry"
    )
    telemetry_parser.add_argument("--profile", help=profile_help)
    telemetry_parser.add_argument(
        "--rules-dir", dest="rule_dirs", action="append", help=rules_help
    )
    telemetry_parser.add_argument(
        "--elasticsearch-url",
        help="Elasticsearch URL (or set ELASTICSEARCH_URL)",
    )
    telemetry_parser.add_argument(
        "--cloud-id", help="Elastic Cloud ID (or set ELASTIC_CLOUD_ID)"
    )
    telemetry_parser.add_argument(
        "--kibana-url",
        help="Kibana URL used to load active rules (or set KIBANA_URL)",
    )
    telemetry_parser.add_argument(
        "--space", help="Kibana space containing active rules (or set KIBANA_SPACE)"
    )
    telemetry_parser.add_argument(
        "--api-key", help="Elasticsearch API key (or set ELASTIC_API_KEY)"
    )
    telemetry_parser.add_argument(
        "--fallback-index-pattern",
        dest="fallback_index_patterns",
        action="append",
        help="Index pattern for rules without index metadata; repeat as needed",
    )
    telemetry_parser.add_argument(
        "--lookback",
        help="Recent observation window as an Elasticsearch duration (default: 24h)",
    )
    telemetry_parser.add_argument(
        "--timestamp-field",
        help="Timestamp field used for the observation window (default: @timestamp)",
    )
    telemetry_parser.add_argument(
        "--timeout", type=int, default=60, help="Elasticsearch timeout in seconds"
    )
    telemetry_parser.add_argument(
        "--ignore-ssl-errors",
        action="store_true",
        help="Ignore SSL certificate errors (or set IGNORE_SSL_ERRORS=1)",
    )

    # --- deploy ---
    deploy_parser = sub.add_parser("deploy", help="Import rules into Kibana")
    deploy_parser.add_argument("--profile", help=profile_help)
    deploy_parser.add_argument(
        "--rules-dir", dest="rule_dirs", action="append", help=rules_help
    )
    deploy_parser.add_argument(
        "--kibana-url", help="Kibana URL (or set KIBANA_URL env var)"
    )
    deploy_parser.add_argument(
        "--api-key", help="API key for Kibana (or set ELASTIC_API_KEY env var)"
    )
    deploy_parser.add_argument("--space", help="Kibana space (or set KIBANA_SPACE env var)")
    deploy_parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Confirm overwriting existing rules without prompting",
    )
    deploy_parser.add_argument(
        "--ignore-ssl-errors", action="store_true",
        help="Ignore SSL certificate errors (or set IGNORE_SSL_ERRORS=1 env var)",
    )

    # --- pull ---
    pull_parser = sub.add_parser("pull", help="Compare Kibana custom rules with local rules")
    pull_parser.add_argument("--profile", help=profile_help)
    pull_parser.add_argument(
        "--rules-dir", dest="rule_dirs", action="append", help=rules_help
    )
    pull_parser.add_argument("--kibana-url", help="Kibana URL (or set KIBANA_URL env var)")
    pull_parser.add_argument("--api-key", help="API key for Kibana (or set ELASTIC_API_KEY env var)")
    pull_parser.add_argument("--space", help="Kibana space (or set KIBANA_SPACE env var)")
    pull_parser.add_argument(
        "--directory",
        help=(
            "Directory for new local rules (defaults to profile pull_directory "
            "or <rules-dir>/pulled when one source is configured)"
        ),
    )
    pull_parser.add_argument(
        "--yes",
        action="store_true",
        help="Add all Kibana-only rules without prompting",
    )
    pull_parser.add_argument(
        "--ignore-ssl-errors", action="store_true",
        help="Ignore SSL certificate errors (or set IGNORE_SSL_ERRORS=1 env var)",
    )

    args = parser.parse_args()
    if args.command == "test":
        cmd_test(args)
    elif args.command == "build-profile":
        cmd_build_profile(args)
    elif args.command == "telemetry":
        cmd_telemetry(args)
    elif args.command == "deploy":
        cmd_deploy(args)
    elif args.command == "pull":
        cmd_pull(args)


if __name__ == "__main__":
    main()
