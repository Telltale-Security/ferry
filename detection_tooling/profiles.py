"""Rule profiles: which rules to enable and how to tune them.

A profile only describes rule selection and overrides. Where the rules live
and how to reach Kibana belong in the environment config (see config.py).

The format is the ``detection-rules-v1`` profile schema, so other tools can
read and write the same files. This module only depends on PyYAML so
applications can reuse it without the CLI dependencies.
"""

from __future__ import annotations

import copy
import json
import math
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

SCHEMA_VERSION = 1
PROFILE_KEYS = ("schema_version", "name", "defaults", "match", "rules")
CONDITIONS = (
    "tags_contain_any",
    "tags_contain_all",
    "tags_not_contain",
    "type",
    "severity",
    "risk_score_above",
    "risk_score_below",
)
# Keys older profiles carried that now live in the environment config.
CONFIG_KEYS = ("rule_dirs", "pull_directory", "telemetry")


class ProfileError(ValueError):
    """A profile is malformed and cannot be applied safely."""


@dataclass(frozen=True)
class Profile:
    """A validated profile and the file it was read from."""

    path: Path
    data: dict[str, Any]

    @property
    def name(self) -> str:
        return self.data.get("name") or self.path.stem

    def summary(self) -> str:
        """Describe the profile's size in one line."""
        n_match = len(self.data.get("match") or [])
        n_rules = len(self.data.get("rules") or {})
        default = (self.data.get("defaults") or {}).get("enabled")
        parts = [f"{n_match} match entr{'y' if n_match == 1 else 'ies'}", f"{n_rules} per-rule override(s)"]
        if isinstance(default, bool):
            parts.insert(0, f"rules {'enabled' if default else 'disabled'} by default")
        return f"{self.name} ({', '.join(parts)})"


# ---------------------------------------------------------------------------
# Loading and validation
# ---------------------------------------------------------------------------
def load_profile(path: Path) -> Profile:
    """Read and validate a YAML profile."""
    if not path.is_file():
        raise ProfileError(f"profile not found: {path}")
    try:
        with path.open(encoding="utf-8") as stream:
            data = yaml.safe_load(stream)
    except yaml.YAMLError as exc:
        raise ProfileError(f"{path}: invalid YAML: {exc}") from None
    data = {} if data is None else data
    try:
        validate_profile(data)
    except ProfileError as exc:
        raise ProfileError(f"{path}: {exc}") from None
    return Profile(path=path, data=data)


def validate_profile(data: Any) -> None:
    """Reject anything the profile engine would not apply exactly as written."""
    if not isinstance(data, dict):
        raise ProfileError("a profile must be a mapping")
    if not all(isinstance(key, str) for key in data):
        raise ProfileError("every profile key must be a string")
    moved = [key for key in CONFIG_KEYS if key in data]
    if moved:
        raise ProfileError(
            f"{', '.join(moved)} no longer belong in a profile; move them to the config file"
        )
    unknown = set(data) - set(PROFILE_KEYS)
    if unknown:
        raise ProfileError(f"unknown profile key(s): {', '.join(sorted(unknown))}")
    if "schema_version" in data and data["schema_version"] != SCHEMA_VERSION:
        raise ProfileError(f"schema_version must be {SCHEMA_VERSION}")
    if "name" in data and (not isinstance(data["name"], str) or not data["name"].strip()):
        raise ProfileError("'name' must be a non-empty string")

    defaults = data.get("defaults")
    if defaults is not None:
        if not isinstance(defaults, dict):
            raise ProfileError("'defaults' must be a mapping")
        _validate_overrides(defaults, "defaults")

    matches = data.get("match")
    if matches is not None and not isinstance(matches, list):
        raise ProfileError("'match' must be a list")
    for index, entry in enumerate(matches or [], start=1):
        if not isinstance(entry, dict) or set(entry) != {"where", "set"}:
            raise ProfileError(f"match {index} must contain exactly 'where' and 'set'")
        where, overrides = entry["where"], entry["set"]
        if not isinstance(where, dict) or not where:
            raise ProfileError(f"match {index} 'where' must be a non-empty mapping")
        if not isinstance(overrides, dict):
            raise ProfileError(f"match {index} 'set' must be a mapping")
        unknown_conditions = set(where) - set(CONDITIONS)
        if unknown_conditions:
            raise ProfileError(
                f"match {index} has unknown condition(s): {', '.join(sorted(unknown_conditions))}"
            )
        _validate_conditions(where, index)
        _validate_overrides(overrides, f"match {index}")

    rules = data.get("rules")
    if rules is not None and not isinstance(rules, dict):
        raise ProfileError("'rules' must be a mapping of rule_id to overrides")
    for rule_id, overrides in (rules or {}).items():
        if not isinstance(rule_id, str) or not rule_id.strip() or rule_id != rule_id.strip():
            raise ProfileError(f"rule key {rule_id!r} must be a rule_id string")
        if not isinstance(overrides, dict):
            raise ProfileError(f"overrides for rule {rule_id} must be a mapping")
        _validate_overrides(overrides, f"rule {rule_id}")

    try:
        json.dumps(data, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ProfileError(f"profile contains a value that is not plain JSON data: {exc}") from None


def _is_string_list(value: Any, *, allow_empty: bool = True) -> bool:
    return (
        isinstance(value, list)
        and (allow_empty or bool(value))
        and all(isinstance(item, str) and item.strip() for item in value)
    )


def _validate_conditions(where: dict[str, Any], index: int) -> None:
    for name, expected in where.items():
        if name in ("tags_contain_any", "tags_contain_all", "tags_not_contain"):
            if not _is_string_list(expected):
                raise ProfileError(f"match {index} {name} must be a list of tags")
        elif name in ("type", "severity"):
            if not (isinstance(expected, str) and expected.strip()) and not _is_string_list(
                expected, allow_empty=False
            ):
                raise ProfileError(f"match {index} {name} must be a string or a list of strings")
        elif isinstance(expected, bool) or not isinstance(expected, (int, float)) or not math.isfinite(expected):
            raise ProfileError(f"match {index} {name} must be a number")


def _validate_overrides(overrides: dict[str, Any], source: str) -> None:
    if not all(isinstance(key, str) and key.strip() for key in overrides):
        raise ProfileError(f"{source} override keys must be non-empty strings")
    if "rule_id" in overrides:
        raise ProfileError(f"{source} cannot change rule_id")
    if "enabled" in overrides and not isinstance(overrides["enabled"], bool):
        raise ProfileError(f"{source} enabled must be true or false")
    for key in ("tags", "tags_append"):
        if key in overrides and not _is_string_list(overrides[key]):
            raise ProfileError(f"{source} {key} must be a list of non-empty strings")


# ---------------------------------------------------------------------------
# Applying a profile
# ---------------------------------------------------------------------------
def matches_where(rule: dict[str, Any], where: dict[str, Any]) -> bool:
    """Return whether a rule's current API fields satisfy every condition."""
    tags = rule.get("tags")
    tags = tags if isinstance(tags, list) else []
    score = rule.get("risk_score")
    numeric_score = not isinstance(score, bool) and isinstance(score, (int, float))
    for name, expected in where.items():
        if name == "tags_contain_any" and not any(tag in tags for tag in expected):
            return False
        if name == "tags_contain_all" and not all(tag in tags for tag in expected):
            return False
        if name == "tags_not_contain" and any(tag in tags for tag in expected):
            return False
        if name in ("type", "severity"):
            allowed = [expected] if isinstance(expected, str) else expected
            if rule.get(name) not in allowed:
                return False
        if name == "risk_score_above" and not (numeric_score and score > expected):
            return False
        if name == "risk_score_below" and not (numeric_score and score < expected):
            return False
    return True


def apply_overrides(rule: dict[str, Any], overrides: dict[str, Any]) -> None:
    """Apply one set of overrides to a rule in place."""
    for key, value in overrides.items():
        if key == "tags_append":
            current = rule.get("tags")
            rule["tags"] = [*(current if isinstance(current, list) else []), *value]
        else:
            rule[key] = copy.deepcopy(value)


def apply_profile(rules: list[dict[str, Any]], data: dict[str, Any]) -> tuple[int, int]:
    """Apply a profile to API-format rules in place.

    Defaults reach every rule first, then each matching entry in order, then
    per-rule overrides. Returns (disabled_count, modified_count).
    """
    defaults = data.get("defaults") or {}
    matches = data.get("match") or []
    per_rule = data.get("rules") or {}
    modified = 0
    for rule in rules:
        touched = False
        if defaults:
            apply_overrides(rule, defaults)
            touched = True
        for entry in matches:
            if entry["set"] and matches_where(rule, entry["where"]):
                apply_overrides(rule, entry["set"])
                touched = True
        overrides = per_rule.get(rule.get("rule_id"))
        if overrides:
            apply_overrides(rule, overrides)
            touched = True
        modified += touched
    disabled = sum(1 for rule in rules if rule.get("enabled") is False)
    return disabled, modified


def is_enabled(rule: dict[str, Any]) -> bool:
    """Rules count as enabled unless they are explicitly disabled."""
    return rule.get("enabled") is not False


# ---------------------------------------------------------------------------
# Writing a profile
# ---------------------------------------------------------------------------
def dump_profile(data: dict[str, Any], rule_names: dict[str, str] | None = None) -> str:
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


def write_profile(
    path: Path,
    data: dict[str, Any],
    *,
    overwrite: bool,
    rule_names: dict[str, str] | None = None,
    header: str = "",
) -> None:
    """Write a complete YAML file without ever leaving a truncated profile."""
    content = header + dump_profile(data, rule_names)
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
            # Linking also refuses a destination created while Kibana was read.
            os.link(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
