"""Rule profiles: which rules to enable and how to tune them.

A profile only describes rule selection and overrides. Where the rules live
and how to reach Kibana belong in the environment config (see config.py).

The format is the ``detection-rules-v1`` profile schema, so other tools can
read and write the same files. This module only depends on PyYAML so
applications can reuse it without the CLI dependencies.
"""

from __future__ import annotations

import copy
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
import math
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

SCHEMA_VERSION = 1
PROFILE_SEMANTICS = "detection-rules-v1"
MAX_JSON_DEPTH = 80
PROFILE_HEADER = (
    "# Detection profile (detection-rules-v1).\n"
    "# Per-rule overrides take precedence over match entries.\n"
)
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
        _validate_json_value(data)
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
            name = " ".join("".join(ch if ch.isprintable() else " "
                                    for ch in str(rule_names.get(rule_id) or "")).split())
            if name and entry[0].startswith("? "):
                entry.insert(0, f"# {name}")  # long keys span several lines
            elif name:
                entry[0] += f"  # {name}"
            lines += [f"  {line}" for line in entry]
        parts.append("\n".join(lines) + "\n")
    annotated = "".join(parts)
    # Comments must never change the profile itself.
    try:
        return annotated if yaml.safe_load(annotated) == data else dump(data)
    except yaml.YAMLError:
        return dump(data)


def dump_profile_yaml(
    data: dict[str, Any],
    rule_names: dict[str, str] | None = None,
    *,
    header: bool = True,
) -> str:
    """Render a profile with the shared optional detection-rules-v1 header."""
    return (PROFILE_HEADER if header else "") + dump_profile(data, rule_names)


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


# Pure profile evaluation helpers for applications that need data rather than mutation.
@dataclass(frozen=True)
class ProfileApplication:
    payload: dict[str, Any]
    base_hash: str
    profile_hash: str
    effective_hash: str
    enabled: bool
    changed_fields: tuple[str, ...]
    applications: tuple[dict[str, Any], ...]

    def trace(self) -> dict[str, Any]:
        return {
            "semantics": PROFILE_SEMANTICS,
            "base_hash": self.base_hash,
            "profile_hash": self.profile_hash,
            "effective_hash": self.effective_hash,
            "enabled": self.enabled,
            "changed_fields": list(self.changed_fields),
            "applications": deepcopy(list(self.applications)),
        }


def canonical_hash(value: Any) -> str:
    """Return a stable SHA-256 over JSON-compatible content."""
    _validate_json_value(value)
    encoded = json.dumps(
        value,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return sha256(encoded).hexdigest()


def apply_profile_with_trace(
    base_payload: dict[str, Any],
    profile: dict[str, Any] | None,
) -> ProfileApplication:
    """Apply one profile to one API-shaped rule and return an explainable trace."""
    if not isinstance(base_payload, dict):
        raise ProfileError("Base rule payload must be a mapping.")
    rule_id = base_payload.get("rule_id")
    if (
        not isinstance(rule_id, str)
        or not rule_id.strip()
        or rule_id != rule_id.strip()
    ):
        raise ProfileError("Base rule payload is missing a stable rule_id.")
    try:
        _validate_json_value(base_payload)
    except (TypeError, ValueError) as exc:
        raise ProfileError("Base rule payload contains an unsupported value type.") from exc
    effective = deepcopy(base_payload)
    normalized_profile = deepcopy(profile or {})
    validate_profile(normalized_profile)
    applications: list[dict[str, Any]] = []

    # Defaults reach every rule before the ordered match entries.
    defaults = normalized_profile.get("defaults")
    if defaults is not None:
        applications.append({
            "kind": "defaults",
            "changed": _apply_overrides(effective, defaults),
        })

    for index, entry in enumerate(normalized_profile.get("match") or [], start=1):
        matched = matches_where(effective, entry["where"])
        changed: list[str] = []
        if matched:
            changed = _apply_overrides(effective, entry["set"])
        applications.append({
            "kind": "match",
            "index": index,
            "matched": matched,
            "changed": changed,
        })

    per_rule = (normalized_profile.get("rules") or {}).get(rule_id)
    if per_rule is not None:
        changed = _apply_overrides(effective, per_rule)
        applications.append({
            "kind": "rule_id",
            "key": rule_id,
            "changed": changed,
        })

    base_hash = canonical_hash(base_payload)
    profile_hash = canonical_hash(normalized_profile)
    effective_hash = canonical_hash(effective)
    changed_fields = tuple(
        sorted(
            key
            for key in set(base_payload) | set(effective)
            if key not in base_payload or key not in effective or base_payload[key] != effective[key]
        )
    )
    return ProfileApplication(
        payload=effective,
        base_hash=base_hash,
        profile_hash=profile_hash,
        effective_hash=effective_hash,
        enabled=effective.get("enabled") is not False,
        changed_fields=changed_fields,
        applications=tuple(applications),
    )


def apply_profile_set(
    base_payloads: list[dict[str, Any]],
    profile: dict[str, Any] | None,
) -> tuple[list[ProfileApplication], list[str]]:
    """Apply a profile to a rule set and return unresolved per-rule IDs."""
    validate_profile(profile or {})
    if any(not isinstance(payload, dict) for payload in base_payloads):
        raise ProfileError("Every base rule must be a mapping.")
    rule_ids = [payload.get("rule_id") for payload in base_payloads]
    if any(not isinstance(rule_id, str) or not rule_id for rule_id in rule_ids):
        raise ProfileError("Every base rule must have a stable rule_id.")
    duplicates = sorted(
        rule_id
        for rule_id, count in Counter(rule_ids).items()
        if count > 1
    )
    if duplicates:
        raise ProfileError(
            "Duplicate rule_id value(s) in rule set: " + ", ".join(duplicates)
        )
    applications = [apply_profile_with_trace(payload, profile) for payload in base_payloads]
    unresolved = sorted(set((profile or {}).get("rules") or {}) - set(rule_ids))
    return applications, unresolved


def profile_enabled_states(
    base_payloads: list[dict[str, Any]],
    profile: dict[str, Any] | None,
) -> list[bool]:
    """Evaluate only enabled state while validating the profile once.

    The full :func:`apply_profile` path intentionally produces hashes, payload
    copies, and an explainable trace.  A list page only needs the final boolean
    state; repeating those full-profile operations for every displayed
    candidate makes work grow with ``profile size x rule count``.  This path
    preserves ordered-match semantics, including conditions affected by prior
    overrides, while tracking only fields that can influence a later match or
    the final enabled state.
    """
    return [
        row.get("enabled") is not False
        for row in profile_tracked_states(base_payloads, profile)
    ]


def profile_tracked_states(
    base_payloads: list[dict[str, Any]],
    profile: dict[str, Any] | None,
    *,
    per_rule: bool = True,
) -> list[dict[str, Any]]:
    """Return the fields that drive matching and enablement for each rule.

    Each row holds the rule's ``rule_id`` plus whichever of ``enabled``,
    ``tags``, ``type``, ``severity`` and ``risk_score`` the payload carried,
    after defaults and ordered matches.  With ``per_rule=False`` evaluation
    stops before the per-rule overrides, which is what a generated match entry
    sees because it is appended ahead of them.  A row has no ``enabled`` key
    when neither the payload nor the profile assigned one.
    """
    normalized_profile = deepcopy(profile or {})
    validate_profile(normalized_profile)
    defaults = normalized_profile.get("defaults") or {}
    matches = normalized_profile.get("match") or []
    per_rule_overrides = normalized_profile.get("rules") or {}
    rows: list[dict[str, Any]] = []
    for base_payload in base_payloads:
        if not isinstance(base_payload, dict):
            raise ProfileError("Base rule payload must be a mapping.")
        rule_id = base_payload.get("rule_id")
        if (
            not isinstance(rule_id, str)
            or not rule_id.strip()
            or rule_id != rule_id.strip()
        ):
            raise ProfileError("Base rule payload is missing a stable rule_id.")
        try:
            _validate_json_value(base_payload)
        except (TypeError, ValueError) as exc:
            raise ProfileError(
                "Base rule payload contains an unsupported value type."
            ) from exc

        effective = {
            key: deepcopy(base_payload[key])
            for key in (
                "rule_id",
                "enabled",
                "tags",
                "type",
                "severity",
                "risk_score",
            )
            if key in base_payload
        }
        _apply_enabled_state_overrides(effective, defaults)
        for entry in matches:
            if matches_where(effective, entry["where"]):
                _apply_enabled_state_overrides(effective, entry["set"])
        if per_rule:
            overrides = per_rule_overrides.get(rule_id)
            if overrides is not None and "enabled" in overrides:
                effective["enabled"] = overrides["enabled"]
        rows.append(effective)
    return rows


def profile_application_diagnostics(
    profile: dict[str, Any] | None,
    applications: list[ProfileApplication],
) -> list[dict[str, Any]]:
    """Return non-fatal diagnostics for profile conditions absent from inventory.

    Profile validation deliberately remains strict: malformed schema, unknown
    conditions, and invalid values still raise :class:`ProfileError`.  A valid
    match can nevertheless be stale relative to the inventory being imported,
    for example when it refers to a tag no current rule carries.  Such a
    condition must not invalidate the profile or prevent its projections from
    being materialized, so it is reported as a structured warning instead.

    ``apply_profile_set`` keeps its historical two-value return contract.  This
    helper consumes its applications to provide the additional set-level
    diagnostics to import/sync callers.
    """
    normalized_profile = profile or {}
    matches = normalized_profile.get("match") or []
    matched_indexes = {
        application_entry.get("index")
        for application in applications
        for application_entry in application.applications
        if application_entry.get("kind") == "match"
        and application_entry.get("matched") is True
    }
    diagnostics: list[dict[str, Any]] = []
    for index, entry in enumerate(matches, start=1):
        if index in matched_indexes:
            continue
        where = entry.get("where") if isinstance(entry, dict) else {}
        diagnostics.append({
            "level": "warning",
            "kind": "unmatched-profile-match",
            "index": index,
            "where": deepcopy(where),
            "matched_rule_count": 0,
            "message": (
                f"Profile match {index} did not match any rule in the "
                "applied inventory."
            ),
        })
    return diagnostics


def _apply_enabled_state_overrides(
    payload: dict[str, Any],
    overrides: dict[str, Any],
) -> None:
    """Apply only values that can affect later matching or enabled state."""
    tracked = {"enabled", "tags", "type", "severity", "risk_score"}
    for key, value in overrides.items():
        if key == "tags_append":
            current = payload.get("tags") or []
            if not isinstance(current, list):
                current = []
            payload["tags"] = [*current, *value]
        elif key in tracked:
            payload[key] = deepcopy(value)


def _validate_json_value(
    value: Any,
    *,
    depth: int = 0,
    ancestors: set[int] | None = None,
) -> None:
    """Reject values that cannot be represented as deterministic strict JSON."""
    if depth > MAX_JSON_DEPTH:
        raise ValueError("JSON content exceeds the nesting limit.")
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite numbers are not valid JSON.")
        return
    if isinstance(value, (dict, list, tuple)):
        ancestors = ancestors or set()
        identity = id(value)
        if identity in ancestors:
            raise ValueError("Cyclic content is not valid JSON.")
        next_ancestors = set(ancestors)
        next_ancestors.add(identity)
        if isinstance(value, dict):
            if not all(isinstance(key, str) for key in value):
                raise TypeError("JSON mapping keys must be strings.")
            for nested in value.values():
                _validate_json_value(
                    nested,
                    depth=depth + 1,
                    ancestors=next_ancestors,
                )
        else:
            for nested in value:
                _validate_json_value(
                    nested,
                    depth=depth + 1,
                    ancestors=next_ancestors,
                )
        return
    raise TypeError(f"Unsupported JSON value type: {type(value).__name__}.")


def _apply_overrides(payload: dict[str, Any], overrides: dict[str, Any]) -> list[str]:
    """Apply the same overrides as the CLI while recording fields that changed."""
    changed = []
    for key, value in overrides.items():
        target = "tags" if key == "tags_append" else key
        existed = target in payload
        previous = deepcopy(payload.get(target))
        apply_overrides(payload, {key: value})
        if (not existed or payload.get(target) != previous) and target not in changed:
            changed.append(target)
    return changed
