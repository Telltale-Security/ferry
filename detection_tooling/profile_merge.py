"""Combine the assignments of independently evaluated rule profiles."""

from __future__ import annotations

import copy
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .profiles import (
    SCHEMA_VERSION,
    Profile,
    ProfileError,
    apply_overrides,
    canonical_hash,
    matches_where,
    validate_profile,
)

Choices = list[tuple[Any, list[Path]]]
ResolveConflict = Callable[[str, str, Choices], int]


def _record(overrides: dict[str, Any], assignments: dict[str, Any]) -> None:
    """Keep the last assignment to each field and compose tag operations."""
    for field, value in assignments.items():
        if field == "tags":
            overrides.pop("tags_append", None)
        if field == "tags_append":
            field = "tags" if "tags" in overrides else "tags_append"
            value = [*overrides.get(field, []), *value]
        overrides[field] = value


def _rule_overrides(
    data: dict[str, Any], rule_id: str, rule: dict[str, Any] | None,
) -> dict[str, Any]:
    """Evaluate matches against this profile's own evolving rule metadata."""
    defaults = data.get("defaults") or {}
    overrides: dict[str, Any] = {}
    _record(overrides, defaults)
    if rule is not None:
        current = {key: rule[key] for key in ("tags", "type", "severity", "risk_score") if key in rule}
        apply_overrides(current, defaults)
        for entry in data.get("match") or []:
            if matches_where(current, entry["where"]):
                _record(overrides, entry["set"])
                apply_overrides(current, entry["set"])
    _record(overrides, (data.get("rules") or {}).get(rule_id, {}))
    return overrides


def merge_profiles(
    profiles: Sequence[Profile],
    *,
    name: str,
    catalog: Mapping[str, dict[str, Any]],
    resolve: ResolveConflict,
) -> dict[str, Any]:
    """Merge explicit assignments into schema v1, specializing matches for catalog rules."""
    if any(profile.data.get("match") for profile in profiles) and not catalog:
        raise ProfileError("profiles with match entries need rule definitions to evaluate them")

    default_choices: dict[str, tuple[list[tuple[str, list[Path]]], int]] = {}

    def combine(scope: str, sources: Sequence[dict[str, Any]], *, defaults: bool = False) -> dict[str, Any]:
        candidates: dict[str, dict[str, tuple[Any, list[Path]]]] = {}
        for profile, fields in zip(profiles, sources, strict=True):
            for field, value in fields.items():
                choices = candidates.setdefault(field, {})
                choices.setdefault(canonical_hash(value), (value, []))[1].append(profile.path)

        merged: dict[str, Any] = {}
        for field, values in candidates.items():
            choices = list(values.values())
            if field == "tags_append":
                merged[field] = list(dict.fromkeys(tag for tags, _ in choices for tag in tags))
            elif len(choices) == 1:
                merged[field] = choices[0][0]
            else:
                signature = [(digest, paths) for digest, (_, paths) in values.items()]
                prior = default_choices.get(field)
                index = prior[1] if prior and prior[0] == signature else resolve(scope, field, choices)
                if defaults:
                    default_choices[field] = signature, index
                merged[field] = choices[index][0]
        if "tags" in merged and "tags_append" in merged:
            appended = merged.pop("tags_append")
            merged["tags"] = [*merged["tags"], *appended]
        return merged

    defaults_by_profile: list[dict[str, Any]] = []
    for profile in profiles:
        fields: dict[str, Any] = {}
        _record(fields, profile.data.get("defaults") or {})
        defaults_by_profile.append(fields)
    defaults = combine("profile defaults", defaults_by_profile, defaults=True)

    explicit: dict[str, set[str]] = {}
    for profile in profiles:
        for rule_id, fields in (profile.data.get("rules") or {}).items():
            explicit.setdefault(rule_id, set()).update(fields)
    rules = {}
    for rule_id in sorted(catalog.keys() | explicit.keys()):
        rule = catalog.get(rule_id)
        sources = [_rule_overrides(profile.data, rule_id, rule) for profile in profiles]
        rule_name = (rule or {}).get("name")
        scope = f"{rule_name} ({rule_id})" if rule_name else f"rule {rule_id}"
        fields = combine(scope, sources)
        if "tags_append" in fields and "tags_append" in defaults:
            default_tags = set(defaults["tags_append"])
            fields["tags_append"] = [tag for tag in fields["tags_append"] if tag not in default_tags]
            if not fields["tags_append"]:
                del fields["tags_append"]
        overrides = {
            field: value for field, value in fields.items()
            if field in explicit.get(rule_id, ()) or field not in defaults
            or canonical_hash(value) != canonical_hash(defaults[field])
        }
        if overrides:
            rules[rule_id] = overrides

    data = {"schema_version": SCHEMA_VERSION, "name": name}
    if defaults:
        data["defaults"] = defaults
    data["rules"] = rules
    validate_profile(data)
    return copy.deepcopy(data)
