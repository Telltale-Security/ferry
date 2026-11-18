"""Build reusable rule-state profiles without filesystem or terminal I/O."""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from . import ToolError
from .grouping import group_profile
from .profiles import SCHEMA_VERSION, Profile, validate_profile


@dataclass(frozen=True)
class BuildResult:
    data: dict[str, Any]
    default: bool | None
    matches: tuple[dict[str, Any], ...]
    exception_count: int
    captured_count: int
    enabled_count: int
    disabled_count: int
    matched_ids: frozenset[str]
    remote_only_ids: frozenset[str]
    missing_ids: frozenset[str]


def build_profile_from_states(
    states: Mapping[str, bool],
    *,
    catalog: Mapping[str, dict[str, Any]],
    base: Mapping[str, Any] | Profile | None = None,
    name: str,
    local_ids: Iterable[str] = (),
    disable_missing: bool = True,
    group: bool = True,
) -> BuildResult:
    """Capture exact rule states, retaining base tuning and preferring catalog metadata.

    All inputs are copied. A catalog can combine Kibana metadata and local
    definitions; callers should put authoritative local definitions last.

    Local rules absent from ``states`` are not running remotely, so by default
    they are captured as disabled. With ``disable_missing=False`` they keep the
    state their definition and the base profile give them instead; rule files
    rarely set ``enabled``, so that usually means enabled.
    """
    if not states:
        raise ToolError("Kibana returned no detection rules; no profile was written")
    if any(not isinstance(key, str) or not key.strip() or type(value) is not bool
           for key, value in states.items()):
        raise ValueError("states must map non-empty rule IDs to boolean enabled states")
    base_data = copy.deepcopy(base.data if isinstance(base, Profile) else dict(base or {}))
    validate_profile(base_data)
    data = {"schema_version": SCHEMA_VERSION, "name": name,
            **{key: value for key, value in base_data.items() if key not in ("schema_version", "name")}}
    local = frozenset(local_ids)
    remote = frozenset(states)
    missing = local - remote
    captured = dict(states)
    if disable_missing:
        captured.update(dict.fromkeys(missing, False))
    overrides = data.get("rules") or {}
    for rule_id, enabled in sorted(captured.items()):
        overrides[rule_id] = {**overrides.get(rule_id, {}), "enabled": enabled}
    data["rules"] = dict(sorted(overrides.items()))
    default, matches, count = None, [], len(captured)
    if group:
        try:
            data, default, matches, count = group_profile(data, copy.deepcopy(dict(catalog)), captured)
        except (TypeError, ValueError) as exc:
            raise ToolError(f"could not group profile: {exc}") from exc
    validate_profile(data)
    enabled = sum(states.values())
    return BuildResult(data, default, tuple(matches), count, len(states), enabled,
                       len(states) - enabled, remote & local, remote - local, missing)


def build_profile_from_kibana(conn: Any, **options: Any) -> BuildResult:
    """Fetch a complete Kibana snapshot and build a profile, without writing or printing."""
    from .client import fetch_rules

    snapshot = fetch_rules(conn)
    catalog = {rule_id: copy.deepcopy(rule) for rule_id, rule in snapshot.items()}
    catalog.update(options.pop("catalog", {}))
    return build_profile_from_states(
        {rule_id: rule["enabled"] for rule_id, rule in snapshot.items()}, catalog=catalog, **options,
    )
