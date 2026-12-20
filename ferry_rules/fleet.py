"""Portable Fleet policy profiles and complementary, local-precedence pushes.

Only policies are managed. Removing an entry or an input from a profile never
deletes it in Fleet; disable inputs/streams explicitly with ``enabled: false``.
Shared output/host settings and enrolled agents are never changed here.
"""

from __future__ import annotations

import copy
import os
import re
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from . import ToolError

SECRET = "__FLEET_SECRET_REDACTED__"
AGENT_FIELDS = frozenset({
    "name", "namespace", "description", "data_output_id", "monitoring_output_id",
    "fleet_server_host_id", "download_source_id", "download_source_ids",
    "monitoring_enabled", "monitoring_diagnostics", "monitoring_http", "monitoring_pprof_enabled",
    "inactivity_timeout", "unenroll_timeout", "agent_features", "global_data_tags",
    "overrides", "advanced_settings", "is_protected", "min_agent_version", "keep_monitoring_alive",
})
PACKAGE_FIELDS = frozenset({
    "name", "namespace", "description", "enabled", "inputs", "vars", "package",
    "policy_ids", "output_id", "overrides", "additional_datastreams_permissions",
    "condition", "global_data_tags", "package_agent_version_condition",
    "var_group_selections",
})
SECTIONS = ("agent_policies", "package_policies")
_MISSING = object()
_HEADER = (
    "# Fleet policy profile. Local values win conflicts when pushing.\n"
    "# Omitted policies, inputs and streams remain in Fleet. Use enabled: false\n"
    "# to disable an input or stream. Secret markers preserve destination secrets.\n"
)


def default_profile(config: Any) -> Path:
    """Keep Fleet profiles separate from rule profiles and from other spaces."""
    if config.fleet_profile is not None:
        return config.fleet_profile
    endpoint = config.kibana_url or config.cloud_id or "kibana"
    parsed = urlsplit(endpoint)
    host = parsed.netloc if parsed.hostname else endpoint.split(":", 1)[0]

    def safe(value: str) -> str:
        return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._") or "_"

    return config.workspace.root / "fleet-profiles" / safe(host) / (safe(config.kibana_space or "default") + ".yml")


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ToolError(f"Fleet {where} must be a non-empty string")
    return value


def _members(policy: dict[str, Any]) -> list[str]:
    values = policy.get("policy_ids")
    if values is None:
        values = [policy["policy_id"]] if policy.get("policy_id") else []
    if not isinstance(values, list) or not values or any(not isinstance(value, str) or not value for value in values):
        raise ToolError("Fleet package policy policy_ids must be a non-empty list of policy IDs")
    if len(set(values)) != len(values):
        raise ToolError("Fleet package policy policy_ids contains duplicate IDs")
    return values


def _list_identity(value: dict[str, Any], kind: str) -> tuple[str, ...]:
    if kind in ("agent_features", "global_data_tags"):
        return (_text(value.get("name"), f"{kind} name"),)
    if kind == "inputs":
        return (_text(value.get("type"), "input type"), str(value.get("policy_template") or ""))
    if kind == "streams":
        data = value.get("data_stream")
        if not isinstance(data, dict):
            raise ToolError("Fleet stream must have a data_stream mapping")
        return (_text(data.get("dataset"), "stream dataset"), str(data.get("type") or ""))
    raise AssertionError(kind)


def _indexed(values: Any, kind: str) -> dict[tuple[str, ...], dict[str, Any]]:
    if not isinstance(values, list) or any(not isinstance(value, dict) for value in values):
        raise ToolError(f"Fleet {kind} must be a list of objects")
    result = {}
    for value in values:
        key = _list_identity(value, kind)
        if key in result:
            raise ToolError(f"Fleet {kind} contains an ambiguous duplicate identity")
        result[key] = value
    return result


def _align_keys(
    remote: dict[tuple[str, ...], dict[str, Any]],
    local: dict[tuple[str, ...], dict[str, Any]],
    kind: str,
) -> dict[tuple[str, ...], dict[str, Any]]:
    """Align optional identity qualifiers only when both directions are unique.

    Older Fleet APIs omit input policy_template and sometimes stream type. An
    omitted qualifier is unknown rather than a second integration instance.
    Matching it by the primary identity is safe only without competing entries.
    """
    if kind not in ("inputs", "streams"):
        return local

    def compatible(left: tuple[str, ...], right: tuple[str, ...]) -> bool:
        return left[0] == right[0] and (left[1] == right[1] or not left[1] or not right[1])

    aligned = {}
    for key, item in local.items():
        if key in remote and key[1]:
            target = key  # An explicit, complete identity is authoritative.
        else:
            candidates = [other for other in remote if compatible(key, other)]
            if len(candidates) > 1:
                raise ToolError(f"Fleet {kind} has ambiguous identities with an omitted qualifier")
            target = candidates[0] if candidates else key
            if candidates and sum(compatible(other, target) for other in local) > 1:
                raise ToolError(f"Fleet {kind} has ambiguous identities with an omitted qualifier")
        if target in aligned:
            raise ToolError(f"Fleet {kind} contains multiple entries resolving to the same identity")
        aligned[target] = item
    return aligned


def _destination_qualifier(remote: dict[str, Any], local: dict[str, Any], kind: str) -> dict[str, Any]:
    """Keep the destination API's representation of an omitted qualifier."""
    result = copy.deepcopy(local)
    if kind == "inputs" and not remote.get("policy_template"):
        result.pop("policy_template", None)
    if kind == "streams" and not remote.get("data_stream", {}).get("type"):
        result.get("data_stream", {}).pop("type", None)
    return result


def _contains_secret(value: Any) -> bool:
    if isinstance(value, str):
        return value == SECRET or bool(re.fullmatch(r"\*{3,}", value))
    if isinstance(value, dict):
        return bool(value.get("isSecretRef")) or any(_contains_secret(item) for item in value.values())
    return isinstance(value, list) and any(_contains_secret(item) for item in value)


def _contains_marker(value: Any) -> bool:
    if isinstance(value, str):
        return value == SECRET or bool(re.fullmatch(r"\*{3,}", value))
    if isinstance(value, dict):
        return any(_contains_marker(item) for item in value.values())
    return isinstance(value, list) and any(_contains_marker(item) for item in value)


def _opaque_secret(value: Any) -> bool:
    if isinstance(value, dict):
        return bool(value.get("isSecretRef")) or any(_opaque_secret(item) for item in value.values())
    return isinstance(value, list) and any(_opaque_secret(item) for item in value)


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        if value.get("isSecretRef"):
            return SECRET
        result = {key: _redact(item) for key, item in value.items()}
        if value.get("type") == "password" and value.get("value"):
            result["value"] = SECRET
        return result
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, str) and re.fullmatch(r"\*{3,}", value):
        return SECRET
    return copy.deepcopy(value)


def _editable(policy: dict[str, Any], section: str, *, portable: bool = False) -> dict[str, Any]:
    allowed = AGENT_FIELDS if section == "agent_policies" else PACKAGE_FIELDS
    result = {key: copy.deepcopy(value) for key, value in policy.items() if key in allowed}
    if section == "package_policies":
        result["policy_ids"] = list(_members(policy))
        package = result.get("package")
        if not isinstance(package, dict):
            raise ToolError("Fleet package policy package must be a mapping")
        result["package"] = {key: package[key] for key in ("name", "version") if key in package}
        if "inputs" in result:
            _indexed(result["inputs"], "inputs")
            for input_ in result["inputs"]:
                if portable:
                    input_.pop("id", None)
                if "streams" in input_:
                    _indexed(input_["streams"], "streams")
                    if portable:
                        for stream in input_["streams"]:
                            stream.pop("id", None)
                            stream.pop("compiled_stream", None)
    return _redact(result) if portable else result


def _validate(profile: Any) -> dict[str, Any]:
    if not isinstance(profile, dict) or type(profile.get("schema_version")) is not int or profile["schema_version"] != 1:
        raise ToolError("Fleet profile must be a mapping with schema_version: 1")
    unknown = set(profile) - {"schema_version", "name", "description", "source", *SECTIONS}
    if unknown:
        raise ToolError("Fleet profile has unknown keys: " + ", ".join(sorted(map(str, unknown))))
    source = profile.get("source")
    if source is not None and (not isinstance(source, dict) or set(source) - {"kibana", "space"}
                               or not all(isinstance(value, str) for value in source.values())):
        raise ToolError("Fleet profile source must be a mapping of kibana and space strings")
    result = copy.deepcopy(profile)
    for section in SECTIONS:
        values = result.setdefault(section, [])
        if not isinstance(values, list) or any(not isinstance(value, dict) for value in values):
            raise ToolError(f"Fleet profile {section} must be a list of objects")
        seen = set()
        allowed = (AGENT_FIELDS if section == "agent_policies" else PACKAGE_FIELDS) | {"id"}
        if section == "package_policies":
            allowed |= {"policy_id"}
        for policy in values:
            identifier = _text(policy.get("id"), "policy id")
            _text(policy.get("name"), "policy name")
            if _opaque_secret(policy):
                raise ToolError("Fleet profile contains an opaque secret reference; use a redacted marker to preserve a destination secret or supply its value locally")
            if identifier in seen:
                raise ToolError(f"Fleet profile {section} contains a duplicate policy id")
            seen.add(identifier)
            unknown = set(policy) - allowed
            if unknown:
                raise ToolError(f"Fleet {section} policy has unknown fields: " + ", ".join(sorted(map(str, unknown))))
            if "namespace" in policy and (not isinstance(policy["namespace"], str) or
                                           (section == "agent_policies" and not policy["namespace"])):
                raise ToolError("Fleet policy namespace must be a string (non-empty for agent policies)")
            for key in ("data_output_id", "monitoring_output_id", "fleet_server_host_id", "download_source_id", "output_id"):
                if key in policy and policy[key] is not None:
                    _text(policy[key], "policy " + key)
            if "download_source_ids" in policy:
                refs = policy["download_source_ids"]
                if not isinstance(refs, list) or any(not isinstance(value, str) or not value for value in refs):
                    raise ToolError("Fleet policy download_source_ids must be a list of IDs")
            for key in ("agent_features", "global_data_tags"):
                if key in policy:
                    _indexed(policy[key], key)
            for boolean in ("enabled", "is_protected", "keep_monitoring_alive", "monitoring_pprof_enabled"):
                if boolean in policy and type(policy[boolean]) is not bool:
                    raise ToolError(f"Fleet policy {boolean} must be true or false")
            if section == "package_policies":
                if "vars" in policy and not isinstance(policy["vars"], dict):
                    raise ToolError("Fleet integration vars must be a mapping")
                policy["policy_ids"] = list(_members(policy))
                policy.pop("policy_id", None)
                package = policy.get("package")
                if not isinstance(package, dict):
                    raise ToolError("Fleet package policy package must be a mapping")
                _text(package.get("name"), "package name")
                _text(package.get("version"), "package version")
                if set(package) - {"name", "version"}:
                    raise ToolError("Fleet package must contain only name and version")
                for input_ in _indexed(policy.get("inputs", []), "inputs").values():
                    if "enabled" in input_ and type(input_["enabled"]) is not bool:
                        raise ToolError("Fleet input enabled must be true or false")
                    if "vars" in input_ and not isinstance(input_["vars"], dict):
                        raise ToolError("Fleet input vars must be a mapping")
                    for stream in _indexed(input_.get("streams", []), "streams").values():
                        if "enabled" in stream and type(stream["enabled"]) is not bool:
                            raise ToolError("Fleet stream enabled must be true or false")
                        if "vars" in stream and not isinstance(stream["vars"], dict):
                            raise ToolError("Fleet stream vars must be a mapping")
    return result


def load_profile(path: Path) -> dict[str, Any]:
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ToolError(f"could not read Fleet profile {path}: {type(exc).__name__}") from None
    return _validate(data)


def _atomic_yaml(path: Path, data: dict[str, Any], *, header: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            if header:
                stream.write(_HEADER)
            yaml.safe_dump(data, stream, sort_keys=False, allow_unicode=True)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def merge_settings(remote: Any, local: Any, field_name: str = "") -> Any:
    """Merge explicit local settings, retaining remote-only inputs and streams."""
    if local == SECRET:
        if remote is None or remote == "":
            raise ToolError("Fleet redacted secret has no destination value; supply it locally")
        return copy.deepcopy(remote)
    if isinstance(remote, dict) and isinstance(local, dict):
        result = copy.deepcopy(remote)
        for key, value in local.items():
            if value == SECRET:
                if key not in result or result[key] is None or result[key] == "":
                    raise ToolError("Fleet redacted secret has no destination value; supply it locally")
                continue
            result[key] = merge_settings(result[key], value, key) if key in result else copy.deepcopy(value)
        return result
    if isinstance(remote, list) and isinstance(local, list) and field_name in ("inputs", "streams", "agent_features", "global_data_tags"):
        remote_by_key, local_by_key = _indexed(remote, field_name), _indexed(local, field_name)
        local_by_key = _align_keys(remote_by_key, local_by_key, field_name)
        result = []
        for key, value in remote_by_key.items():
            result.append(merge_settings(value, _destination_qualifier(value, local_by_key[key], field_name))
                          if key in local_by_key else copy.deepcopy(value))
        result.extend(copy.deepcopy(value) for key, value in local_by_key.items() if key not in remote_by_key)
        return result
    if field_name == "policy_ids" and isinstance(remote, list) and isinstance(local, list):
        return list(dict.fromkeys([*remote, *local]))
    return copy.deepcopy(local)


def _three_way(base: Any, remote: Any, local: Any, field_name: str = "") -> Any:
    if local == base:
        return copy.deepcopy(remote) if remote is not _MISSING else _MISSING
    if local is _MISSING:
        return copy.deepcopy(remote) if base is _MISSING and remote is not _MISSING else _MISSING
    if remote is _MISSING:
        return copy.deepcopy(local)
    if isinstance(local, dict) and isinstance(remote, dict):
        old = base if isinstance(base, dict) else {}
        result = {}
        for key in dict.fromkeys([*remote, *local]):
            value = _three_way(old.get(key, _MISSING), remote.get(key, _MISSING), local.get(key, _MISSING), key)
            if value is not _MISSING:
                result[key] = value
        return result
    if field_name in ("inputs", "streams", "agent_features", "global_data_tags") and isinstance(local, list) and isinstance(remote, list):
        old = _indexed(base, field_name) if isinstance(base, list) else {}
        remotes, locals_ = _indexed(remote, field_name), _indexed(local, field_name)
        locals_ = _align_keys(remotes, locals_, field_name)
        old = _align_keys({**locals_, **remotes}, old, field_name)
        result = []
        for key in dict.fromkeys([*remotes, *locals_]):
            previous, incoming, edited = old.get(key, _MISSING), remotes.get(key, _MISSING), locals_.get(key, _MISSING)
            if incoming is not _MISSING:
                if previous is not _MISSING:
                    previous = _destination_qualifier(incoming, previous, field_name)
                if edited is not _MISSING:
                    edited = _destination_qualifier(incoming, edited, field_name)
            value = _three_way(previous, incoming, edited)
            if value is not _MISSING:
                result.append(value)
        return result
    return copy.deepcopy(local)


def _snapshot(client: Any) -> dict[str, Any]:
    result: dict[str, Any] = {"schema_version": 1}
    for section in SECTIONS:
        resources = getattr(client, section)()
        values = []
        for identifier, resource in resources.items():
            item = {"id": identifier, **_editable(resource, section, portable=True)}
            values.append(item)
        result[section] = sorted(values, key=lambda item: (item["name"].lower(), item["id"]))
    return _validate(result)


def baseline_path(path: Path) -> Path:
    """The Fleet snapshot saved next to a profile, which a refresh compares against."""
    path = Path(path)
    return path.with_name(path.name + ".remote.yml")


def source_of(config: Any) -> dict[str, str]:
    """The Kibana and space a Fleet profile is built from."""
    return {"kibana": config.kibana_url or config.cloud_id or "", "space": config.kibana_space or "default"}


def describe_source(source: dict[str, str]) -> str:
    return f"{source.get('kibana') or '(unknown Kibana)'} (space: {source.get('space') or 'default'})"


def _same_source(left: dict[str, str], right: dict[str, str]) -> bool:
    def normal(source: dict[str, str]) -> tuple[str, str]:
        endpoint = str(source.get("kibana") or "").strip()
        parts = urlsplit(endpoint)
        if parts.scheme and parts.netloc:
            endpoint = f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path.rstrip('/')}"
        return endpoint, str(source.get("space") or "default")

    return normal(left) == normal(right)


def check_source(base: dict[str, Any], source: dict[str, str]) -> None:
    """Refuse to refresh a profile from a Kibana or space other than the one it was built from."""
    recorded = base.get("source")
    if isinstance(recorded, dict) and not _same_source(recorded, source):
        raise ToolError(
            f"the base Fleet profile was built from {describe_source(recorded)}, not {describe_source(source)}; "
            "build a separate profile for this environment, or edit its source if this is the same "
            "environment under a new address"
        )


def _label(section: str, policy: dict[str, Any]) -> str:
    kind = "agent policy" if section == "agent_policies" else "integration policy"
    return f"{kind} {policy['name']!r} [{policy['id']}]"


def _match_by_name(section: str, policy: dict[str, Any], remotes: dict[str, dict[str, Any]],
                   claimed: set[str]) -> str | None:
    """The Fleet policy push would update for a policy whose ID Fleet lacks.

    Push falls back to the name, and for integrations also the package and an
    agent policy they share. A Fleet policy another entry already matches by
    ID is not offered twice.
    """
    if section == "agent_policies":
        found = [item["id"] for item in remotes.values() if item["name"] == policy["name"]]
    else:
        found = [item["id"] for item in remotes.values() if item["name"] == policy["name"]
                 and item["package"]["name"] == policy["package"]["name"]
                 and set(item["policy_ids"]) & set(policy["policy_ids"])]
    return found[0] if len(found) == 1 and found[0] not in claimed else None


@dataclass(frozen=True)
class FleetBuild:
    """A Fleet profile built from Fleet's policies, and what a refresh changed."""

    profile: dict[str, Any]
    baseline: dict[str, Any]  # Fleet's snapshot, saved next to the profile
    refreshed: bool = False
    rematched: tuple[str, ...] = ()  # base policies matched to a Fleet policy with another ID
    dropped: tuple[str, ...] = ()  # base policies Fleet no longer has, unedited since the snapshot
    kept: tuple[str, ...] = ()  # base policies Fleet doesn't have: edited, or never in Fleet
    duplicates: tuple[str, ...] = ()  # kept policies whose name Fleet uses for another policy

    @property
    def agents(self) -> int:
        return len(self.profile["agent_policies"])

    @property
    def packages(self) -> int:
        return len(self.profile["package_policies"])

    @property
    def secrets(self) -> bool:
        return _contains_secret(self.profile)

    def describe(self) -> list[str]:
        lines = [f"Fleet profile: {self.agents} agent policies, {self.packages} integration policies"]
        if self.refreshed:
            lines.append("  Refreshed from the base profile: settings edited since it was built are kept, "
                         "the rest follow Fleet.")
        for title, items in (
            ("Matched by name to a Fleet policy with another ID", self.rematched),
            ("Dropped: no longer in Fleet and not edited", self.dropped),
            ("Kept although not in Fleet: edited locally, or not pushed yet", self.kept),
        ):
            if items:
                lines.append(f"  {title}:")
                lines += [f"    {item}" for item in items]
        if self.duplicates:
            lines.append("  Warning: Fleet has a policy of the same name as these kept policies, so push "
                         "stops until you merge your edits into that one and remove them:")
            lines += [f"    {item}" for item in self.duplicates]
        if self.secrets:
            lines.append("  Secret values are redacted; push keeps the values stored in Fleet for them.")
        return lines


def build_fleet_profile(
    client: Any, *, source: dict[str, str], base: dict[str, Any] | None = None,
    baseline: dict[str, Any] | None = None,
) -> FleetBuild:
    """Capture Fleet's policies as a profile; with a base, keep the base's local edits.

    ``base`` is a profile built earlier from the same Kibana and space, and
    ``baseline`` the Fleet snapshot saved with it. Base policies are matched to
    Fleet's the way push matches them: by ID, then by name (integrations also
    by package and agent policy). Settings edited since the snapshot win; the
    rest follow Fleet. A base policy Fleet no longer has is dropped when it is
    unchanged since the snapshot, and kept when edited or never seen in Fleet.
    Without a snapshot, base values win wherever they are set.
    """
    remote = _snapshot(client)
    head = {"schema_version": 1, "source": dict(source)}
    if base is None:
        return FleetBuild(_validate({**head, **{section: remote[section] for section in SECTIONS}}), remote)
    base = _validate(base)
    check_source(base, source)
    old = _validate(baseline) if baseline is not None else {"schema_version": 1}
    merged: dict[str, Any] = {**head, **{key: copy.deepcopy(value) for key, value in base.items()
                                        if key not in (*SECTIONS, "schema_version", "source")}}
    rematched: list[str] = []
    kept: list[str] = []
    duplicates: list[str] = []
    gone: dict[str, list[dict[str, Any]]] = {section: [] for section in SECTIONS}
    agent_ids: dict[str, str] = {}  # base agent policy ID -> the Fleet policy it matched
    for section in SECTIONS:
        remotes = {item["id"]: item for item in remote[section]}
        claimed = {item["id"] for item in base[section] if item["id"] in remotes}
        snapshot = {item["id"]: item for item in old.get(section) or []}
        locals_: dict[str, dict[str, Any]] = {}
        previous: dict[str, dict[str, Any]] = {}
        for item in base[section]:
            local, before = copy.deepcopy(item), copy.deepcopy(snapshot.get(item["id"]))
            if section == "package_policies":
                for value in (local, before):
                    if value is not None:
                        value["policy_ids"] = list(dict.fromkeys(agent_ids.get(i, i) for i in value["policy_ids"]))
            target = local["id"]
            if target not in remotes:
                match = _match_by_name(section, local, remotes, claimed)
                if match is not None:
                    claimed.add(match)
                    rematched.append(f"{_label(section, local)} -> [{match}]")
                    if section == "agent_policies":
                        agent_ids[local["id"]] = match
                    target = local["id"] = match
                    if before is not None:
                        before["id"] = match
            locals_[target] = local
            if before is not None:
                previous[target] = before
        values = []
        for identifier in dict.fromkeys([*remotes, *locals_]):
            local, fleet_copy = locals_.get(identifier), remotes.get(identifier)
            if local is None:
                values.append(copy.deepcopy(fleet_copy))
            elif fleet_copy is None:
                if previous.get(identifier) == local:
                    gone[section].append(local)  # deleted in Fleet and not edited here
                    continue
                kept.append(_label(section, local))
                if any(item["name"] == local["name"] for item in remotes.values()):
                    duplicates.append(_label(section, local))
                values.append(local)
            else:
                values.append(_three_way(previous.get(identifier, _MISSING), fleet_copy, local))
        merged[section] = values
    # An agent policy stays while a kept or merged integration policy still uses it.
    used = {identifier for item in merged["package_policies"] for identifier in item["policy_ids"]}
    for policy in gone["agent_policies"]:
        if policy["id"] in used:
            merged["agent_policies"].append(policy)
            kept.append(_label("agent_policies", policy) + " (an integration policy uses it)")
    dropped = [_label(section, policy) for section in SECTIONS for policy in gone[section]
               if section == "package_policies" or policy["id"] not in used]
    for section in SECTIONS:
        merged[section] = sorted(merged[section], key=lambda item: (item["name"].lower(), item["id"]))
    return FleetBuild(_validate(merged), remote, True, tuple(rematched), tuple(dropped), tuple(kept),
                      tuple(duplicates))


def load_base(path: Path) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """A Fleet profile and the Fleet snapshot saved with it, if any."""
    sidecar = baseline_path(path)
    return load_profile(path), (load_profile(sidecar) if sidecar.exists() else None)


def write_build(path: Path, build: FleetBuild) -> None:
    """Write the profile and, next to it, the Fleet snapshot a later refresh compares against."""
    _atomic_yaml(path, build.profile, header=True)
    _atomic_yaml(baseline_path(path), build.baseline)


# Settings that may hold credentials. Their values never appear in a review or
# changelog; only that they change. Names are matched per key, so the stream
# path "streams[system.auth]" does not count.
_SENSITIVE_NAME = re.compile(
    r"pass(word|wd|phrase)?|secret|token|api[_-]?key|credential|private|cookie|session|auth"
    r"|(^|[_.-])key($|[_.-])|^ssl$",
    re.IGNORECASE,
)
_URL_CREDENTIALS = re.compile(r"://[^/\s:@]+:[^/\s@]+@")
# Free-form YAML or text variables, such as "custom" or "processors", can embed
# credentials under their own keys; such a value is hidden as a whole.
_EMBEDDED_SECRET = re.compile(
    r"^[\s-]*[\"']?[\w.-]*(pass(word|wd|phrase)?|secret|token|api[_-]?key|credential|private[_-]?key)"
    r"[\w.-]*[\"']?\s*[:=]|\b(authorization|bearer)\b|-----BEGIN [A-Z ]*PRIVATE KEY-----",
    re.IGNORECASE | re.MULTILINE,
)
# Fleet generates these from the variables; they repeat values, secrets included.
_GENERATED = frozenset({"compiled_input", "compiled_stream"})
_IDENTITY_LISTS = ("inputs", "streams", "agent_features", "global_data_tags")
SETTINGS_LIMIT = 15  # settings listed per policy unless the full review is requested


@dataclass(frozen=True)
class SettingChange:
    """One leaf setting push changes; None means not set."""

    path: str
    before: Any
    after: Any
    secret: bool


def _entry_label(item: dict[str, Any], kind: str, index: int) -> str:
    try:
        identity = _list_identity(item, kind)
    except ToolError:
        return str(index)
    return "/".join(part for part in identity if part)


def _settings(value: Any, path: str = "", *, secret: bool = False, field_name: str = "",
              meta: bool = False) -> dict[str, tuple[Any, bool, bool]]:
    """Leaf settings by readable path: (value, may hold a secret, variable metadata).

    Inputs and streams are labelled by the identity push matches them on, and
    a variable's value is listed under the variable's own path. Its type and
    flags are metadata, worth showing only when the variable itself stays.
    """
    if isinstance(value, dict) and not value.get("isSecretRef"):
        result: dict[str, tuple[Any, bool, bool]] = {}
        for key, item in value.items():
            if key in _GENERATED:
                continue
            child = f"{path}.{key}" if path else str(key)
            hidden = secret or bool(_SENSITIVE_NAME.search(str(key)))
            if field_name == "vars" and isinstance(item, dict):
                hidden = hidden or item.get("type") == "password"
                if "value" in item:
                    result.update(_settings(item["value"], child, secret=hidden))
                result.update(_settings({k: v for k, v in item.items() if k != "value"}, child,
                                        secret=hidden, meta=True))
            else:
                result.update(_settings(item, child, secret=hidden, field_name=str(key), meta=meta))
        return result
    if isinstance(value, list) and field_name in _IDENTITY_LISTS and all(isinstance(item, dict) for item in value):
        result = {}
        for index, item in enumerate(value):
            result.update(_settings(item, f"{path}[{_entry_label(item, field_name, index)}]", secret=secret, meta=meta))
        return result
    hidden = (secret or _contains_secret(value) or _opaque_secret(value)
              or (isinstance(value, str) and bool(_URL_CREDENTIALS.search(value) or _EMBEDDED_SECRET.search(value))))
    return {path: (copy.deepcopy(value), hidden, meta)}


@dataclass
class FleetChange:
    section: str
    action: str
    source_id: str
    target_id: str
    body: dict[str, Any]
    before: dict[str, Any] | None
    refused: str = ""  # why Fleet refuses this change, which push then skips
    note: str = ""  # shown in the review under the change, such as why a new policy gets another ID

    @property
    def kind(self) -> str:
        return "agent policy" if self.section == "agent_policies" else "integration policy"

    def settings(self) -> list[SettingChange]:
        """Every leaf setting that differs between Fleet's copy and the push."""
        before, after = _settings(self.before or {}), _settings(self.body)
        changes = []
        for path in dict.fromkeys([*after, *before]):
            if (path in before) != (path in after) and (before.get(path) or after[path])[2]:
                continue  # the type or flags of a variable that is itself added
            old, old_secret, _ = before.get(path, (None, False, False))
            new, new_secret, _ = after.get(path, (None, False, False))
            if old != new:
                changes.append(SettingChange(path, old, new, old_secret or new_secret))
        return changes


def _secret_change(change: SettingChange) -> str:
    if change.before is None:
        return "(secret value set; not shown)"
    if change.after is None:
        return "(secret value removed)"
    return "(secret value changed; not shown)"


@dataclass(frozen=True)
class PackageInstall:
    """An integration package the destination lacks, installed before the policies that use it."""
    name: str
    version: str
    policies: tuple[str, ...] = ()


@dataclass(frozen=True)
class UnlistedIntegration:
    """An integration policy in Fleet on one of the profile's agent policies, which the profile doesn't list.

    Push never removes or detaches an integration, so it stays next to the profile's integrations.
    """
    name: str
    id: str
    package: str
    agent_policies: tuple[str, ...]  # names of the profile's agent policies it is on


@dataclass
class FleetPlan:
    changes: list[FleetChange] = field(default_factory=list)
    agent_ids: dict[str, str] = field(default_factory=dict)
    unchanged: int = 0
    installs: list[PackageInstall] = field(default_factory=list)
    skipped: list[FleetChange] = field(default_factory=list)  # profile changes Fleet refuses
    unlisted: list[UnlistedIntegration] = field(default_factory=list)  # integrations push leaves in place

    @property
    def is_empty(self) -> bool:
        return not self.changes and not self.installs

    def summary(self) -> str:
        """One line for the push overview."""
        created = sum(change.action == "create" for change in self.changes)
        updated = len(self.changes) - created
        text = f"agent and integration policies ({created} new, {updated} updated; {self.unchanged} unchanged)"
        if self.installs:
            text += f"; {len(self.installs)} integration(s) to install"
        if self.skipped:
            text += f"; {len(self.skipped)} skipped: Fleet refuses changes to managed policies"
        if self.unlisted:
            text += f"; {len(self.unlisted)} integration(s) not in the profile stay"
        return text

    def describe_unlisted(self) -> list[str]:
        """One line per integration push leaves on the profile's agent policies."""
        lines = []
        for item in self.unlisted:
            parents = ", ".join(repr(name) for name in item.agent_policies)
            noun = "agent policy" if len(item.agent_policies) == 1 else "agent policies"
            lines.append(f"  {item.package} integration policy {item.name!r} [{item.id}] on {noun} {parents}")
        return lines

    def describe_installs(self, *, color: bool = False) -> list[str]:
        """One line per integration package push installs."""
        from .review import GREEN, paint

        lines = []
        for item in self.installs:
            used_by = ", ".join(repr(name) for name in item.policies)
            lines.append(paint(f"  Install integration {item.name} {item.version}"
                               + (f"  (for {used_by})" if used_by else ""), GREEN, color))
        return lines

    def describe(self, *, full: bool = False, color: bool = False) -> list[str]:
        """Every planned policy change with the settings it changes.

        Each setting reads in push direction: Fleet's value, then the value
        push writes. Settings that may hold credentials only say that they
        change. Without ``full``, long policies list their first settings.
        Skipped changes follow, each with the reason Fleet refuses it and the
        settings the profile asked for.
        """
        from .diff import describe_change, describe_value
        from .review import DIM, GREEN, YELLOW, paint

        lines: list[str] = []
        for change in [*self.changes, *self.skipped]:
            created = change.before is None
            verb = "Skip" if change.refused else "Create" if created else "Update"
            title = f"  {verb} {change.kind} {change.body['name']!r} [{change.target_id}]"
            lines += ["", paint(title, DIM if change.refused else GREEN if created else YELLOW, color)]
            if change.note:
                lines.append(f"      {change.note}")
            if change.refused:
                lines.append(f"      Not pushed: {change.refused}. The profile asks for:")
            settings = change.settings()
            shown = settings if full else settings[:SETTINGS_LIMIT]
            width = min(max((len(item.path) for item in shown), default=0), 48)
            for item in shown:
                if item.secret:
                    described = [_secret_change(item)]
                elif created:
                    described = describe_value(item.after, full=full, color=color)
                else:
                    described = describe_change(item.path, item.before, item.after, full=full, color=color)
                if len(item.path) > width:
                    lines.append(f"      {item.path}")
                    lines += [f"      {'':<{width}}  {line}" for line in described]
                else:
                    lines.append(f"      {item.path:<{width}}  {described[0]}")
                    lines += [f"      {'':<{width}}  {line}" for line in described[1:]]
            if len(shown) < len(settings):
                lines.append(f"      ... and {len(settings) - len(shown)} more setting(s) (use --diff to list all)")
        return lines


_ID_NAMESPACE = uuid.UUID("d4fb9f22-d3ce-42df-bd97-d81acec3536f")


def derived_id(identifier: str) -> str:
    """The ID push creates a policy under in a stack other than its profile's source.

    It is the same on every push, so later pushes find the policy again even
    after a rename, and unrelated to the IDs that stack's own policies use.
    """
    return str(uuid.uuid5(_ID_NAMESPACE, identifier))


def _match_id(section: str, local: dict[str, Any], remote: dict[str, dict[str, Any]],
              own_stack: bool) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """The Fleet policy a profile policy's ID identifies, and a different one that only shares the ID.

    In the profile's own stack, the ID identifies the policy, renamed or not.
    In another stack, the policy push created there under the derived ID is
    it. A policy with the profile's own ID is it only under the same name (an
    integration also of the same package): stacks set up from the same
    kibana.yml reuse fixed IDs for unrelated policies.
    """
    if own_stack:
        return remote.get(local["id"]), None
    found = remote.get(derived_id(local["id"]))
    if found is not None:
        return found, None
    found = remote.get(local["id"])
    if found is None:
        return None, None
    if found["name"] == local["name"] and (section == "agent_policies"
                                           or found["package"]["name"] == local["package"]["name"]):
        return found, None
    return None, found


def _version(installed: Any) -> str | None:
    if isinstance(installed, str):
        return installed
    if isinstance(installed, dict):
        if any(installed.get(key) not in (None, "installed") for key in ("status", "install_status")):
            return None
        info = installed.get("installationInfo") or installed.get("installation_info")
        if isinstance(info, dict) and any(info.get(key) not in (None, "installed") for key in ("status", "install_status")):
            return None
        if isinstance(installed.get("version"), str):
            return installed["version"]
        if isinstance(info, dict):
            return info.get("version")
    return None


def _installed_state(installed: Any) -> str:
    """What the destination has of a package, for the missing-package error."""
    if installed is None:
        return "not installed"
    version = _version(installed)
    return f"{version} is installed" if version else "not fully installed"


def _missing_packages_error(missing: dict[tuple[str, str], str], *, install_missing: bool) -> ToolError:
    listed = "; ".join(f"{name} {version} ({state})" for (name, version), state in sorted(missing.items()))
    message = (f"Fleet integrations must already be installed in the destination at the profile's versions: "
               f"{listed}.")
    if any(state != "not installed" for state in missing.values()):
        message += (" Push never upgrades, downgrades or repairs an installed integration; change it from "
                    "Kibana's Integrations page, or rebuild the Fleet profile from policies on that version.")
    if not install_missing and "not installed" in missing.values():
        message += (" Install the missing ones from Kibana's Integrations page, or set install_integrations: "
                    "true in the config to have push install them.")
    return ToolError(message + " Then push again")


def _preflight_references(client: Any, changes: list[FleetChange]) -> None:
    groups = {
        "outputs": ("data_output_id", "monitoring_output_id", "output_id"),
        "fleet_server_hosts": ("fleet_server_host_id",),
        "download_sources": ("download_source_id", "download_source_ids"),
    }
    for method, fields in groups.items():
        refs = set()
        for change in changes:
            for key in fields:
                value = change.body.get(key)
                if isinstance(value, list):
                    refs.update(value)
                elif value:
                    refs.add(value)
        if method == "download_sources":
            refs.discard("default")
        if refs:
            available = getattr(client, method)()
            missing = refs - available.keys()
            if missing:
                raise ToolError(f"Fleet profile references missing {method.replace('_', ' ')}: " + ", ".join(sorted(missing)))


def _refusal(section: str, existing: dict[str, Any] | None, body: dict[str, Any],
             agents: dict[str, dict[str, Any]]) -> str:
    """Why Fleet refuses to write this policy change, or "" when it accepts it.

    Fleet refuses API changes to a managed (hosted) policy, such as the
    Elastic Cloud agent policy, and new integrations in a managed agent
    policy; Kibana also resets a managed policy defined in kibana.yml when it
    restarts. A policy that is only preconfigured accepts changes and keeps them.
    """
    if existing is not None:
        return "it is managed (hosted), and Fleet refuses changes to it" if existing.get("is_managed") else ""
    if section == "package_policies":
        hosted = [agents[identifier]["name"] for identifier in body["policy_ids"]
                  if agents.get(identifier, {}).get("is_managed")]
        if hosted:
            return f"agent policy {hosted[0]!r} is managed (hosted), and Fleet refuses new integrations in it"
    return ""


def plan_push(client: Any, profile: dict[str, Any] | Path, *, install_missing: bool = False,
              destination: dict[str, str] | None = None) -> FleetPlan:
    """Resolve identities and dependencies before allowing any policy writes.

    ``destination`` is the Kibana and space pushed to (see ``source_of``).
    When it isn't the profile's ``source``, or the profile records none, push
    matches policies as ``_match_id`` describes for another stack, and creates
    them under ``derived_id``. Without a destination, the profile counts as
    coming from the stack pushed to.

    A changed integration policy needs its package version installed in the
    destination. With ``install_missing``, a package that is not installed at
    all becomes a planned install; any other version mismatch is an error.
    Changes Fleet refuses (see ``_refusal``) go to ``skipped``, for the review
    to list; they need nothing installed. Integration policies Fleet has on the
    profile's agent policies that no profile entry matches go to ``unlisted``:
    push leaves them in place, and the review warns about them.
    """
    local = load_profile(profile) if isinstance(profile, (Path, str)) else _validate(profile)
    remote_agents = client.agent_policies()
    remote_packages = client.package_policies()
    plan = FleetPlan()
    targets: dict[tuple[str, str], dict[str, Any]] = {}
    source = local.get("source")
    own_stack = destination is None or (isinstance(source, dict) and _same_source(source, destination))

    def new_id(policy: dict[str, Any]) -> str:
        return policy["id"] if own_stack else derived_id(policy["id"])

    def id_note(section: str, taken: dict[str, Any] | None) -> str:
        if taken is None:
            return ""
        kind = "agent policy" if section == "agent_policies" else "integration policy"
        return (f"New ID: the profile's ID belongs to Fleet's {kind} {taken['name']!r}, a different policy, "
                "which push leaves as it is.")

    def add(section: str, policy: dict[str, Any], existing: dict[str, Any] | None, desired: dict[str, Any],
            note: str = "") -> None:
        target_id = existing["id"] if existing is not None else new_id(policy)
        if (section, target_id) in targets:
            other = targets[(section, target_id)]
            destination = existing["name"] if existing is not None else policy["name"]
            raise ToolError(
                f"the Fleet profile's {_label(section, other)} and {_label(section, policy)} resolve to the same "
                f"destination policy {destination!r} [{target_id}]; remove the stale entry, or refresh the "
                "profile with build_profile.py --fleet-base"
            )
        targets[(section, target_id)] = policy
        before = _editable(existing, section) if existing is not None else None
        body = merge_settings(before, desired) if before is not None else copy.deepcopy(desired)
        refused = _refusal(section, existing, body, remote_agents) if before != body else ""
        if refused:
            # Listed in the review and left out of the push; it needs no secrets or namespace.
            plan.skipped.append(FleetChange(section, "create" if before is None else "update",
                                            policy["id"], target_id, body, before, refused))
            return
        if _contains_marker(body):
            raise ToolError(f"Fleet policy {policy['name']!r} has a redacted secret without a destination value; supply it locally")
        if before == body:
            plan.unchanged += 1
            return
        if before is None:
            if _contains_secret(body):
                raise ToolError(f"Fleet policy {policy['name']!r} contains redacted secrets; supply them locally before creating it")
            if section == "package_policies" and body.get("namespace") == "":
                pass  # Fleet accepts empty integration namespace to inherit its parent.
            else:
                _text(body.get("namespace"), "new policy namespace")
        plan.changes.append(FleetChange(section, "create" if before is None else "update", policy["id"], target_id,
                                        body, before, note=note if before is None else ""))

    taken_agents: dict[str, dict[str, Any]] = {}  # Fleet agent policy ID -> the profile's, which only shares it
    for policy in local["agent_policies"]:
        existing, taken = _match_id("agent_policies", policy, remote_agents, own_stack)
        if taken is not None:
            taken_agents[taken["id"]] = policy
        if existing is None:
            matches = [item for item in remote_agents.values() if item["name"] == policy["name"]]
            if len(matches) > 1:
                raise ToolError(f"ambiguous Fleet agent policy name: {policy['name']!r}")
            existing = matches[0] if matches else None
        target_id = existing["id"] if existing is not None else new_id(policy)
        plan.agent_ids[policy["id"]] = target_id
        desired = _editable(policy, "agent_policies")
        collisions = [item for item in remote_agents.values() if item["name"] == policy["name"] and item["id"] != target_id]
        if collisions:
            raise ToolError(f"Fleet agent policy name already belongs to another policy: {policy['name']!r}")
        add("agent_policies", policy, existing, desired, id_note("agent_policies", taken))

    installed = client.installed_packages() if local["package_policies"] else {}
    missing: dict[tuple[str, str], str] = {}
    needed_by: dict[tuple[str, str], list[str]] = {}
    for policy in local["package_policies"]:
        desired = _editable(policy, "package_policies")
        mapped = []
        for identifier in desired["policy_ids"]:
            if identifier in plan.agent_ids:
                mapped.append(plan.agent_ids[identifier])
            elif identifier in remote_agents:
                mapped.append(identifier)
            else:
                raise ToolError(f"Fleet integration policy {policy['name']!r} references an unknown agent policy")
        desired["policy_ids"] = list(dict.fromkeys(mapped))
        existing, taken = _match_id("package_policies", policy, remote_packages, own_stack)
        candidates = [item for item in remote_packages.values() if item["name"] == policy["name"]
                      and item.get("package", {}).get("name") == desired["package"]["name"]
                      and set(_members(item)) & set(mapped)]
        if existing is not None:
            if existing.get("package", {}).get("name") != desired["package"]["name"]:
                raise ToolError(f"Fleet integration ID collision for {policy['name']!r}")
            if not set(_members(existing)) & set(mapped):
                message = f"Fleet integration ID {existing['id']!r} belongs to a different agent policy"
                for identifier in _members(existing):
                    if identifier in taken_agents:
                        # A policy an earlier push created here under the profile's ID, renamed since, or one
                        # an earlier push took over by ID and added this integration to.
                        message += (
                            f": Fleet's agent policy {remote_agents[identifier]['name']!r} [{identifier}] has the ID "
                            f"of the profile's {taken_agents[identifier]['name']!r} under another name, so push treats "
                            "them as different policies. If they are the same policy, rename it in Kibana to match "
                            f"the profile; if not, remove integration policy {existing['name']!r} from it in Kibana. "
                            "Then push again"
                        )
                        break
                raise ToolError(message)
        elif len(candidates) > 1:
            raise ToolError(f"ambiguous Fleet integration policy name and parent: {policy['name']!r}")
        elif candidates:
            existing = candidates[0]
        if existing is None and any(item["name"] == policy["name"] for item in remote_packages.values()):
            raise ToolError(f"Fleet integration name already exists under another agent policy: {policy['name']!r}")
        if existing is not None and any(item["name"] == policy["name"] and item["id"] != existing["id"] for item in remote_packages.values()):
            raise ToolError(f"Fleet integration name already belongs to another policy: {policy['name']!r}")
        previous_count = len(plan.changes)
        add("package_policies", policy, existing, desired, id_note("package_policies", taken))
        package = desired["package"]
        if len(plan.changes) != previous_count and _version(installed.get(package["name"])) != package["version"]:
            key = (package["name"], package["version"])
            missing[key] = _installed_state(installed.get(package["name"]))
            needed_by.setdefault(key, []).append(policy["name"])
    # Push never removes or detaches an integration, so an agent policy the
    # profile lists keeps the integrations Fleet already has on it. A managed
    # agent policy is left out: push doesn't change it at all.
    listed = {target for section, target in targets if section == "package_policies"}
    parents = {identifier for identifier in plan.agent_ids.values()
               if identifier in remote_agents and not remote_agents[identifier].get("is_managed")}
    for item in sorted(remote_packages.values(), key=lambda item: (item["name"].lower(), item["id"])):
        names = tuple(remote_agents[identifier]["name"] for identifier in _members(item) if identifier in parents)
        if names and item["id"] not in listed:
            plan.unlisted.append(UnlistedIntegration(item["name"], item["id"], item["package"]["name"], names))
    blocking = {key: state for key, state in missing.items() if not install_missing or state != "not installed"}
    if blocking:
        # Every problem at once, not one per push attempt.
        raise _missing_packages_error(blocking, install_missing=install_missing)
    if len({name for name, _ in missing}) != len(missing):
        versions = ", ".join(f"{name} {version}" for name, version in sorted(missing))
        raise ToolError(f"the Fleet profile's integration policies need several versions of one package: {versions}; "
                        "Fleet installs one version per package")
    plan.installs = [PackageInstall(name, version, tuple(needed_by[(name, version)]))
                     for name, version in sorted(missing)]
    _preflight_references(client, plan.changes)
    return plan


# How long push waits for Fleet to finish an install after the request failed:
# Kibana ends requests after two minutes by default (server.socketTimeout)
# while Fleet goes on installing, and is often too busy to answer meanwhile.
INSTALL_WAIT = 300.0
INSTALL_POLL = 10.0


def _install(client: Any, item: PackageInstall) -> None:
    """Install one package, waiting for Fleet when Kibana ends the request early."""
    import time

    try:
        client.install_package(item.name, item.version)
        return
    except ToolError as exc:
        error = exc
    print(f"  The install request failed ({error}); asking Fleet how the install went ...", flush=True)
    deadline = time.monotonic() + INSTALL_WAIT
    status = None
    confirmed = 0
    while True:
        try:
            status = client.package_status(item.name, item.version)
        except ToolError:
            status = None  # Kibana is busy; ask again
        if status == "installed":
            # Fleet reports a package installed before its last install steps;
            # one that fails is rolled back, so wait for a second answer.
            confirmed += 1
            if confirmed == 2:
                return
        else:
            confirmed = 0
            if status not in (None, "installing"):
                break
        if time.monotonic() >= deadline:
            break
        time.sleep(INSTALL_POLL)
    reported = (f"Fleet reports it as {status}" if status
                else f"Fleet didn't say whether it is installed within {INSTALL_WAIT:.0f} seconds")
    raise ToolError(
        f"could not install Fleet integration {item.name} {item.version}: {reported} after the install "
        f"request failed ({error}). Kibana's log says why, for example a package registry that doesn't "
        "offer this version for this Kibana, or Elasticsearch timing out while Fleet installs the "
        "package's assets. No Fleet policies were written"
    )


def _installed_after_installs(client: Any) -> dict[str, Any]:
    """Fleet's installed packages, asking again while Kibana is busy after installing."""
    import time

    deadline = time.monotonic() + INSTALL_WAIT
    while True:
        try:
            return client.installed_packages()
        except ToolError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(INSTALL_POLL)


def apply_plan(client: Any, plan: FleetPlan) -> bool:
    """Apply a reviewed plan, refusing stale snapshots rather than losing edits."""
    agents = client.agent_policies()
    packages = client.package_policies()
    current = {"agent_policies": agents, "package_policies": packages}
    # Check every planned action before the first write, including unexpected
    # name collisions. There is no API transaction across multiple policies.
    for change in plan.changes:
        existing = current[change.section].get(change.target_id)
        if change.before is None:
            if existing is not None or any(item["name"] == change.body["name"] for item in current[change.section].values()):
                raise ToolError("Fleet changed since review; rerun push to review the new state")
        elif existing is None or _editable(existing, change.section) != change.before:
            raise ToolError("Fleet changed since review; rerun push to review the new state")
        if existing is not None and existing.get("is_managed"):
            raise ToolError("Fleet policy became managed since review; rerun push")
    _preflight_references(client, plan.changes)
    to_install: list[PackageInstall] = []
    if any(change.section == "package_policies" for change in plan.changes):
        installed = client.installed_packages()
        planned = {(item.name, item.version) for item in plan.installs}
        for change in plan.changes:
            if change.section == "package_policies":
                package = change.body["package"]
                current = installed.get(package["name"])
                if _version(current) == package["version"]:
                    continue
                if current is None and (package["name"], package["version"]) in planned:
                    continue  # reviewed install, still needed
                raise ToolError("Fleet installed packages changed since review; rerun push")
        # A reviewed install someone else has made since is already done.
        to_install = [item for item in plan.installs if installed.get(item.name) is None]
    if to_install:
        for item in to_install:
            print(f"Installing Fleet integration {item.name} {item.version} ...", flush=True)
            _install(client, item)
            print(f"Fleet installed integration {item.name} {item.version}")
        installed = _installed_after_installs(client)
        for item in to_install:
            if _version(installed.get(item.name)) != item.version:
                raise ToolError(
                    f"Fleet integration {item.name} {item.version} isn't ready after installing it "
                    f"({_installed_state(installed.get(item.name))}); no Fleet policies were written. "
                    "Check Kibana's Integrations page, then push again"
                )
    actual_ids = dict(plan.agent_ids)
    for change in plan.changes:
        singular = "agent_policy" if change.section == "agent_policies" else "package_policy"
        body = copy.deepcopy(change.body)
        if change.section == "package_policies":
            source_to_actual = {destination: actual_ids[source] for source, destination in plan.agent_ids.items()}
            body["policy_ids"] = list(dict.fromkeys(source_to_actual.get(identifier, identifier) for identifier in body["policy_ids"]))
        if change.action == "create":
            item = getattr(client, "create_" + singular)({"id": change.target_id, **body})
        else:
            item = getattr(client, "get_" + singular)(change.target_id)
            if _editable(item, change.section) != change.before:
                raise ToolError("Fleet changed while applying the plan; push stopped, some changes may already be applied")
            if item.get("is_managed"):
                raise ToolError("Fleet policy became managed while applying the plan; push stopped")
            if change.section == "package_policies" and isinstance(item.get("version"), str):
                body["version"] = item["version"]
            item = getattr(client, "update_" + singular)(change.target_id, body)
        if change.section == "agent_policies":
            actual_ids[change.source_id] = _text(item.get("id"), "created policy id")
        print(f"Fleet {change.action}d {'agent policy' if singular == 'agent_policy' else 'integration policy'} {body['name']!r}")
    return True
