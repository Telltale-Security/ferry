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
    unknown = set(profile) - {"schema_version", "name", "description", *SECTIONS}
    if unknown:
        raise ToolError("Fleet profile has unknown keys: " + ", ".join(sorted(map(str, unknown))))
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


@dataclass
class PullResult:
    path: Path
    agents: int
    packages: int
    secrets: bool = False

    def describe(self) -> list[str]:
        lines = [f"Fleet profile: {self.path}",
                 f"  {self.agents} agent policies, {self.packages} integration policies; local edits retained."]
        if self.secrets:
            lines.append("  Opaque or masked secrets were redacted; destination secrets are preserved on push.")
        return lines


def pull_profile(client: Any, path: Path) -> PullResult:
    """Pull the complete remote policy set and retain conflicting local edits."""
    path = Path(path)
    remote = _snapshot(client)
    merged = copy.deepcopy(remote)
    baseline_path = path.with_name(path.name + ".remote.yml")
    if path.exists():
        local = load_profile(path)
        baseline = load_profile(baseline_path) if baseline_path.exists() else {"schema_version": 1, **{key: [] for key in SECTIONS}}
        merged = {**local, "schema_version": 1}
        for section in SECTIONS:
            old = {item["id"]: item for item in baseline[section]}
            remotes = {item["id"]: item for item in remote[section]}
            locals_ = {item["id"]: item for item in local[section]}
            values = []
            for identifier in dict.fromkeys([*remotes, *locals_]):
                if identifier not in locals_:
                    values.append(copy.deepcopy(remotes[identifier]))
                elif identifier not in remotes:
                    values.append(copy.deepcopy(locals_[identifier]))
                else:
                    values.append(_three_way(old.get(identifier, _MISSING), remotes[identifier], locals_[identifier]))
            merged[section] = sorted(values, key=lambda item: (item["name"].lower(), item["id"]))
    merged = _validate(merged)
    _atomic_yaml(path, merged, header=True)
    _atomic_yaml(baseline_path, remote)
    return PullResult(path, len(merged["agent_policies"]), len(merged["package_policies"]), _contains_secret(merged))


@dataclass
class FleetChange:
    section: str
    action: str
    source_id: str
    target_id: str
    body: dict[str, Any]
    before: dict[str, Any] | None


@dataclass
class FleetPlan:
    changes: list[FleetChange] = field(default_factory=list)
    agent_ids: dict[str, str] = field(default_factory=dict)
    unchanged: int = 0

    @property
    def is_empty(self) -> bool:
        return not self.changes

    def describe(self) -> list[str]:
        lines = ["Fleet policies (complementary merge; local profile values win conflicts):"]
        for change in self.changes:
            kind = "agent policy" if change.section == "agent_policies" else "integration policy"
            name = change.body["name"]
            changed = ""
            if change.before is not None:
                fields = sorted(key for key in change.body if change.body.get(key) != change.before.get(key))
                changed = "; fields: " + ", ".join(fields)
            lines.append(f"  {change.action.capitalize()} {kind} {name!r} [{change.target_id}]{changed}")
        lines.append(f"  {len(self.changes)} change(s), {self.unchanged} unchanged; unrelated policies remain in Fleet.")
        return lines


def _choose_agent(local: dict[str, Any], remote: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    if local["id"] in remote:
        return remote[local["id"]]
    matches = [item for item in remote.values() if item["name"] == local["name"]]
    if len(matches) > 1:
        raise ToolError(f"ambiguous Fleet agent policy name: {local['name']!r}")
    return matches[0] if matches else None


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


def plan_push(client: Any, profile: dict[str, Any] | Path) -> FleetPlan:
    """Resolve identities and dependencies before allowing any policy writes."""
    local = load_profile(profile) if isinstance(profile, (Path, str)) else _validate(profile)
    remote_agents = client.agent_policies()
    remote_packages = client.package_policies()
    plan = FleetPlan()
    targets = set()

    def add(section: str, policy: dict[str, Any], existing: dict[str, Any] | None, desired: dict[str, Any]) -> None:
        target_id = existing["id"] if existing is not None else policy["id"]
        if (section, target_id) in targets:
            raise ToolError("multiple local Fleet policies resolve to the same destination policy")
        targets.add((section, target_id))
        before = _editable(existing, section) if existing is not None else None
        body = merge_settings(before, desired) if before is not None else copy.deepcopy(desired)
        if _contains_marker(body):
            raise ToolError(f"Fleet policy {policy['name']!r} has a redacted secret without a destination value; supply it locally")
        if before == body:
            plan.unchanged += 1
            return
        if existing is not None and (existing.get("is_managed") or existing.get("is_preconfigured")):
            raise ToolError(f"Fleet policy {policy['name']!r} is managed or preconfigured and cannot be changed")
        if before is None:
            if _contains_secret(body):
                raise ToolError(f"Fleet policy {policy['name']!r} contains redacted secrets; supply them locally before creating it")
            if section == "package_policies" and body.get("namespace") == "":
                pass  # Fleet accepts empty integration namespace to inherit its parent.
            else:
                _text(body.get("namespace"), "new policy namespace")
        plan.changes.append(FleetChange(section, "create" if before is None else "update", policy["id"], target_id, body, before))

    for policy in local["agent_policies"]:
        existing = _choose_agent(policy, remote_agents)
        destination = existing["id"] if existing is not None else policy["id"]
        plan.agent_ids[policy["id"]] = destination
        desired = _editable(policy, "agent_policies")
        collisions = [item for item in remote_agents.values() if item["name"] == policy["name"] and item["id"] != destination]
        if collisions:
            raise ToolError(f"Fleet agent policy name already belongs to another policy: {policy['name']!r}")
        add("agent_policies", policy, existing, desired)

    installed = client.installed_packages() if local["package_policies"] else {}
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
        existing = remote_packages.get(policy["id"])
        candidates = [item for item in remote_packages.values() if item["name"] == policy["name"]
                      and item.get("package", {}).get("name") == desired["package"]["name"]
                      and set(_members(item)) & set(mapped)]
        if existing is not None:
            if existing.get("package", {}).get("name") != desired["package"]["name"]:
                raise ToolError(f"Fleet integration ID collision for {policy['name']!r}")
            if not set(_members(existing)) & set(mapped):
                raise ToolError(f"Fleet integration ID {policy['id']!r} belongs to a different agent policy")
        elif len(candidates) > 1:
            raise ToolError(f"ambiguous Fleet integration policy name and parent: {policy['name']!r}")
        elif candidates:
            existing = candidates[0]
        if existing is None and any(item["name"] == policy["name"] for item in remote_packages.values()):
            raise ToolError(f"Fleet integration name already exists under another agent policy: {policy['name']!r}")
        if existing is not None and any(item["name"] == policy["name"] and item["id"] != existing["id"] for item in remote_packages.values()):
            raise ToolError(f"Fleet integration name already belongs to another policy: {policy['name']!r}")
        previous_count = len(plan.changes)
        add("package_policies", policy, existing, desired)
        package = desired["package"]
        if len(plan.changes) != previous_count and _version(installed.get(package["name"])) != package["version"]:
            raise ToolError(f"Fleet integration {package['name']!r} version {package['version']!r} must already be installed in the destination")
    _preflight_references(client, plan.changes)
    return plan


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
        if existing is not None and (existing.get("is_managed") or existing.get("is_preconfigured")):
            raise ToolError("Fleet policy became managed since review; rerun push")
    _preflight_references(client, plan.changes)
    if any(change.section == "package_policies" for change in plan.changes):
        installed = client.installed_packages()
        for change in plan.changes:
            if change.section == "package_policies":
                package = change.body["package"]
                if _version(installed.get(package["name"])) != package["version"]:
                    raise ToolError("Fleet installed packages changed since review; rerun push")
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
            if item.get("is_managed") or item.get("is_preconfigured"):
                raise ToolError("Fleet policy became managed while applying the plan; push stopped")
            if change.section == "package_policies" and isinstance(item.get("version"), str):
                body["version"] = item["version"]
            item = getattr(client, "update_" + singular)(change.target_id, body)
        if change.section == "agent_policies":
            actual_ids[change.source_id] = _text(item.get("id"), "created policy id")
        print(f"Fleet {change.action}d {'agent policy' if singular == 'agent_policy' else 'integration policy'} {body['name']!r}")
    return True
