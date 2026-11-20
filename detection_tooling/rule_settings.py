"""Keep the rule settings analysts change in Kibana as per-rule profile overrides.

Kibana marks a prebuilt rule that someone edited as customized and names the
fields that differ from Elastic's version (``rule_source.customized_fields``,
Kibana 9.1 and later). Those fields' Kibana values are the analyst's settings,
such as a rule name override. Where the rule file and the profile give another
value, the profile gets a per-rule override for the field, so the next push
keeps the setting instead of reverting it, and the profile carries it to every
installation it is pushed to.

Push records each rule's Kibana ``revision`` once Kibana holds what the rule
file and profile give. A rule whose revision is unchanged since then was not
edited in Kibana, so its differences are local changes that were not pushed
yet, and they are left alone.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import ToolError
from .profiles import Profile, dump_profile, validate_profile, write_profile
from .rules import IGNORED_FIELDS, comparable

# Synced by other means, or not part of the rule's content.
NOT_KEPT = frozenset({"exceptions_list", "enabled", "actions", "throttle", *IGNORED_FIELDS})
# Field groups that some Kibana versions name instead of the API fields.
ALIASES = {
    "rule_schedule": ("interval", "from", "to"),
    "data_source": ("index", "data_view_id"),
    "kql_query": ("query", "language", "filters", "saved_id"),
    "eql_query": ("query", "language", "filters", "event_category_override", "tiebreaker_field",
                  "timestamp_field"),
    "esql_query": ("query", "language"),
    "building_block": ("building_block_type",),
}
STATE_HEADER = (
    "# Rule sync state of one Kibana space, written by `sync.py push`: each rule's\n"
    "# Kibana revision when it last matched the rule file and profile.\n"
)


@dataclass(frozen=True)
class RuleSetting:
    rule_id: str
    rule_name: str
    field: str
    local: Any  # what the rule file and profile give
    kibana: Any  # the setting in Kibana


@dataclass
class KibanaSettings:
    settings: list[RuleSetting] = field(default_factory=list)
    cleared: list[RuleSetting] = field(default_factory=list)  # removed in Kibana; a profile can't remove a field
    unnamed: list[str] = field(default_factory=list)  # customized rules whose Kibana doesn't name the fields

    @property
    def is_empty(self) -> bool:
        return not (self.settings or self.cleared or self.unnamed)


def customized_settings(
    local: list[dict[str, Any]],
    remote: dict[str, dict[str, Any]],
    *,
    revisions: dict[str, int] | None = None,
) -> KibanaSettings:
    """The settings of prebuilt rules customized in Kibana that the local rules don't have.

    ``local`` are the local rules' payloads with the profile applied; ``remote``
    Kibana's rules by rule_id. ``revisions`` are the rule revisions push
    recorded; a rule still at its recorded revision is skipped.
    """
    found = KibanaSettings()
    for payload in local:
        rule_id = payload.get("rule_id")
        theirs = remote.get(rule_id) if isinstance(rule_id, str) else None
        if theirs is None:
            continue
        source = theirs.get("rule_source")
        if not isinstance(source, dict) or source.get("type") != "external" or not source.get("is_customized"):
            continue
        if revisions and rule_id in revisions and revisions[rule_id] == theirs.get("revision"):
            continue  # not edited in Kibana since push made it match
        name = str(payload.get("name") or theirs.get("name") or rule_id)
        names = source.get("customized_fields")
        if not isinstance(names, list):
            found.unnamed.append(f"[{rule_id}] {name}")
            continue
        fields: list[str] = []
        for entry in names:
            field_name = entry.get("field_name") if isinstance(entry, dict) else None
            if isinstance(field_name, str):
                fields += ALIASES.get(field_name, (field_name,))
        ours, kibana = comparable(payload), comparable(theirs)
        for key in dict.fromkeys(fields):
            if key in NOT_KEPT or ours.get(key) == kibana.get(key):
                continue
            setting = RuleSetting(rule_id, name, key, copy.deepcopy(payload.get(key)), copy.deepcopy(theirs.get(key)))
            (found.cleared if theirs.get(key) is None else found.settings).append(setting)
    return found


def with_settings(data: dict[str, Any], settings: list[RuleSetting]) -> dict[str, Any]:
    """A copy of the profile with a per-rule override for each setting."""
    result = copy.deepcopy(data)
    rules = result.get("rules") if isinstance(result.get("rules"), dict) else {}
    for setting in settings:
        rules.setdefault(setting.rule_id, {})[setting.field] = copy.deepcopy(setting.kibana)
    if rules:
        result["rules"] = rules
    return result


def _header(text: str) -> str:
    lines = []
    for line in text.splitlines(keepends=True):
        if not line.startswith("#"):
            break
        lines.append(line)
    return "".join(lines)


def _comment_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip().startswith("#")]


def save_settings(profile: Profile, settings: list[RuleSetting], rule_names: dict[str, Any]) -> str | None:
    """Add the settings to the profile file. Returns why it was not written, or None.

    The file is rewritten from its data, keeping its leading comments. When
    that would drop other comments, the file is left as it is.
    """
    data = with_settings(profile.data, settings)
    validate_profile(data)
    text = profile.path.read_text(encoding="utf-8")
    header = _header(text)
    new_text = header + dump_profile(data, rule_names)
    kept = set(_comment_lines(new_text))
    lost = [line for line in _comment_lines(text) if line not in kept]
    if lost:
        return (f"{profile.path} has comments that rewriting it would drop "
                f"(such as {lost[0]!r}); add the overrides below to its rules: yourself")
    write_profile(profile.path, data, overwrite=True, rule_names=rule_names, header=header)
    return None


def overrides_yaml(settings: list[RuleSetting]) -> str:
    """The per-rule overrides for the settings, as profile YAML under rules:."""
    return yaml.safe_dump(with_settings({}, settings), sort_keys=False, allow_unicode=True)


# ---------------------------------------------------------------------------
# Rule revisions recorded by push
# ---------------------------------------------------------------------------
def load_revisions(path: Path) -> dict[str, int]:
    if not path.is_file():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ToolError(f"could not read the rule sync state {path}: {exc}") from None
    revisions = data.get("revisions") if isinstance(data, dict) else None
    if not isinstance(revisions, dict) or not all(
        isinstance(key, str) and type(value) is int for key, value in revisions.items()
    ):
        raise ToolError(f"invalid rule sync state {path}; delete it to start over")
    return dict(revisions)


def record_revisions(path: Path, local: list[dict[str, Any]], remote: dict[str, dict[str, Any]]) -> bool:
    """Record the revision of each rule Kibana now holds as the local rule; True if written.

    Rules that still differ keep their previous record, so a change made in
    Kibana stays one until the next pull.
    """
    from .rules import changed_fields

    revisions = load_revisions(path)
    for payload in local:
        theirs = remote.get(payload.get("rule_id"))
        if theirs is not None and type(theirs.get("revision")) is int and not changed_fields(payload, theirs):
            revisions[payload["rule_id"]] = theirs["revision"]
    from .exceptions import _write

    text = STATE_HEADER + yaml.safe_dump({"revisions": dict(sorted(revisions.items()))}, sort_keys=False)
    if path.is_file() and path.read_text(encoding="utf-8") == text:
        return False
    _write(path, text)
    return True
