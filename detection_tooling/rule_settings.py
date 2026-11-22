"""Keep the rule settings analysts change in Kibana as per-rule profile overrides.

Kibana marks a prebuilt rule that someone edited as customized and names the
fields that differ from Elastic's version (``rule_source.customized_fields``,
Kibana 9.1 and later). Those fields' Kibana values are the analyst's settings,
such as a rule name override. Where the rule file and the profile give another
value, ``build_profile.py`` adds a per-rule override for the field to the
profile, so the next push keeps the setting instead of reverting it, and the
profile carries it to every installation it is pushed to. ``sync.py pull``
only reports them; build_profile.py is the only command that writes profiles.

Push records each rule's Kibana ``revision`` once Kibana holds what the rule
file and profile give. A rule whose revision is unchanged since then was not
edited in Kibana, so pull doesn't report its differences: they are local
changes that were not pushed yet.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import ToolError
from .profiles import canonical_hash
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
    "# enabled state after the push and, where Kibana held what the rule file and\n"
    "# profile give, its Kibana revision and a fingerprint of that content.\n"
    "# build_profile.py --update uses it to tell changes made in Kibana from yours.\n"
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
    overridden: dict[str, list[str]] | None = None,
) -> KibanaSettings:
    """The settings of prebuilt rules customized in Kibana that the local rules don't have.

    ``local`` are the local rules' payloads with the profile applied; ``remote``
    Kibana's rules by rule_id. ``revisions`` are the rule revisions push
    recorded; a rule still at its recorded revision is skipped. ``overridden``
    names, by rule_id, fields the profile sets for that rule: they're compared
    even when Kibana doesn't mark them customized, so a setting an analyst
    reverted to Elastic's counts too.
    """
    found = KibanaSettings()
    for payload in local:
        rule_id = payload.get("rule_id")
        theirs = remote.get(rule_id) if isinstance(rule_id, str) else None
        if theirs is None:
            continue
        source = theirs.get("rule_source")
        extra = list((overridden or {}).get(rule_id, ()))
        if not isinstance(source, dict) or source.get("type") != "external" \
                or not (source.get("is_customized") or extra):
            continue
        if revisions and rule_id in revisions and revisions[rule_id] == theirs.get("revision"):
            continue  # not edited in Kibana since push made it match
        name = str(payload.get("name") or theirs.get("name") or rule_id)
        names = source.get("customized_fields")
        if not isinstance(names, list):
            if source.get("is_customized"):
                found.unnamed.append(f"[{rule_id}] {name}")
            if not extra:
                continue
            names = []
        fields = extra + customized_fields(theirs)
        ours, kibana = comparable(payload), comparable(theirs)
        for key in dict.fromkeys(fields):
            if key in NOT_KEPT or ours.get(key) == kibana.get(key):
                continue
            setting = RuleSetting(rule_id, name, key, copy.deepcopy(payload.get(key)), copy.deepcopy(theirs.get(key)))
            (found.cleared if theirs.get(key) is None else found.settings).append(setting)
    return found


def customized_fields(rule: dict[str, Any]) -> list[str]:
    """The API fields Kibana says differ from Elastic's version of a prebuilt rule."""
    source = rule.get("rule_source")
    names = source.get("customized_fields") if isinstance(source, dict) else None
    fields: list[str] = []
    for entry in names if isinstance(names, list) else []:
        field_name = entry.get("field_name") if isinstance(entry, dict) else None
        if isinstance(field_name, str):
            fields += ALIASES.get(field_name, (field_name,))
    return fields


def with_settings(data: dict[str, Any], settings: list[RuleSetting]) -> dict[str, Any]:
    """A copy of the profile with a per-rule override for each setting."""
    result = copy.deepcopy(data)
    rules = result.get("rules") if isinstance(result.get("rules"), dict) else {}
    for setting in settings:
        rules.setdefault(setting.rule_id, {})[setting.field] = copy.deepcopy(setting.kibana)
    if rules:
        result["rules"] = rules
    return result


def overrides_yaml(settings: list[RuleSetting]) -> str:
    """The per-rule overrides for the settings, as profile YAML under rules:."""
    return yaml.safe_dump(with_settings({}, settings), sort_keys=False, allow_unicode=True)


# ---------------------------------------------------------------------------
# What push left in Kibana
# ---------------------------------------------------------------------------
def fingerprint(payload: dict[str, Any]) -> str:
    """A short digest of a rule's content as push compares it, without its exception attachments."""
    content = comparable(payload)
    content.pop("exceptions_list", None)  # push keeps Kibana's attachments; exception files sync them
    return canonical_hash(content)[:16]


@dataclass
class RuleState:
    """What one Kibana space held after the last push, by rule_id.

    ``enabled`` holds every Kibana rule's enabled state. ``revisions`` and
    ``content`` are only recorded for local rules whose content Kibana held as
    the rule file and profile give: Kibana's revision then, and the
    fingerprint of that content.
    """

    enabled: dict[str, bool] = field(default_factory=dict)
    revisions: dict[str, int] = field(default_factory=dict)
    content: dict[str, str] = field(default_factory=dict)

    @property
    def is_empty(self) -> bool:
        return not (self.enabled or self.revisions)

    @classmethod
    def load(cls, path: Path) -> RuleState:
        if not path.is_file():
            return cls()
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise ToolError(f"could not read the rule sync state {path}: {exc}") from None
        invalid = ToolError(f"invalid rule sync state {path}; delete it to start over")
        if not isinstance(data, dict):
            raise invalid
        state = cls()
        legacy = data.get("revisions")  # written before push recorded enabled states
        if legacy is not None:
            if not isinstance(legacy, dict) or not all(
                isinstance(key, str) and type(value) is int for key, value in legacy.items()
            ):
                raise invalid
            state.revisions.update(legacy)
        rules = data.get("rules")
        if rules is not None and not isinstance(rules, dict):
            raise invalid
        for rule_id, record in (rules or {}).items():
            if not isinstance(rule_id, str) or not isinstance(record, dict):
                raise invalid
            enabled, revision, content = record.get("enabled"), record.get("revision"), record.get("content")
            if ((enabled is not None and type(enabled) is not bool) or (revision is not None and type(revision) is not int)
                    or (content is not None and not isinstance(content, str))):
                raise invalid
            if enabled is not None:
                state.enabled[rule_id] = enabled
            if revision is not None:
                state.revisions[rule_id] = revision
            if content is not None:
                state.content[rule_id] = content
        return state

    def record(self, local: list[dict[str, Any]], remote: dict[str, dict[str, Any]]) -> None:
        """Record Kibana's complete set of rules after a push.

        Local rules that still differ from Kibana keep their previous content
        record, so a change made in Kibana stays one until it's taken in.
        """
        from .rules import changed_fields

        self.enabled = {rule_id: rule["enabled"] for rule_id, rule in remote.items()
                        if type(rule.get("enabled")) is bool}
        self.revisions = {rule_id: value for rule_id, value in self.revisions.items() if rule_id in remote}
        self.content = {rule_id: value for rule_id, value in self.content.items() if rule_id in remote}
        for payload in local:
            theirs = remote.get(payload.get("rule_id"))
            if theirs is not None and type(theirs.get("revision")) is int and not changed_fields(payload, theirs):
                self.revisions[payload["rule_id"]] = theirs["revision"]
                self.content[payload["rule_id"]] = fingerprint(payload)

    def render(self) -> str:
        rules: dict[str, dict[str, Any]] = {}
        for rule_id in sorted(self.enabled.keys() | self.revisions.keys() | self.content.keys()):
            record: dict[str, Any] = {}
            if rule_id in self.enabled:
                record["enabled"] = self.enabled[rule_id]
            if rule_id in self.revisions:
                record["revision"] = self.revisions[rule_id]
            if rule_id in self.content:
                record["content"] = self.content[rule_id]
            rules[rule_id] = record
        return STATE_HEADER + yaml.safe_dump({"rules": rules}, sort_keys=False, default_flow_style=None, width=200)

    def save(self, path: Path) -> bool:
        """Write the state; True if it changed."""
        from .exceptions import _write

        text = self.render()
        if path.is_file() and path.read_text(encoding="utf-8") == text:
            return False
        _write(path, text)
        return True


def record_push(path: Path, local: list[dict[str, Any]], remote: dict[str, dict[str, Any]]) -> bool:
    """Record what Kibana holds after a push in the space's rule state; True if it changed."""
    state = RuleState.load(path)
    state.record(local, remote)
    return state.save(path)
