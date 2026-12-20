"""Bring a rule profile up to date with what analysts changed in Kibana since the last push.

``build_profile.py --update`` compares three things for each rule: what the
profile gives (applied to the rule file), what Kibana holds, and what Kibana
held after the last push, which push records per space (rule_settings.RuleState):

* **Unchanged in Kibana since the push:** the profile is left alone, even where
  it differs; that's a profile change not pushed yet.
* **Changed in Kibana only:** the rule's per-rule override takes Kibana's
  value, or is dropped where the rest of the profile already gives it.
* **Changed on both sides:** returned as a conflict, for the caller to ask.
* **Not recorded by a push:** left alone and counted, as nothing says who
  changed it. A rule that appeared in Kibana after the last push counts as
  changed in Kibana.

This covers enabled states, and the settings of prebuilt rules that Kibana
marks as customized or that the profile overrides per rule. Only per-rule
overrides change: defaults, match entries, the order of the rules and the
file's header stay as they are.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import ToolError
from .profiles import apply_profile, dump_profile, is_enabled, validate_profile, write_profile
from .rule_settings import NOT_KEPT, RuleSetting, RuleState, customized_fields, customized_settings, fingerprint
from .rules import comparable


@dataclass(frozen=True)
class Change:
    rule_id: str
    rule_name: str
    field: str
    profile: Any  # what the profile gives now
    kibana: Any  # Kibana's value, which the profile takes
    note: str = ""


@dataclass
class UpdatePlan:
    changes: list[Change] = field(default_factory=list)
    conflicts: list[Change] = field(default_factory=list)  # changed in Kibana and locally since the push
    unpushed: set[str] = field(default_factory=set)  # rules enabled or disabled in the profile, not pushed yet
    unrecorded: set[str] = field(default_factory=set)  # rules that differ, which no push recorded
    cleared: list[RuleSetting] = field(default_factory=list)  # fields removed in Kibana
    unnamed: list[str] = field(default_factory=list)  # customized rules whose Kibana doesn't name the fields
    recorded: bool = True  # whether a push recorded this space at all


def _catalog(local: dict[str, dict[str, Any]], snapshot: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Each rule as the profile applies to it: its rule file, else Kibana's copy without its state."""
    catalog = {rule_id: {key: value for key, value in rule.items() if key != "enabled"}
               for rule_id, rule in snapshot.items()}
    catalog.update(local)
    return copy.deepcopy(catalog)


def _effective(catalog: dict[str, dict[str, Any]], data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    payloads = copy.deepcopy(list(catalog.values()))
    apply_profile(payloads, data)
    return dict(zip(catalog, payloads, strict=True))


def _overridden(data: dict[str, Any]) -> dict[str, list[str]]:
    """The API fields each rule's per-rule override sets, apart from those synced in other ways."""
    fields: dict[str, list[str]] = {}
    for rule_id, overrides in (data.get("rules") or {}).items():
        names = ["tags" if key == "tags_append" else key for key in overrides]
        fields[rule_id] = [name for name in dict.fromkeys(names) if name not in NOT_KEPT]
    return fields


def plan_update(
    data: dict[str, Any],
    local: dict[str, dict[str, Any]],
    snapshot: dict[str, dict[str, Any]],
    state: RuleState,
) -> UpdatePlan:
    """What the profile ``data`` takes from Kibana's rules (``snapshot``, by rule_id).

    ``local`` are the rule files' payloads by rule_id, without the profile.
    """
    plan = UpdatePlan(recorded=not state.is_empty)
    catalog = _catalog(local, snapshot)
    effective = _effective(catalog, data)

    def name(rule_id: str) -> str:
        return str(effective[rule_id].get("name") or rule_id) if rule_id in effective else rule_id

    def new_in_kibana(rule_id: str) -> bool:
        return bool(state.enabled) and rule_id not in state.enabled

    for rule_id, theirs in sorted(snapshot.items()):
        ours, kibana = is_enabled(effective[rule_id]), theirs.get("enabled") is True
        if ours == kibana:
            continue
        if new_in_kibana(rule_id):
            plan.changes.append(Change(rule_id, name(rule_id), "enabled", ours, kibana, "new in Kibana"))
        elif rule_id not in state.enabled:
            plan.unrecorded.add(rule_id)
        elif state.enabled[rule_id] == kibana:
            if rule_id in local:  # push doesn't manage the others
                plan.unpushed.add(rule_id)
        else:
            plan.changes.append(Change(rule_id, name(rule_id), "enabled", ours, kibana))
    for rule_id in sorted(state.enabled.keys() - snapshot.keys()):
        if rule_id in local and is_enabled(effective[rule_id]):
            plan.changes.append(Change(rule_id, name(rule_id), "enabled", True, False, "deleted in Kibana"))

    found = customized_settings([effective[rule_id] for rule_id in sorted(local) if rule_id in snapshot],
                                snapshot, revisions=state.revisions, overridden=_overridden(data))
    for setting in found.settings:
        rule_id = setting.rule_id
        change = Change(rule_id, setting.rule_name, setting.field, setting.local, setting.kibana)
        if rule_id in state.revisions:
            # Kibana's revision moved on since the push. Did the rule file or profile change too?
            recorded = state.content.get(rule_id)
            local_changed = recorded is not None and recorded != fingerprint(effective[rule_id])
            if setting.field in customized_fields(snapshot[rule_id]):
                (plan.conflicts if local_changed else plan.changes).append(change)
            elif not local_changed:
                plan.changes.append(change)  # reverted to Elastic's in Kibana
            # Otherwise Kibana has Elastic's value, and the profile's may be the change not pushed yet.
        elif new_in_kibana(rule_id):
            plan.changes.append(Change(rule_id, setting.rule_name, setting.field, setting.local, setting.kibana,
                                       "new in Kibana"))
        else:
            plan.unrecorded.add(rule_id)
    plan.cleared, plan.unnamed = found.cleared, found.unnamed
    return plan


def _same(field_name: str, payload: dict[str, Any], value: Any) -> bool:
    """Whether the payload already has this value for the field, as push compares it."""
    if field_name == "enabled":
        return is_enabled(payload) == value
    return comparable(payload).get(field_name) == comparable({**payload, field_name: value}).get(field_name)


def updated_profile(data: dict[str, Any], changes: list[Change], local: dict[str, dict[str, Any]],
                    snapshot: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """A copy of the profile with the changes in its per-rule overrides, and nothing else changed."""
    result = copy.deepcopy(data)
    rules = result.get("rules") if isinstance(result.get("rules"), dict) else {}
    was_sorted = list(rules) == sorted(rules)
    catalog = _catalog(local, snapshot)
    for change in changes:
        current = rules.get(change.rule_id, {})
        replaced = {change.field} | ({"tags_append"} if change.field == "tags" else set())
        without = {key: value for key, value in current.items() if key not in replaced}
        trial = {**result, "rules": {**rules, change.rule_id: without}}
        base = catalog.get(change.rule_id, {"rule_id": change.rule_id})
        if _same(change.field, _effective({change.rule_id: base}, trial)[change.rule_id], change.kibana):
            overrides = without  # the rest of the profile already gives Kibana's value
        else:
            # Keep the field where it was in the rule's overrides.
            overrides = {key: value for key, value in current.items() if key not in replaced - {change.field}}
            overrides[change.field] = copy.deepcopy(change.kibana)
        if overrides:
            rules[change.rule_id] = overrides
        else:
            rules.pop(change.rule_id, None)
    if was_sorted:
        rules = dict(sorted(rules.items()))
    if rules or "rules" in result:
        result["rules"] = rules
    validate_profile(result)
    return result


# ---------------------------------------------------------------------------
# Writing the profile in place
# ---------------------------------------------------------------------------
def _header(text: str) -> str:
    lines = []
    for line in text.splitlines(keepends=True):
        if not line.startswith("#"):
            break
        lines.append(line)
    return "".join(lines)


def _inline_comment(line: str) -> str | None:
    """The comment that ends a YAML line, outside quotes, if any."""
    quote = None
    for index, char in enumerate(line):
        if quote:
            quote = None if char == quote else quote
        elif char in "'\"":
            quote = char
        elif char == "#" and (index == 0 or line[index - 1] in " \t"):
            return line[index:].strip()
    return None


def _hand_comments(text: str, rule_ids: set[str]) -> list[str]:
    """Comments a rewrite would have to keep: all but the rule names written next to rule keys."""
    comments = []
    for line in text.splitlines():
        comment = _inline_comment(line)
        if comment is None:
            continue
        key = re.match(r"\s*['\"]?([^'\":#]+?)['\"]?\s*:", line)
        if not line.lstrip().startswith("#") and key and key.group(1) in rule_ids:
            continue  # the rule's name, written again from the rule
        comments.append(comment)
    return comments


def write_updated(path: Path, data: dict[str, Any], rule_names: dict[str, Any]) -> None:
    """Rewrite the profile with its header and rule-name comments; refuse to drop other comments."""
    text = path.read_text(encoding="utf-8")
    header = _header(text)
    new_text = header + dump_profile(data, rule_names)
    rule_ids = set(data.get("rules") or {})
    kept = set(_hand_comments(new_text, rule_ids))
    lost = [comment for comment in _hand_comments(text, rule_ids | set(rule_names)) if comment not in kept]
    if lost:
        raise ToolError(f"{path} has comments that rewriting it would drop (such as {lost[0]!r}); "
                        "move them into the header at the top of the file, or make the changes above yourself")
    write_profile(path, data, overwrite=True, rule_names=rule_names, header=header)
