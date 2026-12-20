"""Readable descriptions of how a rule field differs between Kibana and local.

Every description reads in push direction: Kibana's current value first, then
the local value that replaces it.
"""

from __future__ import annotations

import difflib
import json
import re
from typing import Any

from .review import GREEN, RED, paint

SHORT = 60  # longer single values are treated as text
LIST_LIMIT = 5  # list items shown per side unless the full diff is requested
NOT_SET = "(not set)"


def _is_short(value: Any) -> bool:
    if value is None or isinstance(value, (bool, int, float)):
        return True
    if isinstance(value, str):
        return "\n" not in value and len(value) <= SHORT
    return False


def _format(value: Any) -> str:
    if value is None:
        return NOT_SET
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str) and re.fullmatch(r"[\w.:@*/+-]+", value):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _as_text(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return value.splitlines()
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False).splitlines()


def _threat_labels(threat: Any) -> list[str]:
    """Flatten MITRE mappings to labels such as 'T1098.001 Additional Cloud Credentials'."""
    labels: list[str] = []
    for entry in threat if isinstance(threat, list) else []:
        if not isinstance(entry, dict):
            continue
        tactic = entry.get("tactic") or {}
        labels.append(f"{tactic.get('id', '?')} {tactic.get('name', '')}".strip())
        for technique in entry.get("technique") or []:
            labels.append(f"{technique.get('id', '?')} {technique.get('name', '')}".strip())
            for sub in technique.get("subtechnique") or []:
                labels.append(f"{sub.get('id', '?')} {sub.get('name', '')}".strip())
    return list(dict.fromkeys(labels))


def _item_label(item: Any) -> str:
    if isinstance(item, dict):
        if "name" in item:
            return f"{item['name']} ({item['type']})" if item.get("type") else str(item["name"])
        if "package" in item:
            integration = f"/{item['integration']}" if item.get("integration") else ""
            return f"{item['package']}{integration} {item.get('version', '')}".strip()
    return item if isinstance(item, str) else json.dumps(item, sort_keys=True, ensure_ascii=False)


def _list_labels(field: str, value: Any) -> list[str] | None:
    """Labels for a list field, or None when the field is not a list of items."""
    if value is None:
        return []
    if field == "threat":
        return _threat_labels(value)
    if not isinstance(value, list):
        return None
    return [_item_label(item) for item in value]


def _list_change(kibana: list[str], local: list[str], full: bool, color: bool) -> list[str] | None:
    added = [item for item in local if item not in kibana]
    removed = [item for item in kibana if item not in local]
    if not added and not removed:
        return None  # same items; let the text view explain the difference
    marked = [f"+ {item}" for item in added] + [f"- {item}" for item in removed]
    inline = "  ".join(f"{mark[0]}{mark[2:]}" for mark in marked)
    if len(inline) <= SHORT:
        return ["  ".join(paint(f"{mark[0]}{mark[2:]}", GREEN if mark[0] == "+" else RED, color)
                          for mark in marked)]
    summary = ", ".join(part for part in (
        f"{len(added)} added" if added else "", f"{len(removed)} removed" if removed else "",
    ) if part)
    lines = [summary]
    for sign, items in (("+", added), ("-", removed)):
        shown = items if full else items[:LIST_LIMIT]
        lines += [paint(f"{sign} {item}", GREEN if sign == "+" else RED, color) for item in shown]
        if len(shown) < len(items):
            lines.append(f"{sign} ... {len(items) - len(shown)} more")
    return lines


def _text_change(kibana: Any, local: Any, full: bool, color: bool) -> list[str]:
    before, after = _as_text(kibana), _as_text(local)
    diff = list(difflib.unified_diff(before, after, lineterm="", n=1))[2:]
    added = sum(1 for line in diff if line.startswith("+"))
    removed = sum(1 for line in diff if line.startswith("-"))
    def lines(count: int) -> str:
        return f"{count} line{'s' if count != 1 else ''}"

    if kibana is None:
        summary = f"added ({lines(len(after))})"
    elif local is None:
        summary = "removed"
    elif added == removed:
        summary = f"{lines(added)} changed"
    else:
        summary = f"{lines(added)} added, {removed} removed"
    if not full:
        return [summary]
    body: list[str] = []
    for line in diff:
        if not line.startswith("@@"):
            rendered = f"{line[:1]} {line[1:]}".rstrip()
            if line.startswith(("+", "-")):
                rendered = paint(rendered, GREEN if line[0] == "+" else RED, color)
            body.append(rendered)
        elif body:
            body.append("...")  # gap between separate hunks
    return [summary, *body]


def describe_value(value: Any, *, full: bool = False, color: bool = False) -> list[str]:
    """Describe a value that push sets where nothing was set before."""
    if _is_short(value):
        return [paint(_format(value), GREEN, color)]
    labels = _list_labels("", value)
    if labels is not None:
        inline = ", ".join(labels)
        if len(inline) <= SHORT:
            return [paint(inline, GREEN, color)]
        shown = labels if full else labels[:LIST_LIMIT]
        lines = [f"{len(labels)} items", *(paint(f"+ {label}", GREEN, color) for label in shown)]
        if len(shown) < len(labels):
            lines.append(f"+ ... {len(labels) - len(shown)} more")
        return lines
    return _text_change(None, value, full, color)


def describe_change(
    field: str, kibana: Any, local: Any, *, full: bool = False, color: bool = False,
) -> list[str]:
    """Describe one field's change from Kibana's value to the local value.

    The first line is a short summary; further lines add detail. With
    ``full`` set, text fields include a unified diff and lists show every item.
    """
    if _is_short(kibana) and _is_short(local):
        return [f"{paint(_format(kibana), RED, color)} -> {paint(_format(local), GREEN, color)}"]
    if isinstance(kibana, list) and isinstance(local, list):
        def key(item: Any) -> str:
            return json.dumps(item, sort_keys=True)

        if sorted(map(key, kibana)) == sorted(map(key, local)):
            return ["same items in a different order"]
    kibana_labels, local_labels = _list_labels(field, kibana), _list_labels(field, local)
    if kibana_labels is not None and local_labels is not None:
        lines = _list_change(kibana_labels, local_labels, full, color)
        if lines:
            return lines
    if isinstance(kibana, dict) and isinstance(local, dict):
        if len(json.dumps(kibana)) <= SHORT and len(json.dumps(local)) <= SHORT:
            return [f"{paint(_format(kibana), RED, color)} -> {paint(_format(local), GREEN, color)}"]
    return _text_change(kibana, local, full, color)
