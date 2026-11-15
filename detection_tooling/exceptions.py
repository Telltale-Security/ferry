"""Sync the exception lists attached to Kibana rules with local YAML files.

One file per exception list holds the list, the rules it is attached to, and
its items, in Kibana's API format. Only Kibana's internal fields (object ids
and version tokens) are left out, so the files keep everything needed to
recreate the exceptions, including os_types and who made each item and when.
(Elastic's detection-rules TOML exception format drops those fields.)

Sync model: every list and item in a file keeps the ``updated_at`` that Kibana
reported when it was last synced. Comparing that with Kibana's current value
tells which side changed since then:

* Pull takes Kibana's version of everything that changed in Kibana, adds new
  lists and items, drops items deleted in Kibana, and keeps local changes that
  were not pushed yet.
* Push creates lists and items that exist only locally and updates the ones
  changed locally. It skips, and reports, anything changed or deleted in Kibana
  since the last sync, so it never overwrites work done in Kibana, and it never
  deletes anything. It attaches each list to the rules named in its file.
  Afterwards it records Kibana's new timestamps in the files.

So a pull or push straight after either one finds nothing to do. When both
sides changed the same item, Kibana's version wins.

Exceptions belong to one Kibana space, so by default each Kibana host and
space gets its own directory.
"""

from __future__ import annotations

import copy
import os
import re
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from . import ToolError
from .config import Config

# Kibana internals that differ between instances or change on every save.
INTERNAL_FIELDS = frozenset({"id", "_version", "tie_breaker_id", "version", "immutable"})
LIST_ORDER = (
    "list_id", "name", "type", "namespace_type", "description", "os_types", "tags", "meta",
    "created_at", "created_by", "updated_at", "updated_by",
)
ITEM_ORDER = (
    "item_id", "name", "description", "type", "entries", "os_types", "tags", "expire_time",
    "comments", "meta", "list_id", "namespace_type", "created_at", "created_by", "updated_at", "updated_by",
)
# The fields that make up a list's or item's content; the rest is bookkeeping.
LIST_CONTENT = ("name", "description", "type", "os_types", "tags", "meta")
ITEM_CONTENT = ("name", "description", "type", "entries", "os_types", "tags", "expire_time", "meta")
HEADER = (
    "# Exception list synced with Kibana by `sync.py pull` and `sync.py push`.\n"
    "# Keep the created_at and updated_at values when editing: they record the\n"
    "# last sync, so changes made in Kibana since then are never overwritten.\n"
)

ListKey = tuple[str, str]  # (list_id, namespace_type)


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._") or "_"


def default_directory(config: Config) -> Path:
    """exceptions/<Kibana host>/<space> inside the explicit workspace."""
    if config.kibana_url:
        host = urlsplit(config.kibana_url).hostname or config.kibana_url
    elif config.cloud_id:
        host = config.cloud_id.split(":", 1)[0]
    else:
        host = "kibana"
    return config.workspace.exceptions / _safe_name(host) / _safe_name(config.kibana_space or "default")


def attached_lists(rules: dict[str, dict[str, Any]]) -> dict[ListKey, list[dict[str, str]]]:
    """Map each exception list attached to a rule to the rules using it."""
    attached: dict[ListKey, list[dict[str, str]]] = {}
    for rule in rules.values():
        for reference in rule.get("exceptions_list") or []:
            if not isinstance(reference, dict) or not reference.get("list_id"):
                continue
            key = (reference["list_id"], reference.get("namespace_type") or "single")
            users = attached.setdefault(key, [])
            if not any(user["rule_id"] == rule["rule_id"] for user in users):
                users.append({"rule_id": rule["rule_id"], "name": str(rule.get("name") or "")})
    for users in attached.values():
        users.sort(key=lambda user: (user["name"].lower(), user["rule_id"]))
    return dict(sorted(attached.items()))


def references(exceptions_list: Any, key: ListKey) -> bool:
    """Whether a rule's exceptions_list refers to the list."""
    return any(
        isinstance(reference, dict)
        and reference.get("list_id") == key[0]
        and (reference.get("namespace_type") or "single") == key[1]
        for reference in exceptions_list or []
    )


# ---------------------------------------------------------------------------
# Content comparison
# ---------------------------------------------------------------------------
def _value(data: dict[str, Any], key: str) -> Any:
    value = data.get(key)
    if key in ("os_types", "tags", "entries"):
        return value or []
    if key == "description":
        return value or ""
    if key == "meta":
        return value or None
    return value


def _comments(data: dict[str, Any]) -> list[str]:
    return [comment.get("comment") for comment in data.get("comments") or [] if isinstance(comment, dict)]


def list_content(container: dict[str, Any]) -> dict[str, Any]:
    return {key: _value(container, key) for key in LIST_CONTENT}


def item_content(item: dict[str, Any]) -> dict[str, Any]:
    # Kibana gives pushed comments new ids, authors and dates; compare the text.
    return {**{key: _value(item, key) for key in ITEM_CONTENT}, "comments": sorted(map(str, _comments(item)))}


def _list_push_fields(local: dict[str, Any], kibana: dict[str, Any]) -> list[str]:
    return [key for key in LIST_CONTENT if _value(local, key) != _value(kibana, key)]


def _item_push_fields(local: dict[str, Any], kibana: dict[str, Any]) -> list[str]:
    fields = [key for key in ITEM_CONTENT if _value(local, key) != _value(kibana, key)]
    # Comments can only be added; extra comments in Kibana need no push.
    if Counter(_comments(local)) - Counter(_comments(kibana)):
        fields.append("comments")
    return fields


def _strip(data: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in data.items() if key not in INTERNAL_FIELDS}


def _synced_unchanged(local: dict[str, Any], kibana: dict[str, Any]) -> bool:
    """Kibana's copy is the one this local copy was last synced with."""
    return bool(local.get("updated_at")) and local.get("updated_at") == kibana.get("updated_at")


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------
@dataclass
class LocalList:
    path: Path
    document: dict[str, Any]  # {"list": ..., "rules": [...], "items": [...]}

    @property
    def name(self) -> str:
        return str(self.document["list"]["name"])


def _check(data: Any) -> tuple[list[str], ListKey | None]:
    """Problems in one file's content, and the list it holds."""
    if not isinstance(data, dict) or not isinstance(data.get("list"), dict):
        return ["must be a mapping with list, rules and items"], None
    container = data["list"]
    problems = []
    for key in ("list_id", "name", "type"):
        if not isinstance(container.get(key), str) or not container[key].strip():
            problems.append(f"list.{key} must be a non-empty string")
    if not isinstance(container.get("description", ""), str):
        problems.append("list.description must be a string")
    namespace = container.get("namespace_type") or "single"
    if namespace not in ("single", "agnostic"):
        problems.append("list.namespace_type must be single or agnostic")
    rules = data.get("rules") or []
    if not isinstance(rules, list) or not all(
        isinstance(rule, dict) and isinstance(rule.get("rule_id"), str) and rule["rule_id"] for rule in rules
    ):
        problems.append("rules must be a list of entries with a rule_id")
    items = data.get("items") or []
    if not isinstance(items, list):
        return [*problems, "items must be a list"], None
    seen: set[str] = set()
    for number, item in enumerate(items, start=1):
        where = f"item {number}"
        if not isinstance(item, dict):
            problems.append(f"{where} must be a mapping")
            continue
        item_id = item.get("item_id")
        if not isinstance(item_id, str) or not item_id.strip():
            problems.append(f"{where} needs an item_id (any unique string)")
        elif item_id in seen:
            problems.append(f"{where}: item_id {item_id} is used twice")
        else:
            seen.add(item_id)
        if not isinstance(item.get("name"), str) or not item["name"].strip():
            problems.append(f"{where} needs a name")
        if not isinstance(item.get("description", ""), str):
            problems.append(f"{where}: description must be a string")
        if not isinstance(item.get("entries"), list) or not item["entries"]:
            problems.append(f"{where} needs at least one entry")
        for key, expected in (("list_id", container.get("list_id")), ("namespace_type", namespace)):
            if item.get(key) not in (None, expected):
                problems.append(f"{where}: {key} {item[key]!r} does not match the list ({expected!r})")
    key = (container["list_id"], namespace) if not problems else None
    return problems, key


def load_local_lists(directory: Path) -> dict[ListKey, LocalList]:
    """Every exception file in the directory; invalid files stop the sync."""
    if not directory.is_dir():
        return {}
    found: dict[ListKey, LocalList] = {}
    problems: list[str] = []
    for path in sorted(directory.glob("*.yml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            problems.append(f"{path.name}: {exc}")
            continue
        errors, key = _check(data)
        if errors or key is None:
            problems.extend(f"{path.name}: {error}" for error in errors)
            continue
        if key in found:
            problems.append(f"{path.name}: list {key[0]} is also in {found[key].path.name}")
            continue
        document = {
            "list": {**data["list"], "namespace_type": key[1]},
            "rules": list(data.get("rules") or []),
            "items": list(data.get("items") or []),
        }
        found[key] = LocalList(path, document)
    if problems:
        raise ToolError(f"invalid exception files in {directory}:\n  " + "\n  ".join(problems))
    return found


def attachment_map(local: dict[ListKey, LocalList]) -> dict[str, set[ListKey]]:
    """rule_id -> the lists local exception files attach to it."""
    attached: dict[str, set[ListKey]] = {}
    for key, entry in local.items():
        for rule in entry.document["rules"]:
            attached.setdefault(rule["rule_id"], set()).add(key)
    return attached


def _ordered(data: dict[str, Any], order: tuple[str, ...]) -> dict[str, Any]:
    keys = [key for key in order if key in data]
    keys += sorted(key for key in data if key not in order and key not in INTERNAL_FIELDS)
    return {key: data[key] for key in keys}


def render(document: dict[str, Any]) -> str:
    """The file content for one list; identical input gives identical text."""
    items = sorted(
        document.get("items") or [],
        # Items never synced have no created_at yet; they come last.
        key=lambda item: (item.get("created_at") or "~", item.get("item_id") or ""),
    )
    rules = sorted(document.get("rules") or [], key=lambda rule: (str(rule.get("name") or "").lower(), rule["rule_id"]))
    content = {
        "list": _ordered(document["list"], LIST_ORDER),
        "rules": rules,
        "items": [_ordered(item, ITEM_ORDER) for item in items],
    }
    return HEADER + yaml.safe_dump(content, sort_keys=False, allow_unicode=True, width=100)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(text)
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _save(path: Path, document: dict[str, Any]) -> bool:
    """Write the document unless the file already holds exactly this; True if written."""
    text = render(document)
    if path.is_file() and path.read_text(encoding="utf-8") == text:
        return False
    _write(path, text)
    return True


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _used_by(rules: list[dict[str, str]]) -> str:
    names = ", ".join(str(rule.get("name") or rule["rule_id"]) for rule in rules[:3])
    more = f" and {len(rules) - 3} more" if len(rules) > 3 else ""
    return f"{_plural(len(rules), 'rule')}: {names}{more}" if rules else "no rules"


# ---------------------------------------------------------------------------
# Pull
# ---------------------------------------------------------------------------
@dataclass
class SavedList:
    path: Path
    name: str
    items: int
    rules: list[dict[str, str]]


@dataclass
class PullResult:
    created: list[SavedList] = field(default_factory=list)
    updated: list[SavedList] = field(default_factory=list)
    unchanged: int = 0
    empty: list[str] = field(default_factory=list)  # attached lists without items, not saved
    missing: list[tuple[str, list[dict[str, str]], Path | None]] = field(default_factory=list)
    kept_local: list[str] = field(default_factory=list)  # local changes not pushed yet
    dropped: int = 0  # items deleted in Kibana, removed from files


def merge_from_kibana(
    local: dict[str, Any] | None,
    current: dict[str, Any],
    users: list[dict[str, str]],
    kibana_rule_ids: set[str],
) -> tuple[dict[str, Any], list[str], int]:
    """Kibana's version of a list, keeping local changes that were not pushed yet.

    Returns the merged document, the names of the kept local changes, and the
    number of items dropped because they were deleted in Kibana.
    """
    kept: list[str] = []
    container = _strip(current["list"])
    if local and _synced_unchanged(local["list"], current["list"]) \
            and list_content(local["list"]) != list_content(current["list"]):
        container = local["list"]
        kept.append(f"{local['list']['name']} (list settings)")
    mine = {item["item_id"]: item for item in (local or {}).get("items") or []}
    items: list[dict[str, Any]] = []
    for theirs in current["items"]:
        ours = mine.pop(theirs.get("item_id"), None)
        if ours is not None and _synced_unchanged(ours, theirs) and item_content(ours) != item_content(theirs):
            items.append(ours)
            kept.append(f"{container['name']} / {ours['name']}")
        else:
            items.append(_strip(theirs))
    dropped = 0
    for ours in mine.values():
        if ours.get("created_at"):
            dropped += 1  # synced before, deleted in Kibana since
        else:
            items.append(ours)  # added locally, not pushed yet
            kept.append(f"{container['name']} / {ours['name']} (new)")
    # Rules come from Kibana's attachments, plus rules that do not exist in
    # Kibana yet, so their attachment is made once they are pushed.
    attached = {user["rule_id"] for user in users}
    rules = list(users) + [
        rule for rule in (local or {}).get("rules") or []
        if rule["rule_id"] not in attached and rule["rule_id"] not in kibana_rule_ids
    ]
    return {"list": container, "rules": rules, "items": items}, kept, dropped


def pull_exception_lists(kibana: Any, rules: dict[str, dict[str, Any]], directory: Path) -> PullResult:
    """Bring the local files up to date with Kibana's exception lists.

    Covers every list attached to a Kibana rule plus every list with a local
    file. Local files are never deleted.
    """
    from .elastic import fetch_exception_list

    attached = attached_lists(rules)
    local = load_local_lists(directory)
    used_paths = {entry.path for entry in local.values()}
    result = PullResult()
    for key in sorted(set(attached) | set(local)):
        users = attached.get(key, [])
        existing = local.get(key)
        current = fetch_exception_list(kibana, *key)
        if current is None:
            result.missing.append((key[0], users, existing.path if existing else None))
            continue
        name = str(current["list"].get("name") or key[0])
        if existing is None and not current["items"]:
            # e.g. Elastic Defend's endpoint_list, attached to its rules by default.
            result.empty.append(name)
            continue
        document, kept, dropped = merge_from_kibana(
            existing.document if existing else None, current, users, set(rules),
        )
        result.kept_local += kept
        result.dropped += dropped
        if existing is not None:
            path = existing.path
        else:
            path = directory / f"{_safe_name(key[0])}.yml"
            if path in used_paths:  # same list_id in the other namespace
                path = directory / f"{_safe_name(key[0])}.{key[1]}.yml"
            used_paths.add(path)
        saved = SavedList(path, name, len(document["items"]), document["rules"])
        is_new = not path.exists()
        if _save(path, document):
            (result.created if is_new else result.updated).append(saved)
        else:
            result.unchanged += 1
    return result


def describe(result: PullResult, directory: Path) -> list[str]:
    def entry(saved: SavedList) -> str:
        return f"{saved.path.name}  {saved.name} ({_plural(saved.items, 'item')}; {_used_by(saved.rules)})"

    if not (result.created or result.updated or result.unchanged or result.empty or result.missing):
        return ["No rules in Kibana have exception lists attached."]
    lines = [f"Exception lists in {directory}:"]
    lines += [f"  + {entry(saved)}" for saved in result.created]
    lines += [f"  ~ {entry(saved)}" for saved in result.updated]
    lines.append(f"  {len(result.created)} new, {len(result.updated)} updated, {result.unchanged} unchanged")
    if result.dropped:
        verb = "was" if result.dropped == 1 else "were"
        lines.append(f"  Removed {_plural(result.dropped, 'item')} that {verb} deleted in Kibana")
    if result.kept_local:
        lines.append(
            f"  Kept {_plural(len(result.kept_local), 'local change')} not pushed yet: "
            + "; ".join(result.kept_local)
        )
    if result.empty:
        lines.append(f"  Not saved: {len(result.empty)} attached list(s) without items ({', '.join(result.empty)})")
    for list_id, rules, path in result.missing:
        if path is not None:
            lines.append(f"  WARNING: {path.name}: list {list_id} no longer exists in Kibana; file kept")
        else:
            lines.append(f"  WARNING: list {list_id} is attached to {_used_by(rules)}, but does not exist in Kibana")
    return lines


# ---------------------------------------------------------------------------
# Push
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ExceptionChange:
    action: str  # "create list", "update list", "create item", "update item"
    key: ListKey
    list_name: str
    item_id: str | None
    name: str
    body: dict[str, Any]
    fields: tuple[str, ...] = ()

    @property
    def label(self) -> str:
        return self.list_name if self.item_id is None else f"{self.list_name} / {self.name}"


@dataclass(frozen=True)
class Attachment:
    rule_id: str
    rule_name: str
    key: ListKey
    list_name: str
    list_type: str


@dataclass
class ExceptionPlan:
    directory: Path | None = None
    local: dict[ListKey, LocalList] = field(default_factory=dict)
    changes: list[ExceptionChange] = field(default_factory=list)
    attach: list[Attachment] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    unchanged: int = 0  # local items that already match Kibana
    kibana_only: int = 0  # items in Kibana but not in the files; left alone
    list_ids: dict[ListKey, str] = field(default_factory=dict)  # Kibana object ids, for references

    @property
    def is_empty(self) -> bool:
        return not (self.changes or self.attach)


def _list_body(container: dict[str, Any], key: ListKey, version: str | None = None) -> dict[str, Any]:
    body = {
        "list_id": key[0], "namespace_type": key[1], "name": container["name"],
        "description": _value(container, "description"), "type": container["type"],
        "os_types": _value(container, "os_types"), "tags": _value(container, "tags"),
    }
    if _value(container, "meta"):
        body["meta"] = container["meta"]
    if version:
        body["_version"] = version
    return body


def _item_body(item: dict[str, Any], key: ListKey) -> dict[str, Any]:
    body = {
        "item_id": item["item_id"], "list_id": key[0], "namespace_type": key[1], "name": item["name"],
        "description": _value(item, "description"), "type": item.get("type") or "simple",
        "entries": item["entries"], "os_types": _value(item, "os_types"), "tags": _value(item, "tags"),
        "comments": [{"comment": text} for text in _comments(item)],
    }
    for optional in ("expire_time", "meta"):
        if _value(item, optional):
            body[optional] = item[optional]
    return body


def _item_update_body(item: dict[str, Any], theirs: dict[str, Any], key: ListKey) -> dict[str, Any]:
    body = _item_body(item, key)
    del body["list_id"]  # not accepted when updating
    # Kibana keeps existing comments and only accepts new ones appended.
    missing = Counter(_comments(item)) - Counter(_comments(theirs))
    new = []
    for text in _comments(item):
        if missing[text] > 0:
            new.append({"comment": text})
            missing[text] -= 1
    body["comments"] = [
        {"id": comment["id"], "comment": comment["comment"]}
        for comment in theirs.get("comments") or [] if isinstance(comment, dict) and comment.get("id")
    ] + new
    if theirs.get("_version"):
        body["_version"] = theirs["_version"]
    return body


def _skip_reason(local: dict[str, Any], what: str) -> str:
    if local.get("updated_at"):
        return f"{what}: changed in Kibana since it was last synced; pull to get Kibana's version"
    return f"{what}: exists in Kibana with different content and was never synced; pull first"


def plan_exception_push(
    kibana: Any,
    local: dict[ListKey, LocalList],
    directory: Path,
    remote_rules: dict[str, dict[str, Any]],
    created_rules: dict[str, dict[str, Any]],
) -> ExceptionPlan:
    """Work out what push changes in Kibana's exception lists.

    ``created_rules`` maps the rule_ids this push creates to their payloads, so
    lists can be attached to rules that do not exist in Kibana yet.
    """
    from .elastic import fetch_exception_list

    plan = ExceptionPlan(directory=directory, local=local)
    for key, entry in local.items():
        container, items = entry.document["list"], entry.document["items"]
        name = entry.name
        current = fetch_exception_list(kibana, *key)
        if current is None:
            if container.get("created_at"):
                plan.skipped.append(
                    f"{name}: deleted in Kibana since it was last synced; not recreated "
                    "(remove its created_at lines to recreate it)"
                )
                continue
            plan.changes.append(ExceptionChange("create list", key, name, None, name, _list_body(container, key)))
            plan.changes += [
                ExceptionChange("create item", key, name, item["item_id"], item["name"], _item_body(item, key))
                for item in items
            ]
        else:
            theirs_list = current["list"]
            plan.list_ids[key] = theirs_list.get("id") or key[0]
            fields = _list_push_fields(container, theirs_list)
            if fields and _synced_unchanged(container, theirs_list):
                plan.changes.append(ExceptionChange(
                    "update list", key, name, None, name,
                    _list_body(container, key, theirs_list.get("_version")), tuple(fields),
                ))
            elif fields:
                plan.skipped.append(_skip_reason(container, name))
            theirs_items = {item.get("item_id"): item for item in current["items"]}
            for item in items:
                theirs = theirs_items.pop(item["item_id"], None)
                what = f"{name} / {item['name']}"
                if theirs is None:
                    if item.get("created_at"):
                        plan.skipped.append(f"{what}: deleted in Kibana since it was last synced; not recreated")
                    else:
                        plan.changes.append(ExceptionChange(
                            "create item", key, name, item["item_id"], item["name"], _item_body(item, key),
                        ))
                    continue
                fields = _item_push_fields(item, theirs)
                if not fields:
                    plan.unchanged += 1
                elif _synced_unchanged(item, theirs):
                    plan.changes.append(ExceptionChange(
                        "update item", key, name, item["item_id"], item["name"],
                        _item_update_body(item, theirs, key), tuple(fields),
                    ))
                else:
                    plan.skipped.append(_skip_reason(item, what))
            plan.kibana_only += len(theirs_items)

        for rule in entry.document["rules"]:
            rule_id = rule["rule_id"]
            rule_name = str(rule.get("name") or rule_id)
            target = remote_rules.get(rule_id) or created_rules.get(rule_id)
            if target is None:
                plan.skipped.append(f"{name}: rule {rule_name} is not in Kibana and not pushed; not attached")
            elif not references(target.get("exceptions_list"), key):
                plan.attach.append(Attachment(rule_id, rule_name, key, name, container["type"]))
    return plan


def describe_plan(plan: ExceptionPlan, *, verbose: bool = True) -> list[str]:
    symbols = {"create list": "+ list", "update list": "~ list", "create item": "+ item", "update item": "~ item"}
    lines = []
    for change in plan.changes:
        fields = f"  ({', '.join(change.fields)})" if change.fields else ""
        lines.append(f"  {symbols[change.action]}    {change.label}{fields}")
    lines += [f"  attach    {attachment.list_name} -> {attachment.rule_name}" for attachment in plan.attach]
    if not verbose and len(lines) > 20:
        lines = lines[:20] + [f"  ... and {len(lines) - 20} more (use --verbose to list all)"]
    lines += [f"  skipped   {reason}" for reason in plan.skipped]
    if plan.unchanged:
        verb = "matches" if plan.unchanged == 1 else "match"
        lines.append(f"  {_plural(plan.unchanged, 'item')} already {verb} Kibana")
    if plan.kibana_only:
        verb = "is" if plan.kibana_only == 1 else "are"
        lines.append(f"  {_plural(plan.kibana_only, 'item')} only in Kibana {verb} left alone (pull saves them)")
    return lines


def summary(plan: ExceptionPlan) -> str:
    counts = Counter(change.action for change in plan.changes)
    parts = [
        f"{counts[action]} {label}" for action, label in (
            ("create list", "new list(s)"), ("update list", "updated list(s)"),
            ("create item", "new item(s)"), ("update item", "updated item(s)"),
        ) if counts[action]
    ]
    if plan.attach:
        parts.append(f"{len(plan.attach)} attachment(s)")
    if plan.skipped:
        parts.append(f"{len(plan.skipped)} skipped")
    return "exception list changes" + (f": {', '.join(parts)}" if parts else "")


def apply_exception_changes(kibana: Any, plan: ExceptionPlan) -> tuple[list[ExceptionChange], bool]:
    """Create and update lists and items. Returns the applied changes and whether all succeeded."""
    from .elastic import create_exception_item, create_exception_list, update_exception_item, update_exception_list

    send = {
        "create list": create_exception_list, "update list": update_exception_list,
        "create item": create_exception_item, "update item": update_exception_item,
    }
    done: list[ExceptionChange] = []
    failed_lists: set[ListKey] = set()
    failures = 0
    for change in plan.changes:
        if change.key in failed_lists:
            print(f"  skipped {change.action} {change.label}: its list could not be created", file=sys.stderr)
            failures += 1
            continue
        try:
            response = send[change.action](kibana, change.body)
        except ToolError as exc:
            print(f"  FAILED {change.action} {change.label}: {exc}", file=sys.stderr)
            failures += 1
            if change.action == "create list":
                failed_lists.add(change.key)
            continue
        if change.action == "create list":
            plan.list_ids[change.key] = response.get("id") or change.key[0]
        done.append(change)
    print(f"Exception lists: {len(done)} change(s) applied, {failures} failed")
    return done, failures == 0


def attach_exception_lists(kibana: Any, plan: ExceptionPlan, current_rules: dict[str, dict[str, Any]]) -> bool:
    """Add missing list references to rules, keeping their existing ones."""
    from .elastic import set_rule_exceptions

    by_rule: dict[str, list[Attachment]] = {}
    for attachment in plan.attach:
        by_rule.setdefault(attachment.rule_id, []).append(attachment)
    attached = failures = 0
    for rule_id, attachments in by_rule.items():
        rule = current_rules.get(rule_id)
        if rule is None:
            print(f"  FAILED to attach to {attachments[0].rule_name}: the rule is not in Kibana", file=sys.stderr)
            failures += len(attachments)
            continue
        existing = list(rule.get("exceptions_list") or [])
        new = []
        for attachment in attachments:
            if references(existing + new, attachment.key):
                continue
            if attachment.key not in plan.list_ids:
                print(f"  FAILED to attach {attachment.list_name}: the list is not in Kibana", file=sys.stderr)
                failures += 1
                continue
            new.append({
                "id": plan.list_ids[attachment.key], "list_id": attachment.key[0],
                "type": attachment.list_type, "namespace_type": attachment.key[1],
            })
        if not new:
            continue
        try:
            set_rule_exceptions(kibana, rule_id, existing + new)
        except ToolError as exc:
            print(f"  FAILED to attach exception lists to {attachments[0].rule_name}: {exc}", file=sys.stderr)
            failures += len(new)
            continue
        attached += len(new)
    print(f"Attached {_plural(attached, 'exception list reference')}, {failures} failed")
    return failures == 0


def record_pushed(kibana: Any, plan: ExceptionPlan, done: list[ExceptionChange]) -> None:
    """Store Kibana's new state of pushed lists and items in their files.

    This records the new updated_at values, so the next pull or push sees
    these objects as in sync.
    """
    from .elastic import fetch_exception_list

    written = 0
    for key in dict.fromkeys(change.key for change in done):
        entry = plan.local[key]
        current = fetch_exception_list(kibana, *key)
        if current is None:
            continue
        changes = [change for change in done if change.key == key]
        document = copy.deepcopy(entry.document)
        if any(change.item_id is None for change in changes):
            document["list"] = _strip(current["list"])
        pushed = {change.item_id for change in changes if change.item_id is not None}
        theirs = {item.get("item_id"): item for item in current["items"]}
        document["items"] = [
            _strip(theirs[item["item_id"]]) if item["item_id"] in pushed and item["item_id"] in theirs else item
            for item in document["items"]
        ]
        written += _save(entry.path, document)
    if written:
        print(f"Recorded Kibana's new timestamps in {_plural(written, 'exception file')}")
