"""Summarize rule enablement as an ordered tag policy plus exceptions.

Profiles apply their defaults to every rule, then match entries in order, so a
later entry overrides an earlier one, and per-rule overrides last.
``group_rule_states`` searches for a short policy that reproduces every known
rule's state exactly:

1. An optional default state ("disabled", then enable Linux and Windows).
2. Category entries, broad first. A category is one tag, or two tags from
   different families such as ``OS: Windows`` and ``Tactic: Discovery``.
   Entries with the same state and scope merge into one ``tags_contain_any``
   when their tags come from the same family.
3. Individual exceptions for rules no category explains cheaply.

The search is a greedy heuristic, run with several settings; the cheapest
result wins. Cost approximates how much a reader must take in: every entry
and tag counts, an opaque rule ID counts more, and tags from incidental
families (``Noise``, ``Vuln``, ...) count extra.
"""

import copy
from dataclasses import dataclass
from functools import cached_property
from typing import Any

from .profiles import apply_profile, profile_enabled_states, profile_tracked_states

# Families in the order a reader would scope a policy. Earlier families win
# ties between tags that select the same rules, e.g. OS: Linux over
# Platform: Linux. Unknown and custom families rank after these.
PREFERRED_FAMILIES = (
    "OS", "Platform", "Domain", "Data Source", "Use Case", "Rule Type",
    "Tactic", "Profile", "Service", "Promotion",
)
# Descriptive tags that rarely explain why a rule is on or off. They remain
# usable, but only for larger groups.
INCIDENTAL_FAMILIES = ("Threat", "Noise", "Performance", "Vuln", "Mitre Atlas")
# Documentation markers never describe an enablement policy.
IGNORED_FAMILIES = ("Resources",)

# Reading cost of the generated profile. An entry costs its header plus its
# tags. An exception names an opaque rule ID, so a one-tag entry pays off once
# it replaces two exceptions; an incidental tag needs three.
EXCEPTION_COST = 3
ENTRY_COST = 3
TAG_COST = 1
INCIDENTAL_TAG_COST = 3
DEFAULT_COST = ENTRY_COST + TAG_COST
# Weight of rules inside a category that want the opposite state. Higher
# weights favor uniform categories over broad, mixed ones such as
# "Domain: Endpoint" when "OS: Windows" explains the same choice cleanly.
# Each weight is tried; 1000 effectively accepts only uniform categories.
PURITY_WEIGHTS = (1, 2, 4)
PEEL_PURITY_WEIGHTS = (2, 4, 8, 1000)
# Bound the search for unusually tag-rich inventories.
MAX_TAGS = 600
MAX_CATEGORIES = 10_000


def _family(tag: str) -> str:
    prefix, separator, _ = tag.partition(":")
    # A tag without a family prefix is its own family, so unrelated custom
    # tags are never merged into one entry.
    return prefix.strip() if separator else tag


def _tag_key(tag: str) -> tuple[int, str]:
    family = _family(tag)
    if family in PREFERRED_FAMILIES:
        rank = PREFERRED_FAMILIES.index(family)
    elif family in INCIDENTAL_FAMILIES:
        rank = len(PREFERRED_FAMILIES) + 1 + INCIDENTAL_FAMILIES.index(family)
    else:
        rank = len(PREFERRED_FAMILIES)
    return rank, tag


def _tag_cost(tag: str) -> int:
    return INCIDENTAL_TAG_COST if _family(tag) in INCIDENTAL_FAMILIES else TAG_COST


def _usable(tag: object) -> bool:
    return (
        isinstance(tag, str)
        and bool(tag.strip())
        and not tag.startswith("__")
        and _family(tag) not in IGNORED_FAMILIES
    )


@dataclass(frozen=True)
class Category:
    """Rules having every ``scope`` tag and at least one ``options`` tag."""

    scope: tuple[str, ...]
    options: tuple[str, ...]
    members: int

    @property
    def tags(self) -> tuple[str, ...]:
        return self.scope + self.options

    @cached_property
    def cost(self) -> int:
        return ENTRY_COST + sum(_tag_cost(tag) for tag in self.tags)

    @property
    def order(self) -> tuple:
        return len(self.tags), tuple(_tag_key(tag) for tag in self.tags)

    def where(self) -> dict[str, list[str]]:
        if len(self.options) == 1:
            return {"tags_contain_all": list(self.tags)}
        where = {"tags_contain_any": list(self.options)}
        return {"tags_contain_all": list(self.scope), **where} if self.scope else where

    def merge(self, other: "Category") -> "Category | None":
        """Combine same-scope categories whose options share one tag family."""
        options = self.options + other.options
        if self.scope != other.scope or len({_family(tag) for tag in options}) != 1:
            return None
        return Category(
            self.scope,
            tuple(sorted(set(options), key=_tag_key)),
            self.members | other.members,
        )


Entry = tuple[Category, bool]


def _categories(rule_ids: list[str], rule_tags: dict[str, frozenset[str]]) -> list[Category]:
    """Single tags and cross-family pairs that select at least two rules."""
    tag_members: dict[str, int] = {}
    for index, rule_id in enumerate(rule_ids):
        for tag in rule_tags.get(rule_id, ()):
            if _usable(tag):
                tag_members[tag] = tag_members.get(tag, 0) | (1 << index)
    tags = sorted((tag for tag, members in tag_members.items() if members.bit_count() >= 2), key=_tag_key)
    if len(tags) > MAX_TAGS:
        # Unusually tag-rich inventories: only the most populous tags can pay
        # for an entry anyway, and pair search cost grows with their square.
        busiest = sorted(tags, key=lambda tag: (-tag_members[tag].bit_count(), _tag_key(tag)))
        tags = sorted(busiest[:MAX_TAGS], key=_tag_key)

    # Equivalent selectors keep the simplest, best-ranked form.
    best: dict[int, Category] = {}

    def offer(category: Category) -> None:
        previous = best.get(category.members)
        if previous is None or category.order < previous.order:
            best[category.members] = category

    for tag in tags:
        offer(Category((), (tag,), tag_members[tag]))
    for position, scope in enumerate(tags):
        scope_members = tag_members[scope]
        for tag in tags[position + 1:]:
            if _family(tag) == _family(scope):
                continue
            members = scope_members & tag_members[tag]
            if members.bit_count() >= 2 and members not in (scope_members, tag_members[tag]):
                offer(Category((scope,), (tag,), members))
    categories = list(best.values())
    if len(categories) > MAX_CATEGORIES:
        # The search weighs every candidate in every round; keep the broadest
        # pairs, which are the ones that can explain many rules at once.
        singles = [category for category in categories if not category.scope]
        pairs = sorted(
            (category for category in categories if category.scope),
            key=lambda category: (-category.members.bit_count(), category.order),
        )
        categories = singles + pairs[:max(0, MAX_CATEGORIES - len(singles))]
    return sorted(categories, key=lambda category: category.order)

class _Search:
    """Rule states as bitmasks, where bit ``i`` is ``rule_ids[i]``."""

    def __init__(
        self,
        rule_ids: list[str],
        desired: dict[str, bool],
        known: dict[str, bool],
        assigned: set[str],
    ) -> None:
        bits = {rule_id: 1 << index for index, rule_id in enumerate(rule_ids)}
        self.universe = (1 << len(rule_ids)) - 1
        self.want_on = sum(bits[rule_id] for rule_id in rule_ids if desired[rule_id])
        self.want_off = self.universe ^ self.want_on
        self.start_on = sum(bits[rule_id] for rule_id in rule_ids if known.get(rule_id) is True)
        self.start_off = sum(bits[rule_id] for rule_id in rule_ids if known.get(rule_id) is False)
        # Base-profile matches run after a default and keep their assignments.
        self.free = self.universe & ~sum(bits[rule_id] for rule_id in assigned if rule_id in bits)

    def apply(self, default: bool | None, entries: list[Entry]) -> tuple[int, int]:
        on, off = self.start_on, self.start_off
        if default is not None:
            on = (on & ~self.free) | (self.free if default else 0)
            off = (off & ~self.free) | (0 if default else self.free)
        for category, enabled in entries:
            if enabled:
                on |= category.members
                off &= ~category.members
            else:
                off |= category.members
                on &= ~category.members
        return on, off

    def errors(self, default: bool | None, entries: list[Entry]) -> int:
        on, off = self.apply(default, entries)
        return (self.want_on & ~on) | (self.want_off & ~off)

    def cost(self, default: bool | None, entries: list[Entry]) -> int:
        cost = sum(category.cost for category, _ in entries)
        if default is not None:
            cost += DEFAULT_COST
        return cost + EXCEPTION_COST * self.errors(default, entries).bit_count()

    def greedy(self, categories: list[Category], default: bool | None, purity: int) -> list[Entry]:
        """Add the entry that fixes the most rules, discounted by impurity."""
        # A category's impurity is fixed, so its best possible score is known
        # upfront. Scanning in bound order lets each round stop early.
        candidates = []
        for index, category in enumerate(categories):
            on = (category.members & self.want_on).bit_count()
            off = (category.members & self.want_off).bit_count()
            for enabled, fixable, impure in ((True, on, off), (False, off, on)):
                bound = EXCEPTION_COST * (fixable - purity * impure) - category.cost
                if bound > 0:
                    candidates.append((bound, index, category, enabled, impure))
        candidates.sort(key=lambda candidate: (-candidate[0], candidate[1]))

        entries: list[Entry] = []
        on, off = self.apply(default, [])
        while True:
            need_on = self.want_on & ~on
            need_off = self.want_off & ~off
            best = None
            for bound, index, category, enabled, impure in candidates:
                if best is not None and bound < best[0]:
                    break
                fixed = (category.members & (need_on if enabled else need_off)).bit_count()
                score = EXCEPTION_COST * (fixed - purity * impure) - category.cost
                if score > 0 and (best is None or (score, -index) > (best[0], -best[1])):
                    best = score, index, category, enabled
            if best is None:
                return entries
            _, _, category, enabled = best
            entries.append((category, enabled))
            if enabled:
                on |= category.members
                off &= ~category.members
            else:
                off |= category.members
                on &= ~category.members

    def peel(
        self, categories: list[Category], purity: int, defaults: tuple[bool | None, ...],
    ) -> tuple[bool | None, list[Entry]]:
        """Build the list from its end: the last entry wins, so pick it first.

        Each round takes the most uniform category among rules no later entry
        decides yet. Its members that want the other state become exceptions.
        Once "Linux" and "Windows" are decided, for example, "everything else
        is disabled" turns into a uniform default, which a front-to-back
        search cannot see. Narrow exclusions likewise become uniform before
        the broad category they refine.

        Every rule counts here, including protected ones; pruning later drops
        entries that only restate a rule's existing state.
        """
        wanted = {True: self.want_on, False: self.want_off}
        candidates = [
            (index, category, enabled)
            for index, category in enumerate(categories)
            for enabled in (True, False)
        ]
        undecided = self.universe
        reversed_entries: list[Entry] = []
        while True:
            # The default competes as the least preferred candidate on ties.
            best = None
            reach = undecided & self.free
            for enabled in (option for option in defaults if option is not None):
                gained = (reach & wanted[enabled]).bit_count()
                conflicts = (reach & ~wanted[enabled]).bit_count()
                score = EXCEPTION_COST * (gained - purity * conflicts) - DEFAULT_COST
                if score > 0 and (best is None or score > best[0]):
                    best = score, len(categories), None, enabled
            live = []
            for candidate in candidates:
                index, category, enabled = candidate
                members = category.members & undecided
                gained = (members & wanted[enabled]).bit_count()
                bound = EXCEPTION_COST * gained - category.cost
                if bound <= 0:
                    continue  # Gains only shrink as more rules are decided.
                live.append(candidate)
                if best is not None and bound < best[0]:
                    continue
                conflicts = (members & ~wanted[enabled]).bit_count()
                score = bound - EXCEPTION_COST * purity * conflicts
                if score > 0 and (best is None or (score, -index) > (best[0], -best[1])):
                    best = score, index, category, enabled
            if best is None:
                break
            _, _, category, enabled = best
            if category is None:
                return enabled, reversed_entries[::-1]
            candidates = live
            reversed_entries.append((category, enabled))
            undecided &= ~category.members

        entries = reversed_entries[::-1]
        default = min(defaults, key=lambda option: self.cost(option, entries))
        return default, entries

    def prune(
        self, default: bool | None, entries: list[Entry], *, allow_no_default: bool = True,
    ) -> tuple[bool | None, list[Entry]]:
        """Drop entries, including the default, that later entries made redundant."""
        cost = self.cost(default, entries)
        changed = True
        while changed:
            changed = False
            for index in range(len(entries) - 1, -1, -1):
                trial = entries[:index] + entries[index + 1:]
                trial_cost = self.cost(default, trial)
                if trial_cost <= cost:
                    entries, cost, changed = trial, trial_cost, True
            if allow_no_default and default is not None and self.cost(None, entries) <= cost:
                default, cost, changed = None, self.cost(None, entries), True
        return default, entries

    def simplify(
        self, categories: list[Category], default: bool | None, entries: list[Entry],
    ) -> list[Entry]:
        """Prefer a near-identical, better-ranked tag when it costs nothing.

        Elastic tags overlap heavily, e.g. "Platform: Windows" selects three
        more rules than "OS: Windows". When those rules end up correct either
        way, the preferred tag reads better and may merge with "OS: Linux".
        """
        singles = [category for category in categories if not category.scope]
        cost = self.cost(default, self.merge(default, entries))
        for index in range(len(entries)):
            category, enabled = entries[index]
            if category.scope or len(category.options) != 1:
                continue
            limit = max(2, category.members.bit_count() // 20)
            for other in singles:
                if other.order >= category.order or (other.members ^ category.members).bit_count() > limit:
                    continue
                trial = list(entries)
                trial[index] = other, enabled
                trial_cost = self.cost(default, self.merge(default, trial))
                better_family = _tag_key(other.options[0])[0] < _tag_key(category.options[0])[0]
                if trial_cost < cost or (trial_cost == cost and better_family):
                    entries, cost = trial, trial_cost
                    break
        return self.merge(default, entries)

    def merge(self, default: bool | None, entries: list[Entry]) -> list[Entry]:
        """Combine same-family entries when no rule's final state changes."""
        target = self.apply(default, entries)
        while (merged := self._merge_once(default, entries, target)) is not None:
            entries = merged
        return entries

    def _merge_once(
        self, default: bool | None, entries: list[Entry], target: tuple[int, int],
    ) -> list[Entry] | None:
        for first, (left, enabled) in enumerate(entries):
            for second in range(first + 1, len(entries)):
                right, other_enabled = entries[second]
                merged = left.merge(right) if enabled is other_enabled else None
                if merged is None:
                    continue
                # The combined entry may sit at either original position.
                for keep, drop in ((first, second), (second, first)):
                    trial = list(entries)
                    trial[keep] = merged, enabled
                    del trial[drop]
                    if self.apply(default, trial) == target:
                        return trial
        return None


def group_rule_states(
    rule_tags: dict[str, frozenset[str]],
    captured_states: dict[str, bool],
    protected_states: dict[str, bool],
    initial_states: dict[str, bool] | None = None,
    allow_default: bool = True,
    *,
    defaults: tuple[bool | None, ...] | None = None,
    use_tags: bool = True,
    deny_by_default: bool = False,
) -> tuple[bool | None, list[dict], dict[str, bool]]:
    """Summarize states with the legacy tuple API and default-choice policy."""
    return _group_rule_states(
        rule_tags, captured_states, protected_states, initial_states, allow_default,
        defaults=defaults, use_tags=use_tags, deny_by_default=deny_by_default,
    )


def _group_rule_states(
    rule_tags: dict[str, frozenset[str]],
    captured_states: dict[str, bool],
    protected_states: dict[str, bool],
    initial_states: dict[str, bool] | None = None,
    allow_default: bool = True,
    *,
    defaults: tuple[bool | None, ...] | None = None,
    use_tags: bool = True,
    deny_by_default: bool = False,
    prune_redundant_default: bool = False,
) -> tuple[bool | None, list[dict], dict[str, bool]]:
    """Summarize a snapshot without changing any known rule's state.

    Returns the default state for every rule (None for no default), the match
    entries that follow it, and individual exceptions.

    Captured rules must be assigned explicitly, regardless of their source
    defaults. Protected rules already have the desired state; the default and
    category matches may only affect them if an exception restores that state.
    Initial states record assignments made by existing base-profile matches;
    those matches run after the default, so it never changes these rules.

    ``defaults`` limits the default states the search can choose. Omitting it
    preserves ``allow_default`` behavior. ``use_tags=False`` uses only defaults
    and per-rule exceptions. ``deny_by_default`` requires a disabled default
    when generating a default is allowed, including for an empty inventory.
    """
    if defaults is None:
        defaults = (None, False, True) if allow_default else (None,)
    if not defaults or any(option is not None and not isinstance(option, bool) for option in defaults):
        raise ValueError("defaults must contain at least one of None, False or True")
    if not allow_default:
        defaults = (None,)
    elif deny_by_default:
        defaults = (False,)
    desired = {**protected_states, **captured_states}
    if not desired:
        return (None if None in defaults else defaults[0]), [], {}
    rule_ids = sorted(desired)
    initial_states = initial_states or {}
    search = _Search(rule_ids, desired, {**initial_states, **protected_states}, set(initial_states))
    categories = _categories(rule_ids, rule_tags) if use_tags else []
    attempts = [
        (default, search.greedy(categories, default, purity))
        for default in defaults
        for purity in PURITY_WEIGHTS
    ] + [search.peel(categories, purity, defaults) for purity in PEEL_PURITY_WEIGHTS]
    best = None
    for default, entries in attempts:
        # The result API mirrors the port: prune redundant defaults before
        # calculating explicit exceptions, then restore its future-rule default.
        # Legacy callers retain their established default-choice behavior.
        default, entries = search.prune(
            default, entries, allow_no_default=prune_redundant_default or None in defaults,
        )
        entries = search.merge(default, entries)
        cost = search.cost(default, entries)
        # Ties keep the earliest attempt: no default, then the most
        # tolerant purity weight.
        if best is None or cost < best[0]:
            best = cost, default, entries
    _, default, entries = best
    entries = search.simplify(categories, default, entries)

    matches = [{"where": category.where(), "set": {"enabled": enabled}} for category, enabled in entries]
    errors = search.errors(default, entries)
    exceptions = {
        rule_id: desired[rule_id]
        for index, rule_id in enumerate(rule_ids)
        if errors & (1 << index)
    }
    if default is None and deny_by_default and allow_default:
        default = False
    return default, matches, exceptions


def group_profile(
    data: dict[str, Any],
    catalog: dict[str, dict[str, Any]],
    captured_states: dict[str, bool],
    *,
    use_tags: bool = True,
    default_choices: tuple[bool | None, ...] = (None, False, True),
    deny_by_default: bool = False,
) -> tuple[dict[str, Any], bool | None, list[dict[str, Any]], int]:
    """Replace captured enablement overrides with equivalent tag categories.

    ``data`` holds an explicit enabled override for every captured rule.
    Returns the grouped profile, the generated default state (or None), the
    generated match entries, and the number of individual enabled overrides
    that remain. Raises ValueError if grouping would change any rule.

    The optional grouping controls preserve the historical CLI behavior by
    default. Use ``group_profile_result`` to group a complete state snapshot
    with a disabled default for future rules.
    """
    rule_ids = list(catalog)
    expected = copy.deepcopy(list(catalog.values()))
    apply_profile(expected, data)
    desired = {
        rule_id: rule.get("enabled") is not False
        for rule_id, rule in zip(rule_ids, expected, strict=True)
    }

    if not use_tags:
        data = copy.deepcopy(data)
        _drop_enablement(data)

    # Generated matches run after the base defaults and matches but before
    # per-rule tuning. Use the tags visible at precisely that point, including
    # tags_append edits. A generated default runs before the base matches, so
    # it only reaches rules they leave unassigned.
    base_defaults = data.get("defaults") or {}
    before_groups = copy.deepcopy(list(catalog.values()))
    for rule in before_groups:
        rule.pop("enabled", None)
    apply_profile(before_groups, {"defaults": base_defaults, "match": data.get("match")})
    rule_tags: dict[str, frozenset[str]] = {}
    for rule_id, rule in zip(rule_ids, before_groups, strict=True):
        tags = rule.get("tags")
        rule_tags[rule_id] = frozenset(
            tag for tag in tags if isinstance(tag, str)
        ) if isinstance(tags, list) else frozenset()
    default, matches, exceptions = group_rule_states(
        rule_tags,
        {rule_id: desired[rule_id] for rule_id in captured_states},
        {rule_id: enabled for rule_id, enabled in desired.items() if rule_id not in captured_states},
        {
            rule_id: rule["enabled"]
            for rule_id, rule in zip(rule_ids, before_groups, strict=True)
            if isinstance(rule.get("enabled"), bool)
        },
        # An existing default is preserved like the base match entries.
        allow_default="enabled" not in base_defaults,
        defaults=default_choices,
        use_tags=use_tags,
        deny_by_default=deny_by_default,
    )

    grouped = copy.deepcopy(data)
    overrides = grouped["rules"]
    for rule_id in captured_states:
        overrides[rule_id].pop("enabled", None)
        if not overrides[rule_id]:
            del overrides[rule_id]
    for rule_id, enabled in exceptions.items():
        overrides.setdefault(rule_id, {})["enabled"] = enabled
    grouped["rules"] = dict(sorted(overrides.items()))
    if default is not None:
        grouped["defaults"] = {**base_defaults, "enabled": default}
    if matches:
        grouped["match"] = (grouped.get("match") or []) + matches
    # Write the policy from broad to specific: defaults, matches, exceptions.
    order = {"defaults": 1, "match": 2, "rules": 3}
    grouped = {key: grouped[key] for key in sorted(grouped, key=lambda key: order.get(key, 0))}

    actual = copy.deepcopy(list(catalog.values()))
    apply_profile(actual, grouped)
    for rule_id, before, after in zip(rule_ids, expected, actual, strict=True):
        before_enabled = before.pop("enabled", True) is not False
        after_enabled = after.pop("enabled", True) is not False
        if before_enabled != after_enabled or before != after:
            raise ValueError(f"grouping changed effective rule {rule_id}; no profile was written")
    exception_count = sum(isinstance(overrides.get("enabled"), bool) for overrides in grouped["rules"].values())
    return grouped, default, matches, exception_count


# A leading deny-all clause is equivalent to a disabled default.
_DENY_ALL = {"where": {"tags_contain_all": []}, "set": {"enabled": False}}


def _drop_enablement(data: dict[str, Any]) -> None:
    """Remove enabled settings from defaults and match entries, keeping tuning.

    Matching looks only at tags, type, severity and risk score, so dropping an
    `enabled` setting never changes which later entries apply.
    """
    defaults = {key: value for key, value in (data.get("defaults") or {}).items() if key != "enabled"}
    if defaults:
        data["defaults"] = defaults
    else:
        data.pop("defaults", None)
    kept = []
    for entry in data.get("match") or []:
        rest = {key: value for key, value in entry["set"].items() if key != "enabled"}
        if rest:
            kept.append({"where": entry["where"], "set": rest})
    if kept:
        data["match"] = kept
    else:
        data.pop("match", None)


@dataclass(frozen=True)
class GroupedProfile:
    """A regrouped profile and what the grouping generated."""

    payload: dict[str, Any]
    default: bool | None
    policies: tuple[dict[str, Any], ...]
    exceptions: int


def group_profile_result(
    profile: dict[str, Any],
    payloads: list[dict[str, Any]],
    desired: dict[str, bool],
    *,
    use_tags: bool = True,
    default_choices: tuple[bool | None, ...] = (None, False),
    deny_by_default: bool = True,
) -> GroupedProfile:
    """Rewrite ``profile`` so it enables exactly the ``desired`` rules.

    ``payloads`` are API-shaped rules (unique ``rule_id``) and ``desired`` maps
    each of their IDs to the state the grouped profile must reproduce. Existing
    ``defaults``, ``match`` entries and non-enablement tuning are kept; the
    generated entries are appended after the existing matches and before the
    per-rule exceptions. Raises ValueError if the result would change any
    rule's effective state, so a caller never saves a profile that drifted.

    The search never leans on a rule's source state, so every known rule is
    already covered by a default, a category or an exception.
    ``deny_by_default`` searches with a disabled default (unless the profile
    sets one of its own) and always writes it, so rules that appear later start
    disabled instead of taking whatever their source file says. Otherwise the
    search may pick any of ``default_choices``.
    """
    data = copy.deepcopy(profile)
    if not use_tags:
        # Listing rules by ID replaces earlier category entries rather than
        # sitting on top of them; the exceptions below restore every state.
        _drop_enablement(data)
    matches = data.get("match") or []
    if matches and matches[0] == _DENY_ALL:
        # The leading deny-all clause becomes `defaults.enabled: false`, so the
        # search sees the base state it really is.
        data["defaults"] = {**(data.get("defaults") or {}), "enabled": False}
        data["match"] = matches[1:]
        if not data["match"]:
            del data["match"]
    rule_ids = [payload["rule_id"] for payload in payloads]
    if len(set(rule_ids)) != len(rule_ids):
        raise ValueError("every rule must have a unique rule_id to be grouped")
    unknown = [rule_id for rule_id in rule_ids if rule_id not in desired]
    if unknown:
        raise ValueError(f"no desired state for rule {unknown[0]}")

    # Generated matches run after the base defaults and matches but before
    # per-rule tuning, so they see the tags and assignments from exactly that
    # point, including tags_append edits. A generated default runs before the
    # base matches, so it only reaches rules they leave unassigned.
    base_defaults = data.get("defaults") or {}
    staged = profile_tracked_states(
        [{key: value for key, value in payload.items() if key != "enabled"} for payload in payloads],
        {"defaults": base_defaults, "match": data.get("match")},
        per_rule=False,
    )
    rule_tags = {
        rule_id: frozenset(tag for tag in row["tags"] if isinstance(tag, str))
        if isinstance(row.get("tags"), list) else frozenset()
        for rule_id, row in zip(rule_ids, staged, strict=True)
    }
    initial_states = {
        rule_id: row["enabled"]
        for rule_id, row in zip(rule_ids, staged, strict=True)
        if isinstance(row.get("enabled"), bool)
    }
    if "enabled" in base_defaults:
        # An existing default is preserved like the base match entries.
        choices: tuple[bool | None, ...] = (None,)
    else:
        choices = (False,) if deny_by_default else default_choices
    default, generated, exceptions = _group_rule_states(
        rule_tags,
        {rule_id: desired[rule_id] for rule_id in rule_ids},
        {},
        initial_states,
        defaults=choices,
        use_tags=use_tags,
        prune_redundant_default=True,
    )

    if default is None and choices == (False,):
        # Pruning dropped a default nothing needed; still write it for the
        # sake of rules that appear later.
        default = False
    overrides = data.get("rules") or {}
    for rule_id in rule_ids:
        if "enabled" in overrides.get(rule_id, {}):
            del overrides[rule_id]["enabled"]
            if not overrides[rule_id]:
                del overrides[rule_id]
    for rule_id, enabled in exceptions.items():
        overrides.setdefault(rule_id, {})["enabled"] = enabled
    data["rules"] = dict(sorted(overrides.items()))
    if default is not None:
        data["defaults"] = {**base_defaults, "enabled": default}
    if generated:
        data["match"] = (data.get("match") or []) + generated
    # Write the policy from broad to specific: defaults, matches, exceptions.
    order = {"defaults": 1, "match": 2, "rules": 3}
    data = {key: data[key] for key in sorted(data, key=lambda key: order.get(key, 0))}

    actual = profile_enabled_states(payloads, data)
    for rule_id, enabled in zip(rule_ids, actual, strict=True):
        if enabled != desired[rule_id]:
            raise ValueError(f"grouping would change the effective state of rule {rule_id}")
    overridden = sum(isinstance(row.get("enabled"), bool) for row in data["rules"].values())
    return GroupedProfile(data, default, tuple(generated), overridden)


def describe_where(where: dict) -> str:
    """Render a generated tag condition as a short phrase for CLI output."""
    phrases = []
    if "tags_contain_all" in where:
        phrases.append(" and ".join(where["tags_contain_all"]))
    if "tags_contain_any" in where:
        options = " or ".join(where["tags_contain_any"])
        phrases.append(f"({options})" if phrases else options)
    return " and ".join(phrases)
