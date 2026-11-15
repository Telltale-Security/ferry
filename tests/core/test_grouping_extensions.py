"""Grouping rule enablement into tag policies, and rendering profiles as YAML.

The grouping search is ported from detection-tooling's ``grouping`` module, so
these cases mirror that project's suite: a profile built here has to be the
profile ``build_profile.py`` would have written for the same rules.
"""
from __future__ import annotations

import copy
import itertools
import random
from unittest import mock

import yaml
from unittest import TestCase as SimpleTestCase

from detection_tooling import grouping as profile_grouping
from detection_tooling.profiles import PROFILE_HEADER as HEADER, dump_profile_yaml
from detection_tooling.profiles import (
    profile_enabled_states,
    profile_tracked_states,
    validate_profile,
)


def rule(rule_id, enabled, *tags):
    return {"rule_id": rule_id, "enabled": enabled, "tags": list(tags)}


class GroupingTests(SimpleTestCase):
    def compact(self, rules, *, base=None, desired=None, **options):
        """Group `rules` and prove every rule keeps the state it was given."""
        original = copy.deepcopy(rules)
        wanted = desired or {item["rule_id"]: item["enabled"] for item in rules}
        grouped = profile_grouping.group_profile_result(
            base or {}, rules, wanted,
            **{"default_choices": (None, False, True), "deny_by_default": False, **options},
        )
        validate_profile(grouped.payload)
        self.assertEqual(
            profile_enabled_states(rules, grouped.payload),
            [wanted[item["rule_id"]] for item in rules],
        )
        self.assertEqual(rules, original)
        return grouped.payload

    def test_whole_categories_become_two_matches(self):
        rules = [rule(f"win-{index}", True, "OS: Windows") for index in range(20)]
        rules += [rule(f"linux-{index}", False, "OS: Linux") for index in range(10)]

        grouped = self.compact(rules)

        self.assertEqual(len(grouped["match"]), 2)
        self.assertEqual(grouped["rules"], {})

    def test_default_disables_everything_outside_the_enabled_categories(self):
        rules = [rule(f"win-{index}", True, "OS: Windows") for index in range(20)]
        rules += [rule(f"linux-{index}", True, "OS: Linux") for index in range(10)]
        # Disabled rules share no category, so only a default can cover them.
        rules += [rule(f"cloud-{index}", False, "Domain: Cloud", f"Platform: P{index}") for index in range(6)]
        rules += [rule(f"mac-{index}", False, "OS: macOS", f"Data Source: D{index}") for index in range(6)]
        rules += [rule(f"saas-{index}", False, "Domain: SaaS", f"Platform: Q{index}") for index in range(6)]

        grouped = self.compact(rules)

        self.assertEqual(grouped["defaults"], {"enabled": False})
        self.assertEqual(grouped["match"], [
            {"where": {"tags_contain_any": ["OS: Linux", "OS: Windows"]}, "set": {"enabled": True}},
        ])
        self.assertEqual(grouped["rules"], {})
        future = [rule("future-cloud", True, "Domain: Cloud"), rule("future-linux", False, "OS: Linux")]
        self.assertEqual(profile_enabled_states(future, grouped), [False, True])

    def test_only_tags_from_one_family_share_an_entry(self):
        rules = [rule(f"win-{index}", True, "OS: Windows") for index in range(20)]
        rules += [rule(f"linux-{index}", True, "OS: Linux") for index in range(15)]
        rules += [rule(f"net-{index}", True, "Domain: Network") for index in range(8)]
        rules += [rule(f"cloud-{index}", False, "Domain: Cloud") for index in range(10)]
        rules += [rule(f"okta-{index}", False, "Platform: Okta") for index in range(6)]
        rules += [rule(f"mac-{index}", False, "OS: macOS") for index in range(7)]

        grouped = self.compact(rules)

        self.assertEqual(grouped["defaults"], {"enabled": False})
        self.assertEqual(grouped["match"], [
            {"where": {"tags_contain_any": ["OS: Linux", "OS: Windows"]}, "set": {"enabled": True}},
            {"where": {"tags_contain_all": ["Domain: Network"]}, "set": {"enabled": True}},
        ])
        self.assertEqual(grouped["rules"], {})

    def test_exclusions_are_restored_for_cross_platform_rules(self):
        # Enable everything except Cloud rules and macOS-only rules.
        rules = [rule(f"win-{index}", True, "OS: Windows") for index in range(20)]
        rules += [rule(f"linux-{index}", True, "OS: Linux") for index in range(15)]
        rules += [rule(f"mac-{index}", False, "OS: macOS") for index in range(10)]
        rules += [rule(f"mac-win-{index}", True, "OS: macOS", "OS: Windows") for index in range(5)]
        rules += [rule(f"mac-linux-{index}", True, "OS: macOS", "OS: Linux") for index in range(5)]
        rules += [rule(f"cloud-win-{index}", False, "Domain: Cloud", "OS: Windows") for index in range(3)]
        rules += [rule(f"cloud-linux-{index}", False, "Domain: Cloud", "OS: Linux") for index in range(3)]
        rules += [rule(f"other-{index}", True, f"Data Source: D{index}") for index in range(10)]

        grouped = self.compact(rules)

        self.assertEqual(grouped["defaults"], {"enabled": True})
        self.assertEqual(grouped["match"], [
            {"where": {"tags_contain_all": ["OS: macOS"]}, "set": {"enabled": False}},
            {"where": {"tags_contain_any": ["OS: Linux", "OS: Windows"]}, "set": {"enabled": True}},
            {"where": {"tags_contain_all": ["Domain: Cloud"]}, "set": {"enabled": False}},
        ])
        self.assertEqual(grouped["rules"], {})

    def test_default_without_categories(self):
        rules = [rule(f"rule-{index}", index < 3, f"Unique {index}") for index in range(20)]

        grouped = self.compact(rules)

        self.assertEqual(grouped["defaults"], {"enabled": False})
        self.assertNotIn("match", grouped)
        self.assertEqual(grouped["rules"], {f"rule-{index}": {"enabled": True} for index in range(3)})

    def test_preferred_family_wins_for_nearly_identical_tags(self):
        rules = [rule(f"win-{index}", True, "OS: Windows", "Platform: Windows") for index in range(20)]
        rules.append(rule("alert", True, "Platform: Windows"))
        rules += [rule(f"linux-{index}", True, "OS: Linux", "Platform: Linux") for index in range(20)]
        rules += [rule(f"off-{index}", False, f"Domain: D{index}") for index in range(10)]

        grouped = self.compact(rules)

        self.assertEqual(grouped["match"][-1], {
            "where": {"tags_contain_any": ["OS: Linux", "OS: Windows"]}, "set": {"enabled": True},
        })
        self.assertEqual(grouped["rules"], {"alert": {"enabled": True}})

    def test_incidental_tags_need_larger_groups(self):
        rules = [rule(f"win-{index}", True, "OS: Windows") for index in range(30)]
        rules += [rule(f"noisy-{index}", False, "OS: Windows", "Noise: High") for index in range(2)]
        rules += [rule(f"discovery-{index}", False, "OS: Windows", "Tactic: Discovery") for index in range(2)]

        grouped = self.compact(rules)

        tags = {tag for entry in grouped["match"] for values in entry["where"].values() for tag in values}
        self.assertIn("Tactic: Discovery", tags)
        self.assertNotIn("Noise: High", tags)
        self.assertEqual(grouped["rules"], {f"noisy-{index}": {"enabled": False} for index in range(2)})

    def test_large_category_with_two_unrelated_exceptions(self):
        rules = [rule(f"win-{index}", index >= 2, "OS: Windows", f"unique-{index}") for index in range(30)]

        grouped = self.compact(rules)

        self.assertEqual(grouped["match"], [
            {"where": {"tags_contain_all": ["OS: Windows"]}, "set": {"enabled": True}},
        ])
        self.assertEqual(grouped["rules"], {"win-0": {"enabled": False}, "win-1": {"enabled": False}})

    def test_two_related_exceptions_become_a_category(self):
        rules = [rule(f"win-{index}", True, "OS: Windows") for index in range(20)]
        rules += [rule(f"off-{index}", False, "OS: Windows", "Noisy") for index in range(2)]

        grouped = self.compact(rules)

        self.assertEqual(grouped["rules"], {})
        self.assertEqual(grouped["match"][-1], {
            "where": {"tags_contain_all": ["Noisy"]}, "set": {"enabled": False},
        })

    def test_intersections_use_at_most_two_tags(self):
        rules = [
            rule(f"{a}-{b}-{c}-{index}", bool(a and b and c), f"A:{a}", f"B:{b}", f"C:{c}")
            for a, b, c in itertools.product((0, 1), repeat=3)
            for index in range(2)
        ]

        grouped = self.compact(rules)

        for entry in grouped.get("match", []):
            self.assertLessEqual(len(entry["where"].get("tags_contain_all", [])), 2)
        self.assertEqual(len(grouped["rules"]), 2)

    def test_internal_and_documentation_tags_never_form_categories(self):
        rules = [rule("one", True), rule("two", True, "__internal_immutable:true")]
        rules += [rule("three", True, "__internal_immutable:true")]
        rules += [rule(f"guide-{index}", False, "Resources: Investigation Guide") for index in range(3)]

        grouped = self.compact(rules)

        tags = [tag for entry in grouped.get("match", []) for values in entry["where"].values() for tag in values]
        self.assertEqual(tags, [])
        self.assertEqual(len(grouped["rules"]), 3)

    def test_existing_tuning_and_tag_edits_keep_their_meaning(self):
        rules = [rule(f"rule-{index}", index != 0, "Original") for index in range(12)]
        base = {
            "match": [{"where": {"tags_contain_any": ["Original"]}, "set": {"tags_append": ["Reviewed"]}}],
            "rules": {
                "rule-0": {"severity": "low", "tags": ["Custom"]},
                "rule-1": {"risk_score": 21, "tags_append": ["Analyst"]},
                "unloaded": {"enabled": False, "query": "preserve this"},
            },
            "name": "Keep me",
        }

        grouped = self.compact(rules, base=base)

        self.assertEqual(grouped["match"][0], base["match"][0])
        self.assertEqual(grouped["rules"]["rule-0"]["severity"], "low")
        self.assertEqual(grouped["rules"]["rule-0"]["tags"], ["Custom"])
        self.assertEqual(grouped["rules"]["rule-1"], base["rules"]["rule-1"])
        self.assertEqual(grouped["rules"]["unloaded"], base["rules"]["unloaded"])
        self.assertEqual(grouped["name"], "Keep me")
        self.assertEqual(list(grouped)[0], "name")

    def test_existing_grouped_profile_is_reused_when_refreshed(self):
        rules = [rule(f"win-{index}", index != 0, "OS: Windows") for index in range(20)]
        first = self.compact(rules)

        second = self.compact(rules, base=first)

        self.assertEqual(second, first)

    def test_generated_default_leaves_base_match_assignments(self):
        rules = [rule(f"win-{index}", True, "OS: Windows") for index in range(20)]
        rules += [rule(f"linux-{index}", True, "OS: Linux") for index in range(15)]
        rules += [rule(f"mac-{index}", True, "OS: macOS") for index in range(6)]
        rules += [rule(f"off-{index}", False, f"Domain: D{index}") for index in range(10)]
        base = {
            "defaults": {"severity": "low"},
            "match": [{"where": {"tags_contain_all": ["OS: macOS"]}, "set": {"enabled": True}}],
        }

        grouped = self.compact(rules, base=base)

        # Base matches run after the default, so the macOS rules stay enabled.
        self.assertEqual(grouped["defaults"], {"severity": "low", "enabled": False})
        self.assertEqual(grouped["match"], [
            base["match"][0],
            {"where": {"tags_contain_any": ["OS: Linux", "OS: Windows"]}, "set": {"enabled": True}},
        ])
        self.assertEqual(grouped["rules"], {})
        self.assertEqual(list(grouped), ["defaults", "match", "rules"])

    def test_existing_default_is_preserved(self):
        rules = [rule(f"win-{index}", False, "OS: Windows") for index in range(20)]
        rules += [rule(f"linux-{index}", True, "OS: Linux") for index in range(10)]
        base = {"defaults": {"enabled": True}}

        grouped = self.compact(rules, base=base)

        self.assertEqual(grouped["defaults"], {"enabled": True})
        self.assertEqual(grouped["match"], [
            {"where": {"tags_contain_all": ["OS: Windows"]}, "set": {"enabled": False}},
        ])
        self.assertEqual(grouped["rules"], {})

    def test_changed_states_override_previous_category_policy(self):
        rules = [rule(f"win-{index}", False, "OS: Windows") for index in range(20)]
        base = {"match": [{"where": {"tags_contain_all": ["OS: Windows"]}, "set": {"enabled": True}}]}
        # The profile enables every rule, but all of them should now be off.
        rules = [{key: value for key, value in item.items() if key != "enabled"} for item in rules]
        desired = {item["rule_id"]: False for item in rules}

        grouped = self.compact(rules, base=base, desired=desired)

        self.assertEqual(grouped["match"][0], base["match"][0])
        self.assertFalse(grouped["match"][-1]["set"]["enabled"])
        self.assertEqual(grouped["rules"], {})

    def test_random_overlaps_preserve_states_and_are_deterministic(self):
        for seed in range(30):
            randomizer = random.Random(seed)
            rules = [
                rule(
                    f"rule-{index}", bool(randomizer.getrandbits(1)),
                    *[f"{family}: {tag}" for family in ("OS", "Tactic") for tag in range(4)
                      if randomizer.random() < 0.4],
                )
                for index in range(40)
            ]
            with self.subTest(seed=seed):
                grouped = self.compact(rules)
                reversed_grouped = self.compact(list(reversed(rules)))
                self.assertEqual(grouped, reversed_grouped)
                for entry in grouped.get("match", []):
                    options = entry["where"].get("tags_contain_any", [])
                    self.assertLessEqual(len({tag.split(":")[0] for tag in options}), 1)
                    self.assertLessEqual(len(entry["where"].get("tags_contain_all", [])), 2)
                # Refreshing from the generated profile keeps it unchanged.
                self.assertEqual(self.compact(rules, base=grouped), grouped)

    def test_policy_descriptions(self):
        cases = [
            ({"tags_contain_all": ["OS: Windows"]}, "OS: Windows"),
            ({"tags_contain_any": ["OS: Linux", "OS: Windows"]}, "OS: Linux or OS: Windows"),
            ({"tags_contain_all": ["OS: Windows", "Tactic: Discovery"]}, "OS: Windows and Tactic: Discovery"),
            (
                {"tags_contain_all": ["OS: Windows"], "tags_contain_any": ["Tactic: Collection", "Tactic: Discovery"]},
                "OS: Windows and (Tactic: Collection or Tactic: Discovery)",
            ),
        ]
        for where, expected in cases:
            with self.subTest(where=where):
                self.assertEqual(profile_grouping.describe_where(where), expected)


class ProfileBuildGroupingTests(SimpleTestCase):
    """Behaviour specific to building a profile through the library API."""

    def mixed_inventory(self):
        rules = [rule(f"win-{index}", index < 18, "OS: Windows") for index in range(20)]
        rules += [rule(f"linux-{index}", False, "OS: Linux") for index in range(10)]
        return rules

    def group(self, rules, base=None, **options):
        wanted = {item["rule_id"]: item["enabled"] for item in rules}
        return profile_grouping.group_profile_result(base or {}, rules, wanted, **options)

    def test_leading_deny_all_clause_becomes_a_disabled_default(self):
        deny_all = {"where": {"tags_contain_all": []}, "set": {"enabled": False}}
        base = {"schema_version": 1, "name": "Generated", "match": [deny_all],
                "rules": {f"win-{index}": {"enabled": True} for index in range(18)}}

        grouped = self.group(self.mixed_inventory(), base)

        self.assertEqual(grouped.payload["defaults"], {"enabled": False})
        self.assertNotIn(deny_all, grouped.payload.get("match", []))
        self.assertEqual(list(grouped.payload)[:2], ["schema_version", "name"])
        self.assertEqual(grouped.default, None)

    def test_default_choices_can_forbid_enabling_future_rules(self):
        # Almost everything is enabled and shares nothing, so an unrestricted
        # search enables by default and lists the exceptions.
        rules = [rule(f"on-{index}", True, f"Unique {index}") for index in range(20)]
        rules += [rule(f"off-{index}", False, f"Other {index}") for index in range(3)]

        unrestricted = self.group(rules, default_choices=(None, False, True), deny_by_default=False)
        careful = self.group(rules)

        self.assertEqual(unrestricted.default, True)
        self.assertIsNot(careful.payload["defaults"]["enabled"], True)
        self.assertEqual(len(careful.payload["rules"]), 20)

    def test_a_disabled_default_is_written_even_when_categories_cover_everything(self):
        rules = [rule(f"win-{index}", True, "OS: Windows") for index in range(20)]
        rules += [rule(f"linux-{index}", False, "OS: Linux") for index in range(10)]

        searched = self.group(rules, deny_by_default=False)
        careful = self.group(rules)
        future = [rule("future", True, "Domain: Cloud")]

        self.assertNotIn("defaults", searched.payload)
        self.assertEqual(careful.payload["defaults"], {"enabled": False})
        self.assertEqual(profile_enabled_states(future, careful.payload), [False])

    def test_an_explicit_default_is_never_replaced(self):
        rules = [rule(f"win-{index}", True, "OS: Windows") for index in range(20)]
        rules += [rule(f"linux-{index}", True, "OS: Linux") for index in range(10)]

        grouped = self.group(rules, {"defaults": {"enabled": True}})

        self.assertEqual(grouped.payload["defaults"], {"enabled": True})

    def test_without_tags_only_enabled_rules_are_listed(self):
        grouped = self.group(self.mixed_inventory(), use_tags=False)

        self.assertNotIn("match", grouped.payload)
        self.assertEqual(grouped.payload["defaults"], {"enabled": False})
        self.assertEqual(
            grouped.payload["rules"],
            {f"win-{index}": {"enabled": True} for index in range(18)},
        )
        self.assertEqual(grouped.exceptions, 18)

    def test_listing_by_id_replaces_earlier_category_entries(self):
        rules = self.mixed_inventory()
        grouped = self.group(rules).payload
        self.assertTrue(grouped["match"])

        listed = self.group(rules, grouped, use_tags=False).payload

        self.assertNotIn("match", listed)
        self.assertEqual(listed["defaults"], {"enabled": False})
        self.assertEqual(listed["rules"], {f"win-{index}": {"enabled": True} for index in range(18)})

    def test_listing_by_id_keeps_tuning_set_beside_enablement(self):
        rules = self.mixed_inventory()
        base = {
            "defaults": {"enabled": True, "severity": "low"},
            "match": [
                {"where": {"tags_contain_any": ["OS: Linux"]}, "set": {"enabled": False, "risk_score": 10}},
                {"where": {"tags_contain_any": ["OS: Windows"]}, "set": {"enabled": True}},
            ],
        }

        listed = self.group(rules, base, use_tags=False).payload

        self.assertEqual(listed["defaults"], {"severity": "low", "enabled": False})
        self.assertEqual(listed["match"], [
            {"where": {"tags_contain_any": ["OS: Linux"]}, "set": {"risk_score": 10}},
        ])

    def test_search_bounds_never_change_a_rules_state(self):
        for seed in range(10):
            randomizer = random.Random(seed)
            rules = [
                rule(
                    f"rule-{index}", bool(randomizer.getrandbits(1)),
                    *[f"{family}: {tag}" for family in ("OS", "Tactic", "Domain") for tag in range(5)
                      if randomizer.random() < 0.4],
                )
                for index in range(60)
            ]
            with self.subTest(seed=seed), \
                    mock.patch.object(profile_grouping, "MAX_TAGS", 4), \
                    mock.patch.object(profile_grouping, "MAX_CATEGORIES", 6):
                # group_profile verifies every rule's state itself and raises
                # if a bound made the result drift.
                grouped = self.group(rules)
                self.assertLessEqual(len(grouped.policies), 12)  # two states per candidate

    def test_summary_counts_the_individual_overrides_it_wrote(self):
        grouped = self.group(self.mixed_inventory())

        self.assertEqual(grouped.exceptions, 2)
        self.assertEqual(len(grouped.policies), 1)
        self.assertEqual(grouped.payload["defaults"], {"enabled": False})

    def test_unknown_or_duplicate_rules_are_refused(self):
        with self.assertRaisesRegex(ValueError, "unique rule_id"):
            self.group([rule("same", True), rule("same", False)])
        with self.assertRaisesRegex(ValueError, "no desired state"):
            profile_grouping.group_profile_result({}, [rule("a", True)], {})

    def test_a_grouping_that_would_change_a_rule_is_not_returned(self):
        original = profile_grouping._group_rule_states

        def drop_exceptions(*args, **kwargs):
            default, matches, _ = original(*args, **kwargs)
            return default, matches, {}

        with mock.patch.object(profile_grouping, "_group_rule_states", drop_exceptions):
            with self.assertRaisesRegex(ValueError, "would change the effective state"):
                self.group(self.mixed_inventory())


class TrackedStateTests(SimpleTestCase):
    def test_per_rule_overrides_can_be_left_out(self):
        rules = [rule("a", True, "OS: Windows"), {"rule_id": "b", "tags": ["OS: Linux"]}]
        profile = {
            "defaults": {"tags_append": ["Defaulted"]},
            "match": [{"where": {"tags_contain_any": ["OS: Linux"]}, "set": {"enabled": False}}],
            "rules": {"a": {"enabled": False}, "b": {"enabled": True}},
        }

        staged = profile_tracked_states(rules, profile, per_rule=False)
        final = profile_tracked_states(rules, profile)

        self.assertEqual(staged[0]["enabled"], True)
        self.assertEqual(staged[1]["enabled"], False)
        self.assertIn("Defaulted", staged[0]["tags"])
        self.assertEqual([row["enabled"] for row in final], [False, True])

    def test_a_row_has_no_enabled_key_until_something_assigns_one(self):
        staged = profile_tracked_states([{"rule_id": "a", "tags": []}], {"rules": {"b": {"enabled": True}}})

        self.assertNotIn("enabled", staged[0])

    def test_enabled_states_still_treat_unassigned_rules_as_enabled(self):
        states = profile_enabled_states(
            [{"rule_id": "a"}, rule("b", False), rule("c", True)], {"rules": {"c": {"enabled": False}}},
        )

        self.assertEqual(states, [True, False, False])


class ProfileYamlTests(SimpleTestCase):
    PAYLOAD = {
        "schema_version": 1,
        "name": "Example",
        "defaults": {"enabled": False},
        "match": [{"where": {"tags_contain_any": ["OS: Windows"]}, "set": {"enabled": True}}],
        "rules": {"rule-a": {"enabled": False}, "rule-b": {"enabled": True, "severity": "low"}},
    }

    def test_rules_are_named_in_comments_without_changing_the_profile(self):
        text = dump_profile_yaml(self.PAYLOAD, {"rule-a": "Rule A", "rule-b": "  Rule\nB  "})

        self.assertTrue(text.startswith(HEADER))
        self.assertIn("rule-a:  # Rule A", text)
        self.assertIn("rule-b:  # Rule B", text)
        self.assertEqual(yaml.safe_load(text), self.PAYLOAD)

    def test_rule_names_from_untrusted_sources_cannot_break_the_document(self):
        titles = {
            "rule-a": "escape \x1b[31m title",
            "rule-b": "line break and\x85next",
            "rule-c": "tab\tand\x00nul",
        }

        text = dump_profile_yaml(self.PAYLOAD, titles)

        self.assertEqual(yaml.safe_load(text), self.PAYLOAD)
        self.assertIn("rule-a:  # escape [31m title", text)
        self.assertIn("# line break and next", text)

    def test_no_names_gives_the_plain_document(self):
        text = dump_profile_yaml(self.PAYLOAD)

        self.assertNotIn("#", text.removeprefix(HEADER))
        self.assertEqual(yaml.safe_load(text), self.PAYLOAD)
        self.assertEqual(dump_profile_yaml(self.PAYLOAD, header=False), text.removeprefix(HEADER))

    def test_long_and_odd_rule_ids_survive_annotation(self):
        long_id = "rule-" + "x" * 200
        odd_id = "needs: quoting # really"
        payload = {"rules": {long_id: {"enabled": True}, odd_id: {"enabled": False}}}

        text = dump_profile_yaml(payload, {long_id: "Long one", odd_id: "Odd one"})

        self.assertEqual(yaml.safe_load(text), payload)
        self.assertIn("Long one", text)

    def test_key_order_is_kept_for_editing(self):
        payload = {"rules": {"b": {"enabled": True}, "a": {"enabled": True}}, "name": "Z", "schema_version": 1}

        self.assertEqual(list(yaml.safe_load(dump_profile_yaml(payload, {"a": "A"}))), ["rules", "name", "schema_version"])
        self.assertEqual(list(yaml.safe_load(dump_profile_yaml(payload))["rules"]), ["b", "a"])


class GroupingCompatibilityTests(SimpleTestCase):
    def test_low_level_allowed_defaults_are_respected_after_pruning(self):
        default, policies, exceptions = profile_grouping.group_rule_states(
            {"a": frozenset(), "b": frozenset()}, {"a": False, "b": False}, {},
            defaults=(False,),
        )
        self.assertEqual((default, policies, exceptions), (False, [], {}))

    def test_low_level_deny_by_default_covers_an_empty_inventory(self):
        self.assertEqual(
            profile_grouping.group_rule_states({}, {}, {}, deny_by_default=True),
            (False, [], {}),
        )

    def test_invalid_default_choices_are_rejected(self):
        for choices in ((), (0,), ("false",)):
            with self.subTest(choices=choices), self.assertRaises(ValueError):
                profile_grouping.group_rule_states({}, {}, {}, defaults=choices)

    def test_legacy_tuple_api_accepts_ungrouped_and_deny_by_default_controls(self):
        rules = [rule("windows", True, "OS: Windows"), rule("linux", False, "OS: Linux")]
        catalog = {item["rule_id"]: item for item in rules}
        wanted = {item["rule_id"]: item["enabled"] for item in rules}
        base = {"rules": {rule_id: {"enabled": enabled} for rule_id, enabled in wanted.items()}}
        grouped, default, policies, count = profile_grouping.group_profile(
            base, catalog, wanted, use_tags=False, deny_by_default=True,
        )
        self.assertEqual(default, False)
        self.assertEqual(policies, [])
        self.assertEqual(count, 1)
        self.assertEqual(profile_enabled_states(rules, grouped), [True, False])
