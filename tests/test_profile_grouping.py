import copy
import itertools
import random
import unittest

from detection_tooling import grouping as profile_grouping
from detection_tooling.grouping import group_profile
from detection_tooling.profiles import apply_profile


def rule(rule_id, enabled, *tags):
    return {"rule_id": rule_id, "enabled": enabled, "tags": list(tags)}


class ProfileGroupingTests(unittest.TestCase):
    def compact(self, rules, *, protected=(), base=None):
        original = copy.deepcopy(rules)
        catalog = {item["rule_id"]: item for item in rules}
        captured = {rule_id: item["enabled"] for rule_id, item in catalog.items() if rule_id not in protected}
        data = copy.deepcopy(base or {})
        overrides = data.setdefault("rules", {})
        for rule_id, enabled in captured.items():
            overrides.setdefault(rule_id, {})["enabled"] = enabled
        expected = copy.deepcopy(rules)
        apply_profile(expected, data)

        grouped = group_profile(data, catalog, captured)[0]

        actual = copy.deepcopy(rules)
        apply_profile(actual, grouped)
        self.assertEqual(
            [{**item, "enabled": item.get("enabled") is not False} for item in actual],
            [{**item, "enabled": item.get("enabled") is not False} for item in expected],
        )
        self.assertEqual(rules, original)
        return grouped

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
        apply_profile(future, grouped)
        self.assertEqual([item["enabled"] for item in future], [False, True])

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

    def test_related_exceptions_and_exceptions_to_them_form_categories(self):
        rules = [rule(f"main-{index}", True, "OS: Windows") for index in range(40)]
        rules += [rule(f"off-{index}", False, "OS: Windows", "Tactic: Discovery") for index in range(20)]
        rules += [
            rule(f"service-{index}", True, "OS: Windows", "Tactic: Discovery", "Data Source: Service")
            for index in range(6)
        ]
        rules += [rule(f"linux-{index}", True, "OS: Linux", "Tactic: Discovery") for index in range(30)]

        grouped = self.compact(rules)

        disabled = [entry for entry in grouped["match"] if entry["set"]["enabled"] is False]
        self.assertEqual(disabled, [{
            "where": {"tags_contain_all": ["OS: Windows", "Tactic: Discovery"]},
            "set": {"enabled": False},
        }])
        self.assertEqual(grouped["rules"], {})
        self.assertLess(len(grouped["match"]), 6)
        service_rules = [rule("future-service", False, "OS: Windows", "Tactic: Discovery", "Data Source: Service")]
        apply_profile(service_rules, grouped)
        self.assertTrue(service_rules[0]["enabled"])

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

    def test_uncaptured_local_rule_is_protected_from_category_changes(self):
        rules = [rule(f"win-{index}", True, "OS: Windows") for index in range(20)]
        rules.append(rule("local-only", False, "OS: Windows"))

        grouped = self.compact(rules, protected={"local-only"})

        self.assertEqual(grouped["rules"], {"local-only": {"enabled": False}})
        self.assertEqual(len(grouped["match"]), 1)

    def test_implicit_enabled_source_default_is_protected(self):
        rules = [rule(f"win-{index}", False, "OS: Windows") for index in range(20)]
        rules.append({"rule_id": "local-only", "tags": ["OS: Windows"]})

        grouped = self.compact(rules, protected={"local-only"})

        self.assertEqual(grouped["rules"]["local-only"], {"enabled": True})

    def test_existing_tuning_and_tag_edits_keep_their_meaning(self):
        rules = [rule(f"rule-{index}", index != 0, "Original") for index in range(12)]
        base = {
            "match": [{"where": {"tags_contain_any": ["Original"]}, "set": {"tags_append": ["Reviewed"]}}],
            "rules": {
                "rule-0": {"severity": "low", "tags": ["Custom"]},
                "rule-1": {"risk_score": 21, "tags_append": ["Analyst"]},
                "unloaded": {"enabled": False, "query": "preserve this"},
            },
            "telemetry": {"lookback": "7d"},
        }

        grouped = self.compact(rules, base=base)

        self.assertEqual(grouped["match"][0], base["match"][0])
        self.assertEqual(grouped["rules"]["rule-0"]["severity"], "low")
        self.assertEqual(grouped["rules"]["rule-0"]["tags"], ["Custom"])
        self.assertEqual(grouped["rules"]["rule-1"], base["rules"]["rule-1"])
        self.assertEqual(grouped["rules"]["unloaded"], base["rules"]["unloaded"])
        self.assertEqual(grouped["telemetry"], base["telemetry"])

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

        grouped = self.compact(rules, base=base)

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
            protected = {item["rule_id"] for item in rules[-5:]}
            with self.subTest(seed=seed):
                grouped = self.compact(rules, protected=protected)
                reversed_grouped = self.compact(list(reversed(rules)), protected=protected)
                self.assertEqual(grouped, reversed_grouped)
                for entry in grouped.get("match", []):
                    options = entry["where"].get("tags_contain_any", [])
                    self.assertLessEqual(len({tag.split(":")[0] for tag in options}), 1)
                    self.assertLessEqual(len(entry["where"].get("tags_contain_all", [])), 2)
                # Refreshing from the generated profile keeps it unchanged.
                self.assertEqual(self.compact(rules, protected=protected, base=grouped), grouped)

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


if __name__ == "__main__":
    unittest.main()
