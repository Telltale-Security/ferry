"""Shared profile evaluation cases for the library profile extensions."""
import copy
import io
import math
from contextlib import redirect_stderr, redirect_stdout
from unittest import TestCase
from unittest.mock import patch

from detection_tooling.profiles import (
    ProfileError,
    apply_profile as apply_in_place,
    apply_profile_with_trace as apply_profile,
    apply_profile_set,
    canonical_hash,
    profile_application_diagnostics,
    profile_enabled_states,
    validate_profile,
)


BASE_RULE = {
    "rule_id": "rule-1",
    "name": "Layered rule",
    "type": "query",
    "severity": "high",
    "risk_score": 80,
    "tags": ["OS: Windows", "Hunting"],
    "query": "process where process.name == \"cmd.exe\"",
}


class RuleProfileTests(TestCase):
    def test_ordered_matches_use_modified_payload_and_per_rule_applies_last(self):
        profile = {
            "schema_version": 1,
            "name": "Windows servers",
            "match": [
                {
                    "where": {"tags_contain_any": ["OS: Windows"]},
                    "set": {
                        "tags_append": ["Customer:Acme"],
                        "severity": "medium",
                    },
                },
                {
                    "where": {
                        "tags_contain_all": ["OS: Windows", "Customer:Acme"],
                        "severity": "medium",
                    },
                    "set": {"enabled": False, "risk_score": 40},
                },
                {
                    "where": {"risk_score_below": 50},
                    "set": {"query": "process where process.name == \"pwsh.exe\""},
                },
            ],
            "rules": {
                "rule-1": {
                    "enabled": True,
                    "risk_score": 21,
                    "tags_append": ["Per-rule"],
                }
            },
        }

        result = apply_profile(BASE_RULE, profile)

        self.assertEqual(BASE_RULE["severity"], "high")
        self.assertEqual(result.payload["severity"], "medium")
        self.assertTrue(result.enabled)
        self.assertEqual(result.payload["risk_score"], 21)
        self.assertEqual(
            result.payload["tags"],
            ["OS: Windows", "Hunting", "Customer:Acme", "Per-rule"],
        )
        self.assertIn("pwsh.exe", result.payload["query"])
        self.assertEqual(
            [application["matched"] for application in result.applications[:3]],
            [True, True, True],
        )
        self.assertEqual(result.applications[-1]["kind"], "rule_id")
        self.assertEqual(
            set(result.changed_fields),
            {"enabled", "query", "risk_score", "severity", "tags"},
        )
        self.assertEqual(result.trace()["effective_hash"], result.effective_hash)

    def test_threshold_conditions_are_strict_and_only_false_disables(self):
        profile = {
            "match": [
                {
                    "where": {"risk_score_above": 80},
                    "set": {"enabled": False},
                },
                {
                    "where": {"risk_score_below": 80},
                    "set": {"enabled": False},
                },
            ]
        }
        result = apply_profile(BASE_RULE, profile)
        self.assertTrue(result.enabled)
        self.assertEqual(
            [application["matched"] for application in result.applications],
            [False, False],
        )
        self.assertTrue(apply_profile(BASE_RULE, {"rules": {}}).enabled)
        self.assertTrue(
            apply_profile(
                {**BASE_RULE, "enabled": True},
                {"rules": {}},
            ).enabled
        )
        self.assertFalse(
            apply_profile(
                {**BASE_RULE, "enabled": False},
                {"rules": {}},
            ).enabled
        )

    def test_enabled_state_projection_preserves_order_and_validates_once(self):
        profile = {
            "match": [
                {
                    "where": {"tags_contain_any": ["OS: Windows"]},
                    "set": {
                        "tags_append": ["Customer:Acme"],
                        "severity": "medium",
                    },
                },
                {
                    "where": {
                        "tags_contain_all": ["OS: Windows", "Customer:Acme"],
                        "severity": "medium",
                    },
                    "set": {"enabled": False},
                },
            ],
            "rules": {"rule-1": {"enabled": True}},
        }
        other = {
            **BASE_RULE,
            "rule_id": "rule-2",
            "tags": ["OS: Linux"],
            "enabled": False,
        }
        expected = [
            apply_profile(BASE_RULE, profile).enabled,
            apply_profile(other, profile).enabled,
        ]

        with patch(
            "detection_tooling.profiles.validate_profile",
            wraps=validate_profile,
        ) as validator:
            states = profile_enabled_states([BASE_RULE, other], profile)

        self.assertEqual(states, expected)
        self.assertEqual(validator.call_count, 1)

    def test_defaults_apply_before_matches_and_per_rule_overrides(self):
        linux = {**BASE_RULE, "rule_id": "rule-2", "tags": ["OS: Linux"]}
        profile = {
            "schema_version": 1,
            "defaults": {"enabled": False, "tags_append": ["Customer:Acme"]},
            "match": [{
                "where": {"tags_contain_all": ["OS: Windows", "Customer:Acme"]},
                "set": {"enabled": True},
            }],
            "rules": {"rule-2": {"severity": "low"}},
        }

        windows_result = apply_profile(BASE_RULE, profile)
        linux_result = apply_profile(linux, profile)

        # The default tag is visible to the later match entry.
        self.assertTrue(windows_result.enabled)
        self.assertEqual(
            windows_result.payload["tags"],
            ["OS: Windows", "Hunting", "Customer:Acme"],
        )
        self.assertEqual(
            windows_result.applications[0],
            {"kind": "defaults", "changed": ["enabled", "tags"]},
        )
        self.assertFalse(linux_result.enabled)
        self.assertEqual(linux_result.payload["severity"], "low")
        self.assertEqual(
            profile_enabled_states([BASE_RULE, linux], profile),
            [True, False],
        )
        # A per-rule override still wins over the default.
        profile["rules"]["rule-2"]["enabled"] = True
        self.assertTrue(apply_profile(linux, profile).enabled)
        self.assertEqual(
            profile_enabled_states([BASE_RULE, linux], profile),
            [True, True],
        )

    def test_profiles_without_defaults_keep_their_trace(self):
        profile = {"match": [{"where": {"type": "query"}, "set": {"enabled": False}}]}
        result = apply_profile(BASE_RULE, profile)
        self.assertEqual([entry["kind"] for entry in result.applications], ["match"])

    def test_malformed_or_ambiguous_profile_values_block_projection(self):
        invalid_profiles = [
            {"unexpected": True},
            {"schema_version": 2},
            {"name": "  "},
            {"match": {}},
            {"match": [{"where": {}, "set": {}}]},
            {"match": [{"where": {"unknown": True}, "set": {}}]},
            {"match": [{"where": {"type": []}, "set": {}}]},
            {"match": [{"where": {"risk_score_above": math.inf}, "set": {}}]},
            {"match": [{"where": {"type": "query"}, "set": {"rule_id": "other"}}]},
            {"match": [{"where": {"type": "query"}, "set": {"enabled": "false"}}]},
            {"match": [{"where": {"type": "query"}, "set": {"tags": [""]}}]},
            {"rules": []},
            {"rules": {" rule-1": {"enabled": False}}},
            {"defaults": []},
            {"defaults": {"enabled": "false"}},
            {"defaults": {"rule_id": "other"}},
            {1: "not-a-string-key"},
        ]
        for profile in invalid_profiles:
            with self.subTest(profile=profile):
                with self.assertRaises(ProfileError):
                    validate_profile(profile)

    def test_profile_set_rejects_duplicates_and_reports_unresolved_ids(self):
        with self.assertRaisesRegex(ProfileError, "Duplicate rule_id"):
            apply_profile_set([BASE_RULE, dict(BASE_RULE)], {})

        results, unresolved = apply_profile_set(
            [BASE_RULE],
            {
                "rules": {
                    "rule-1": {"enabled": False},
                    "temporarily-removed": {"enabled": False},
                }
            },
        )
        self.assertFalse(results[0].enabled)
        self.assertEqual(unresolved, ["temporarily-removed"])

    def test_profile_application_diagnostics_warn_for_unmatched_valid_matches(self):
        profile = {
            "match": [{
                "where": {"tags_contain_any": ["OS: Linux"]},
                "set": {"enabled": False},
            }],
            "rules": {},
        }
        applications, unresolved = apply_profile_set([BASE_RULE], profile)

        self.assertEqual(unresolved, [])
        self.assertEqual(
            profile_application_diagnostics(profile, applications),
            [{
                "level": "warning",
                "kind": "unmatched-profile-match",
                "index": 1,
                "where": {"tags_contain_any": ["OS: Linux"]},
                "matched_rule_count": 0,
                "message": "Profile match 1 did not match any rule in the applied inventory.",
            }],
        )

    def test_profile_application_diagnostics_warn_when_inventory_is_empty(self):
        profile = {
            "match": [{
                "where": {"type": "query"},
                "set": {"enabled": False},
            }],
        }
        self.assertEqual(
            profile_application_diagnostics(profile, []),
            [{
                "level": "warning",
                "kind": "unmatched-profile-match",
                "index": 1,
                "where": {"type": "query"},
                "matched_rule_count": 0,
                "message": "Profile match 1 did not match any rule in the applied inventory.",
            }],
        )

    def test_canonical_hash_is_stable_strict_json(self):
        self.assertEqual(
            canonical_hash({"b": [2, 1], "a": "é"}),
            canonical_hash({"a": "é", "b": [2, 1]}),
        )
        with self.assertRaises(ValueError):
            canonical_hash({"bad": float("nan")})
        with self.assertRaises(TypeError):
            canonical_hash({"bad": {1, 2}})
        cyclic: list[object] = []
        cyclic.append(cyclic)
        with self.assertRaises(ValueError):
            canonical_hash(cyclic)


class ProfileCompatibilityTests(TestCase):
    def test_traced_application_matches_the_in_place_api_without_printing(self):
        rules = [BASE_RULE, {**BASE_RULE, "rule_id": "second", "tags": ["OS: Linux"]}]
        profile = {
            "defaults": {"enabled": False, "tags_append": ["Customer: Example"]},
            "match": [{"where": {"tags_contain_any": ["OS: Windows"]}, "set": {"enabled": True}}],
            "rules": {"second": {"enabled": True, "severity": "low"}},
        }
        expected = copy.deepcopy(rules)
        apply_in_place(expected, profile)
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            applications, missing = apply_profile_set(rules, profile)
            states = profile_enabled_states(rules, profile)
        self.assertEqual([application.payload for application in applications], expected)
        self.assertEqual(states, [item["enabled"] for item in expected])
        self.assertEqual(missing, [])
        self.assertEqual((output.getvalue(), errors.getvalue()), ("", ""))

    def test_explicit_null_override_has_the_same_semantics_as_in_place_application(self):
        base = {"rule_id": "r"}
        profile = {"defaults": {"note": None}}
        in_place = [dict(base)]
        apply_in_place(in_place, profile)
        traced = apply_profile(base, profile)
        self.assertEqual(traced.payload, in_place[0])
        self.assertIn("note", traced.payload)
        self.assertIn("note", traced.applications[0]["changed"])

    def test_diagnostics_trace_copies_do_not_mutate_the_application(self):
        application = apply_profile(BASE_RULE, {"defaults": {"enabled": False}})
        trace = application.trace()
        trace["applications"][0]["changed"].append("fake")
        self.assertNotIn("fake", application.applications[0]["changed"])

    def test_nested_non_json_keys_and_cycles_are_rejected_as_profile_errors(self):
        invalid = {"rules": {"a": {"meta": {1: "ambiguous key"}}}}
        with self.assertRaises(ProfileError):
            validate_profile(invalid)
        cyclic = []
        cyclic.append(cyclic)
        with self.assertRaises(ProfileError):
            validate_profile({"defaults": {"meta": cyclic}})

    def test_explicit_null_is_recorded_as_a_changed_field(self):
        result = apply_profile({"rule_id": "r"}, {"defaults": {"note": None}})
        self.assertEqual(result.changed_fields, ("note",))
