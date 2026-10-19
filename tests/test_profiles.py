import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from detection_tooling import profiles
from detection_tooling.profiles import ProfileError, apply_profile, dump_profile, load_profile, validate_profile, write_profile


class ProfileOverlayTests(unittest.TestCase):
    def test_defaults_apply_before_match_entries_and_rule_overrides(self) -> None:
        profile = {
            "defaults": {"enabled": False, "severity": "low"},
            "match": [{"where": {"tags_contain_any": ["OS: Linux"]}, "set": {"enabled": True}}],
            "rules": {"three": {"enabled": True}},
        }
        rules = [
            {"rule_id": "one", "tags": ["OS: Linux"]},
            {"rule_id": "two", "tags": ["OS: macOS"], "enabled": True},
            {"rule_id": "three", "tags": ["OS: macOS"]},
        ]

        disabled, modified = apply_profile(rules, profile)

        self.assertEqual([rule["enabled"] for rule in rules], [True, False, True])
        self.assertEqual({rule["severity"] for rule in rules}, {"low"})
        self.assertEqual((disabled, modified), (1, 3))

    def test_tag_replacement_and_append_do_not_mutate_profile_or_other_rules(self) -> None:
        profile = {"match": [
            {"where": {"tags_contain_all": []}, "set": {"tags": ["Base"]}},
            {"where": {"tags_contain_all": ["Base"]}, "set": {"tags_append": ["Reviewed"]}},
        ]}
        rules = [{"rule_id": "one"}, {"rule_id": "two"}]

        apply_profile(rules, profile)

        self.assertEqual([rule["tags"] for rule in rules], [["Base", "Reviewed"], ["Base", "Reviewed"]])
        self.assertEqual(profile["match"][0]["set"]["tags"], ["Base"])
        self.assertIsNot(rules[0]["tags"], rules[1]["tags"])

    def test_per_rule_override_wins_over_layered_match_rules(self) -> None:
        rules = [
            {"rule_id": "rule-one", "type": "query", "severity": "high", "risk_score": 80, "tags": ["OS: Windows"]},
            {"rule_id": "rule-two", "type": "eql", "severity": "medium", "risk_score": 40, "tags": ["OS: Linux"]},
        ]
        profile = {
            "match": [
                {"where": {"risk_score_above": 70}, "set": {"severity": "medium", "tags_append": ["Reviewed"]}},
                {"where": {"tags_contain_any": ["OS: Windows"]}, "set": {"enabled": False}},
            ],
            "rules": {"rule-one": {"severity": "low", "risk_score": 21}},
        }

        disabled, modified = apply_profile(rules, profile)

        self.assertEqual((disabled, modified), (1, 1))
        self.assertEqual(rules[0]["severity"], "low")
        self.assertEqual(rules[0]["risk_score"], 21)
        self.assertEqual(rules[0]["tags"], ["OS: Windows", "Reviewed"])
        self.assertNotIn("enabled", rules[1])

    def test_tag_type_severity_and_risk_score_conditions(self) -> None:
        rule = {"rule_id": "r", "type": "eql", "severity": "high", "risk_score": 50, "tags": ["A", "B"]}
        cases = [
            ({"tags_contain_any": ["B", "C"]}, True),
            ({"tags_contain_all": ["A", "C"]}, False),
            ({"tags_contain_all": []}, True),  # selects every rule
            ({"tags_not_contain": ["C"]}, True),
            ({"type": ["query", "eql"]}, True),
            ({"severity": "low"}, False),
            ({"risk_score_above": 50}, False),
            ({"risk_score_below": 51}, True),
        ]
        for where, expected in cases:
            with self.subTest(where=where):
                self.assertIs(profiles.matches_where(rule, where), expected)
        # A missing risk score never satisfies a numeric condition.
        self.assertFalse(profiles.matches_where({"rule_id": "r"}, {"risk_score_below": 10}))


class ProfileValidationTests(unittest.TestCase):
    def test_rejects_ambiguous_profiles(self) -> None:
        invalid = [
            [],
            {"unexpected": True},
            {"schema_version": 2},
            {"name": " "},
            {"defaults": ["enabled"]},
            {"defaults": {"enabled": "false"}},
            {"match": {}},
            {"match": [{"where": {}, "set": {}}]},
            {"match": [{"where": {"type": "query"}}]},
            # A typo used to be skipped, which made the entry match every rule.
            {"match": [{"where": {"tags_contian_any": ["OS: Linux"]}, "set": {"enabled": False}}]},
            {"match": [{"where": {"type": []}, "set": {}}]},
            {"match": [{"where": {"risk_score_above": "70"}, "set": {}}]},
            {"match": [{"where": {"type": "query"}, "set": {"rule_id": "other"}}]},
            {"match": [{"where": {"type": "query"}, "set": {"tags_append": "Reviewed"}}]},
            {"rules": []},
            {"rules": {" padded": {"enabled": False}}},
            {"rules": {"one": "disabled"}},
            {"rules": {"one": {"from": float("nan")}}},
        ]
        for data in invalid:
            with self.subTest(data=data), self.assertRaises(ProfileError):
                validate_profile(data)

    def test_old_environment_keys_point_to_the_config_file(self) -> None:
        with self.assertRaisesRegex(ProfileError, "rule_dirs, telemetry no longer belong in a profile"):
            validate_profile({"rule_dirs": ["rules"], "telemetry": {}, "rules": {}})

    def test_accepts_profiles_generated_by_applications(self) -> None:
        # Shape of a profile an application generates through the library API.
        generated = {
            "schema_version": 1,
            "name": "Acme recommended detections",
            "match": [{"where": {"tags_contain_all": []}, "set": {"enabled": False}}],
            "rules": {"rule-1": {"enabled": True}, "rule-2": {"enabled": False, "severity": "low"}},
        }
        validate_profile(generated)
        rules = [{"rule_id": "rule-1"}, {"rule_id": "rule-2"}, {"rule_id": "rule-3", "enabled": True}]
        apply_profile(rules, generated)
        self.assertEqual([rule["enabled"] for rule in rules], [True, False, False])

    def test_load_reports_the_file_and_accepts_empty_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.yml"
            path.write_text("defaults:\n  - enabled\n", encoding="utf-8")
            with self.assertRaisesRegex(ProfileError, f"{path}: 'defaults' must be a mapping"):
                load_profile(path)
            path.write_text("", encoding="utf-8")
            self.assertEqual(load_profile(path).data, {})
            self.assertEqual(load_profile(path).name, "profile")
            with self.assertRaisesRegex(ProfileError, "profile not found"):
                load_profile(Path(directory) / "missing.yml")


class ProfileWriterTests(unittest.TestCase):
    def test_rule_overrides_are_annotated_with_rule_names(self):
        data = {
            "defaults": {"enabled": False},
            "match": [{"where": {"tags_contain_all": ["OS: Windows"]}, "set": {"enabled": True}}],
            "rules": {
                "9a1a2dae-0b5f-4c3d-8305-a268d404c306": {"enabled": True},
                "unnamed": {"enabled": False},
            },
        }

        text = dump_profile(data, {"9a1a2dae-0b5f-4c3d-8305-a268d404c306": "Endpoint Security"})

        self.assertIn("  9a1a2dae-0b5f-4c3d-8305-a268d404c306:  # Endpoint Security\n    enabled: true\n", text)
        self.assertIn("  unnamed:\n    enabled: false\n", text)
        self.assertTrue(text.startswith(yaml.safe_dump(
            {"defaults": data["defaults"], "match": data["match"]}, sort_keys=False,
        )))
        self.assertEqual(yaml.safe_load(text), data)

    def test_annotations_survive_awkward_ids_names_and_values(self):
        long_id = "x" * 200
        data = {"rules": {
            "123": {"enabled": True},
            "yes": {"tags": ["a: b", "#c"], "enabled": False},
            "a: b": {"query": "first line\n  second line\n", "enabled": True},
            long_id: {"enabled": False},
            "empty": {},
        }}
        names = {
            "123": "Name with # hash", "yes": "Multi\nline   name", "a: b": "Colon: name",
            long_id: "Long identifier", "empty": "Empty overrides",
        }

        text = dump_profile(data, names)

        self.assertEqual(yaml.safe_load(text), data)
        self.assertIn("# Multi line name\n", text)
        self.assertIn("  # Long identifier\n  ? ", text)
        self.assertEqual(text.count("#"), len(names) + 2)  # Two hashes come from data.

    def test_profiles_without_names_are_unchanged(self):
        data = {"rules": {"one": {"enabled": True}}}
        self.assertEqual(dump_profile(data, {}), yaml.safe_dump(data, sort_keys=False))

    def test_failed_atomic_replace_preserves_destination_and_removes_temporary_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "profile.yml"
            path.write_text("original")
            with patch.object(profiles.os, "replace", side_effect=OSError("disk error")):
                with self.assertRaises(OSError):
                    write_profile(path, {"rules": {}}, overwrite=True)
            self.assertEqual(path.read_text(), "original")
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_output_created_during_fetch_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "profile.yml"
            path.write_text("created concurrently")
            with self.assertRaises(FileExistsError):
                write_profile(path, {"rules": {}}, overwrite=False)
            self.assertEqual(path.read_text(), "created concurrently")
            self.assertEqual(list(path.parent.iterdir()), [path])


if __name__ == "__main__":
    unittest.main()
