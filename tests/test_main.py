import argparse
import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import main as cli


class ProfilePathTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_profile_rule_directories_are_relative_to_profile(self) -> None:
        profile_dir = self.root / "profiles"
        first_rules = self.root / "repos" / "first" / "rules"
        second_rules = self.root / "repos" / "second" / "rules"
        profile_dir.mkdir()
        first_rules.mkdir(parents=True)
        second_rules.mkdir(parents=True)
        profile_path = profile_dir / "customer.yml"
        profile_path.write_text(
            "rule_dirs:\n"
            "  - ../repos/first/rules\n"
            "  - ../repos/second/rules\n",
            encoding="utf-8",
        )

        profile = cli._load_profile(str(profile_path))
        args = argparse.Namespace(rule_dirs=None)
        with patch.dict(os.environ, {}, clear=True):
            resolved = cli._resolve_dirs(args, profile)

        self.assertEqual(resolved, [first_rules.resolve(), second_rules.resolve()])

    def test_cli_rule_directories_override_profile_sources(self) -> None:
        profile_rules = self.root / "profile-rules"
        cli_rules = self.root / "cli-rules"
        profile_rules.mkdir()
        cli_rules.mkdir()
        profile = cli.Profile(
            path=self.root / "profile.yml",
            data={"rule_dirs": [str(profile_rules)]},
        )
        args = argparse.Namespace(rule_dirs=[str(cli_rules)])

        with patch.dict(os.environ, {"RULE_DIRS": str(profile_rules)}):
            resolved = cli._resolve_dirs(args, profile)

        self.assertEqual(resolved, [cli_rules.resolve()])

    def test_environment_can_combine_rule_directories(self) -> None:
        first_rules = self.root / "first"
        second_rules = self.root / "second"
        first_rules.mkdir()
        second_rules.mkdir()
        args = argparse.Namespace(rule_dirs=None)

        value = os.pathsep.join((str(first_rules), str(second_rules)))
        with patch.dict(os.environ, {"RULE_DIRS": value}):
            resolved = cli._resolve_dirs(args, None)

        self.assertEqual(resolved, [first_rules.resolve(), second_rules.resolve()])

    def test_pull_directory_uses_profile_relative_path(self) -> None:
        profile = cli.Profile(
            path=self.root / "profiles" / "customer.yml",
            data={"pull_directory": "../rules/pulled"},
        )
        args = argparse.Namespace(directory=None)

        result = cli._resolve_pull_directory(args, profile, [self.root / "one"])

        self.assertEqual(result, (self.root / "rules" / "pulled").resolve())

    def test_pull_requires_destination_for_multiple_sources(self) -> None:
        args = argparse.Namespace(directory=None)

        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cli._resolve_pull_directory(
                    args,
                    None,
                    [self.root / "first", self.root / "second"],
                )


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

        disabled, modified = cli._apply_profile(rules, profile)

        self.assertEqual([rule["enabled"] for rule in rules], [True, False, True])
        self.assertEqual({rule["severity"] for rule in rules}, {"low"})
        self.assertEqual((disabled, modified), (1, 3))

    def test_defaults_must_be_a_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.yml"
            path.write_text("defaults:\n  - enabled\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
                cli._load_profile(str(path))
        self.assertIn("'defaults' key in profile must be a mapping", stderr.getvalue())

    def test_tag_replacement_and_append_do_not_mutate_profile_or_other_rules(self) -> None:
        profile = {"match": [
            {"where": {"tags_contain_all": []}, "set": {"tags": ["Base"]}},
            {"where": {"tags_contain_all": ["Base"]}, "set": {"tags_append": ["Reviewed"]}},
        ]}
        rules = [{"rule_id": "one"}, {"rule_id": "two"}]

        cli._apply_profile(rules, profile)

        self.assertEqual([rule["tags"] for rule in rules], [["Base", "Reviewed"], ["Base", "Reviewed"]])
        self.assertEqual(profile["match"][0]["set"]["tags"], ["Base"])
        self.assertIsNot(rules[0]["tags"], rules[1]["tags"])

    def test_per_rule_override_wins_over_layered_match_rules(self) -> None:
        rules = [
            {
                "rule_id": "rule-one",
                "type": "query",
                "severity": "high",
                "risk_score": 80,
                "tags": ["OS: Windows"],
            },
            {
                "rule_id": "rule-two",
                "type": "eql",
                "severity": "medium",
                "risk_score": 40,
                "tags": ["OS: Linux"],
            },
        ]
        profile = {
            "match": [
                {
                    "where": {"risk_score_above": 70},
                    "set": {"severity": "medium", "tags_append": ["Reviewed"]},
                },
                {
                    "where": {"tags_contain_any": ["OS: Windows"]},
                    "set": {"enabled": False},
                },
            ],
            "rules": {
                "rule-one": {"severity": "low", "risk_score": 21},
            },
        }

        disabled, modified = cli._apply_profile(rules, profile)

        self.assertEqual((disabled, modified), (1, 1))
        self.assertEqual(rules[0]["severity"], "low")
        self.assertEqual(rules[0]["risk_score"], 21)
        self.assertEqual(rules[0]["tags"], ["OS: Windows", "Reviewed"])
        self.assertNotIn("enabled", rules[1])


class ActiveKibanaRuleTests(unittest.TestCase):
    def test_loader_keeps_only_enabled_rules(self) -> None:
        class FakeRuleResource:
            @classmethod
            def find(cls, **_kwargs):
                return iter(
                    [
                        {"rule_id": "enabled", "enabled": True},
                        {"rule_id": "disabled", "enabled": False},
                    ]
                )

        class FakeKibana:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

        fake_module = type(sys)("kibana")
        fake_module.RuleResource = FakeRuleResource
        with patch.dict(sys.modules, {"kibana": fake_module}):
            rules = cli._load_active_kibana_rules(FakeKibana())

        self.assertEqual(rules, [{"rule_id": "enabled", "enabled": True}])


if __name__ == "__main__":
    unittest.main()
