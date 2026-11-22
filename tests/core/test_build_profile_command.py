"""build_profile.py builds rule and Fleet profiles at the config's paths."""

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from detection_tooling import ToolError, cli, fleet
from detection_tooling.commands import build_profile
from detection_tooling.profiles import apply_profile, load_profile, profile_enabled_states
from detection_tooling.rules import LocalRule
from tests.core.test_fleet import FakeFleet, agent, integration

RULES = {
    "one": {"rule_id": "one", "name": "One", "enabled": True, "tags": ["OS: Linux"]},
    "two": {"rule_id": "two", "name": "Two", "enabled": False, "tags": ["OS: Windows"]},
}


class BuildProfileCommandTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.rule_profile = self.root / "profiles" / "acme.yml"
        self.fleet_profile = self.root / "fleet-profiles" / "acme.yml"
        self.write_config()
        self.fleet = FakeFleet([agent()], [integration()])
        self.fleet_calls = 0
        self.rule_reads = 0
        for name in ("ensure_checkout", "check_requirements", "use_elastic_library"):
            patcher = patch.object(cli, name, side_effect=AssertionError(f"Elastic library used: {name}"))
            patcher.start()
            self.addCleanup(patcher.stop)
        for target, value in (
            (patch.dict(os.environ, {"ELASTIC_API_KEY": "key"}, clear=True), None),
            (patch.object(build_profile, "kibana_client", return_value=object()), None),
            (patch.object(build_profile, "fetch_rules", side_effect=self.read_rules), None),
            (patch.object(build_profile, "fleet_client", side_effect=self.client), None),
        ):
            target.start()
            self.addCleanup(target.stop)

    def write_config(self, extra="profile: profiles/acme.yml\nsync_fleet: true\nfleet_profile: fleet-profiles/acme.yml\n",
                     url="https://kb.example"):
        (self.root / "config.yml").write_text(f"kibana:\n  url: {url}\n{extra}", encoding="utf-8")

    def read_rules(self, kibana):
        self.rule_reads += 1
        return {rule_id: dict(rule) for rule_id, rule in RULES.items()}

    def client(self, config):
        self.fleet_calls += 1
        return self.fleet

    def run_command(self, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = build_profile.main(["--workspace", str(self.root), *arguments])
        return code, output.getvalue()

    def test_config_paths_are_used_when_no_output_is_given(self):
        code, text = self.run_command()

        self.assertEqual(code, 0)
        self.assertIn(f"Rule profile written to {self.rule_profile}", text)
        self.assertIn(f"Fleet profile written to {self.fleet_profile}", text)
        rules = [{"rule_id": rule_id, "tags": rule["tags"]} for rule_id, rule in RULES.items()]
        self.assertEqual(profile_enabled_states(rules, yaml.safe_load(self.rule_profile.read_text())), [True, False])
        saved = fleet.load_profile(self.fleet_profile)
        self.assertEqual(saved["source"], {"kibana": "https://kb.example", "space": "default"})
        self.assertTrue(fleet.baseline_path(self.fleet_profile).exists())

    def test_existing_files_need_overwrite_which_builds_new_ones(self):
        self.run_command()
        data = fleet.load_profile(self.fleet_profile)
        data["agent_policies"][0]["description"] = "local edit"
        fleet._atomic_yaml(self.fleet_profile, data)
        before = (self.rule_profile.read_bytes(), self.fleet_profile.read_bytes())

        with self.assertRaisesRegex(ToolError, "rule profile already exists") as raised:
            self.run_command()
        self.assertIn(f"use --update {self.rule_profile} to take in what analysts changed in Kibana since the last push, "
                      f"--base {self.rule_profile} --overwrite to rebuild it keeping your tuning, "
                      "or --overwrite to build a new one", str(raised.exception))
        self.assertEqual((self.rule_profile.read_bytes(), self.fleet_profile.read_bytes()), before)
        with self.assertRaisesRegex(ToolError, "or --fleet-base .* --overwrite to refresh it"):
            self.run_command("--fleet-output", str(self.fleet_profile))
        self.assertEqual(self.rule_reads, 1)  # refused before reading Kibana again

        self.run_command("--overwrite")
        self.assertNotIn("description", fleet.load_profile(self.fleet_profile)["agent_policies"][0])

    def run_interactively(self, *answers):
        with patch.object(build_profile, "is_interactive", return_value=True), \
                patch("builtins.input", side_effect=[*answers, EOFError()]) as prompt:
            code, text = self.run_command()
        return code, text, prompt

    def existing_profiles(self):
        """Profiles built before, then edited locally."""
        self.run_command()
        data = yaml.safe_load(self.rule_profile.read_text(encoding="utf-8"))
        data["match"] = [{"where": {"tags_contain_any": ["OS: Linux"]}, "set": {"severity": "high"}}, *data.get("match", [])]
        self.rule_profile.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        fleet_data = fleet.load_profile(self.fleet_profile)
        fleet_data["agent_policies"][0]["description"] = "local edit"
        fleet._atomic_yaml(self.fleet_profile, fleet_data)

    def test_an_interactive_run_asks_how_to_refresh_existing_profiles(self):
        self.existing_profiles()
        # No push has recorded the space, so rebuilding is the default; Enter takes it.
        code, text, prompt = self.run_interactively("", "")
        self.assertEqual(code, 0, text)
        self.assertIn("no push has recorded this space yet, so this changes nothing", text)
        self.assertIn(f"Rebuild it: Kibana's enabled state for every rule, keeping your tuning (--base {self.rule_profile})"
                      "  (default)", text)
        self.assertEqual(prompt.call_count, 2)
        rebuilt = yaml.safe_load(self.rule_profile.read_text(encoding="utf-8"))
        self.assertEqual(rebuilt["match"][0], {"where": {"tags_contain_any": ["OS: Linux"]}, "set": {"severity": "high"}})
        self.assertEqual(fleet.load_profile(self.fleet_profile)["agent_policies"][0]["description"], "local edit")

    def test_choosing_update_and_leaving_the_fleet_profile(self):
        self.existing_profiles()
        before = (self.rule_profile.read_bytes(), self.fleet_profile.read_bytes())
        code, text, _ = self.run_interactively("1", "2")
        self.assertEqual(code, 0, text)
        self.assertIn("No push has recorded the rules of this space", text)
        self.assertIn("The profile needs no changes from Kibana.", text)
        self.assertEqual((self.rule_profile.read_bytes(), self.fleet_profile.read_bytes()), before)
        self.assertEqual(self.fleet_calls, 1)  # only the first build read Fleet

    def test_cancelling_writes_nothing_and_reads_nothing(self):
        self.existing_profiles()
        before = (self.rule_profile.read_bytes(), self.fleet_profile.read_bytes())
        for answers in (("q",), ("x", "q"), ()):  # cancel, after a wrong answer, or input ends
            with self.subTest(answers=answers), self.assertRaisesRegex(ToolError, "cancelled; nothing was written"):
                self.run_interactively(*answers)
        self.assertEqual((self.rule_profile.read_bytes(), self.fleet_profile.read_bytes()), before)
        self.assertEqual(self.rule_reads, 1)

    def test_options_or_overwrite_skip_the_question(self):
        self.existing_profiles()
        tuning = {"where": {"tags_contain_any": ["OS: Linux"]}, "set": {"severity": "high"}}
        with patch.object(build_profile, "is_interactive", return_value=True), \
                patch("builtins.input", side_effect=AssertionError("asked")):
            with self.assertRaisesRegex(ToolError, "rule profile already exists"):
                self.run_command("--output", str(self.rule_profile))
            code, text = self.run_command("--overwrite")
        self.assertEqual(code, 0, text)
        self.assertNotIn(tuning, yaml.safe_load(self.rule_profile.read_text(encoding="utf-8")).get("match", []))

    def test_fleet_options_build_only_the_fleet_profile(self):
        other = self.root / "other.yml"
        self.run_command("--fleet-output", str(other))
        self.assertTrue(other.exists())
        self.assertFalse(self.rule_profile.exists())
        self.assertFalse(self.fleet_profile.exists())
        self.assertEqual(self.rule_reads, 0)

    def test_rule_options_build_only_the_rule_profile(self):
        self.run_command("--output", str(self.root / "rules.yml"))
        self.assertTrue((self.root / "rules.yml").exists())
        self.assertEqual(self.fleet_calls, 0)

    def test_without_sync_fleet_only_the_rule_profile_is_built(self):
        self.write_config("profile: profiles/acme.yml\n")
        self.run_command()
        self.assertTrue(self.rule_profile.exists())
        self.assertEqual(self.fleet_calls, 0)

    def test_fleet_only_config_uses_the_default_fleet_path(self):
        self.write_config("rule_dirs: []\nsync_fleet: true\n")
        _, text = self.run_command()
        expected = self.root / "fleet-profiles" / "kb.example" / "default.yml"
        self.assertTrue(expected.exists())
        self.assertIn(f"Fleet profile written to {expected}", text)
        self.assertEqual(self.rule_reads, 0)

    def test_fleet_base_refresh_keeps_local_edits_and_follows_fleet(self):
        self.run_command("--fleet-output", str(self.fleet_profile))
        data = fleet.load_profile(self.fleet_profile)
        data["agent_policies"][0]["description"] = "local edit"
        fleet._atomic_yaml(self.fleet_profile, data)
        self.fleet.agents["agent-1"]["namespace"] = "changed-in-fleet"
        self.fleet.agents["agent-2"] = agent("agent-2", "Windows")

        _, text = self.run_command("--fleet-base", str(self.fleet_profile), "--overwrite")

        saved = {item["id"]: item for item in fleet.load_profile(self.fleet_profile)["agent_policies"]}
        self.assertEqual(saved["agent-1"]["description"], "local edit")
        self.assertEqual(saved["agent-1"]["namespace"], "changed-in-fleet")
        self.assertIn("agent-2", saved)
        self.assertIn("Refreshed from the base profile", text)
        self.assertFalse(self.rule_profile.exists())

    def test_fleet_base_from_another_environment_is_refused_before_reading_fleet(self):
        self.run_command("--fleet-output", str(self.fleet_profile))
        self.write_config(url="https://other.example")
        before = self.fleet_profile.read_bytes()
        with self.assertRaisesRegex(ToolError, "built from https://kb.example .* not https://other.example"):
            self.run_command("--fleet-base", str(self.fleet_profile), "--overwrite")
        self.assertEqual(self.fleet_calls, 1)
        self.assertEqual(self.fleet_profile.read_bytes(), before)

    def test_failed_fleet_build_writes_neither_profile(self):
        self.fleet = None  # the Fleet build fails after the rule profile was built
        with self.assertRaises(Exception):
            self.run_command()
        self.assertFalse(self.rule_profile.exists())
        self.assertFalse(self.fleet_profile.exists())

    def test_nothing_to_build_and_shared_paths_are_refused(self):
        self.write_config("")
        with self.assertRaisesRegex(ToolError, "nothing to build"):
            self.run_command()
        with self.assertRaisesRegex(ToolError, "need separate files"):
            self.run_command("--output", str(self.fleet_profile), "--fleet-output", str(self.fleet_profile))
        with self.assertRaisesRegex(ToolError, "no rule profile to write"):
            self.run_command("--base", str(self.rule_profile))


class MergeProfileCommandTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.output = self.root / "combined.yml"

    def write_profile(self, name, data):
        path = self.root / name
        path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        return str(path)

    def merge(self, *paths, answers=(), options=()):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), patch("builtins.input", side_effect=answers) as prompt:
            code = build_profile.main(["--merge", *paths, "--output", str(self.output), *options])
        self.assertEqual(code, 0)
        return load_profile(self.output).data, stdout.getvalue(), prompt

    def test_merge_three_profiles_without_loading_config(self):
        one = self.write_profile("one.yml", {
            "defaults": {"enabled": False, "tags_append": ["One"]},
            "rules": {
                "shared": {"enabled": False, "severity": "high", "tags_append": ["Shared"]},
                "disabled": {"enabled": False},
            },
        })
        two = self.write_profile("two.yml", {
            "rules": {"shared": {"enabled": True, "severity": "low"}, "other": {"enabled": True}},
        })
        three = self.write_profile("three.yml", {
            "defaults": {"tags_append": ["Two", "One"]},
            "rules": {"shared": {"risk_score": 65}, "other": {"enabled": False}},
        })
        # Keep the other rule enabled, disable shared, and take shared severity from two.
        with patch.object(build_profile, "load", side_effect=AssertionError("config loaded")):
            data, stdout, prompt = self.merge(one, two, three, answers=("", "1", "2"))

        self.assertEqual(prompt.call_count, 3)
        self.assertIn(two, stdout)
        self.assertIn("field 'severity'", stdout)
        self.assertEqual(data, {
            "schema_version": 1,
            "name": "combined",
            "defaults": {"enabled": False, "tags_append": ["One", "Two"]},
            "rules": {
                "disabled": {"enabled": False},
                "other": {"enabled": True},
                "shared": {"enabled": False, "severity": "low", "tags_append": ["Shared"], "risk_score": 65},
            },
        })

    def test_match_entries_use_each_profiles_own_order_and_metadata(self):
        one = self.write_profile("one.yml", {
            "defaults": {"enabled": False},
            "match": [
                {"where": {"type": "query"}, "set": {"tags_append": ["Local"]}},
                {"where": {"tags_contain_all": ["Local", "Linux"]}, "set": {"enabled": True}},
                {"where": {"tags_contain_any": ["Noisy"]}, "set": {"enabled": False}},
            ],
            "rules": {"remote": {"enabled": True}},
        })
        two = self.write_profile("two.yml", {
            "defaults": {"enabled": False},
            "match": [
                {"where": {"tags_contain_any": ["Windows", "Local"]}, "set": {"enabled": True}},
                {"where": {"tags_contain_all": ["Linux", "Noisy"]}, "set": {"risk_score": 40}},
            ],
        })
        rules = [
            LocalRule(rule_id, rule_id, self.root / f"{rule_id}.toml",
                      {"rule_id": rule_id, "type": "query", "tags": tags})
            for rule_id, tags in (
                ("linux", ["Linux"]), ("noisy", ["Linux", "Noisy"]),
                ("windows", ["Windows"]), ("other", []),
            )
        ]
        with (
            patch.object(build_profile, "load") as config,
            patch.object(build_profile, "load_rules", return_value=rules),
        ):
            config.return_value.rule_dirs = (self.root,)
            data, stdout, prompt = self.merge(one, two, answers=("a",))

        prompt.assert_called_once()
        self.assertIn("1 rule ID(s) outside", stdout)
        actual = [dict(rule.payload) for rule in rules] + [{"rule_id": "remote"}]
        apply_profile(actual, data)
        self.assertEqual([rule["enabled"] for rule in actual], [True, False, True, False, True])
        self.assertEqual(actual[1]["tags"], ["Linux", "Noisy", "Local"])
        self.assertEqual(actual[1]["risk_score"], 40)

    def test_defaults_conflict_is_reused_for_rules_inheriting_it(self):
        one = self.write_profile("one.yml", {"defaults": {"enabled": False}, "rules": {"one": {"risk_score": 10}}})
        two = self.write_profile("two.yml", {"defaults": {"enabled": True}})

        data, _, prompt = self.merge(one, two, answers=("1",))

        prompt.assert_called_once()
        self.assertEqual(data["defaults"], {"enabled": False})
        self.assertEqual(data["rules"], {"one": {"risk_score": 10}})

    def test_unresolved_conflict_preserves_existing_output(self):
        one = self.write_profile("one.yml", {"rules": {"shared": {"enabled": False}}})
        two = self.write_profile("two.yml", {"rules": {"shared": {"enabled": True}}})
        self.output.write_text("original", encoding="utf-8")
        arguments = ["--merge", one, two, "--output", str(self.output)]
        with (
            contextlib.redirect_stdout(io.StringIO()),
            patch("builtins.input", side_effect=EOFError) as prompt,
        ):
            with self.assertRaisesRegex(ToolError, "use --overwrite"):
                build_profile.main(arguments)
            prompt.assert_not_called()
            with self.assertRaisesRegex(ToolError, "input ended"):
                build_profile.main([*arguments, "--overwrite"])

        self.assertEqual(self.output.read_text(encoding="utf-8"), "original")


if __name__ == "__main__":
    unittest.main()
