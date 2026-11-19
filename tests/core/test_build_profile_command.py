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
from detection_tooling.profiles import profile_enabled_states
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
        self.assertIn("use --overwrite to build a new one, or --base", str(raised.exception))
        self.assertEqual((self.rule_profile.read_bytes(), self.fleet_profile.read_bytes()), before)
        with self.assertRaisesRegex(ToolError, "or --fleet-base .* --overwrite to refresh it"):
            self.run_command("--fleet-output", str(self.fleet_profile))
        self.assertEqual(self.rule_reads, 1)  # refused before reading Kibana again

        self.run_command("--overwrite")
        self.assertNotIn("description", fleet.load_profile(self.fleet_profile)["agent_policies"][0])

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


if __name__ == "__main__":
    unittest.main()
