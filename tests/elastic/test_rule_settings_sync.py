"""Pull and build_profile keep the settings analysts change on prebuilt rules; push records revisions."""

import contextlib
import copy
import io
import shutil
from unittest.mock import patch

import yaml

import build_profile
import sync
from detection_tooling import rule_settings
from detection_tooling.elastic import BulkResult, ImportResult
from detection_tooling.rules import load_rules
from tests.elastic import ELASTIC_CHECKOUT
from tests.elastic.test_validate import CommandTestCase

EXTERNAL_ALERTS = ELASTIC_CHECKOUT / "rules/promotions/external_alerts.toml"


class RuleSettingsSyncTests(CommandTestCase):
    def setUp(self):
        super().setUp()
        shutil.copyfile(EXTERNAL_ALERTS, self.rules_dir / EXTERNAL_ALERTS.name)
        with contextlib.redirect_stdout(io.StringIO()):
            [self.rule] = load_rules([self.rules_dir])
        self.profile = self.root / "profiles" / "lab.yml"
        self.profile.parent.mkdir()
        self.profile.write_text(
            "# Generated from Kibana detection rule enablement.\n"
            f"schema_version: 1\nname: Lab\nrules:\n  {self.rule.id}:\n    enabled: true\n", encoding="utf-8")
        self.config = self.root / "env.yml"
        self.config.write_text(f"rule_dirs: [{self.rules_dir}]\nprofile: {self.profile}\nsync_exceptions: false\n",
                               encoding="utf-8")
        self.kibana = {**copy.deepcopy(self.rule.payload), "id": "kibana-id", "enabled": True, "revision": 1,
                       "rule_name_override": "rule.name",
                       "rule_source": {"type": "external", "is_customized": True, "has_base_version": True,
                                       "customized_fields": [{"field_name": "rule_name_override"}]}}

    def pull(self):
        with (
            patch.object(sync, "kibana_client", return_value=object()),
            patch.object(sync, "export_custom_rules", return_value=[]),
            patch.object(sync, "fetch_rules", side_effect=lambda _kibana: {self.rule.id: copy.deepcopy(self.kibana)}),
        ):
            return self.run_main(sync, "pull", "--config", str(self.config), "--yes")

    def overrides(self):
        return yaml.safe_load(self.profile.read_text(encoding="utf-8"))["rules"][self.rule.id]

    def test_pull_keeps_an_analysts_rule_name_override_once(self):
        code, text = self.pull()
        self.assertEqual(code, 0, text)
        self.assertIn(f"[{self.rule.id}] External Alerts: rule_name_override  message -> rule.name", text)
        self.assertIn(f"Kept 1 setting(s) as per-rule overrides in {self.profile}", text)
        self.assertEqual(self.overrides(), {"enabled": True, "rule_name_override": "rule.name"})
        self.assertTrue(self.profile.read_text(encoding="utf-8").startswith("# Generated from Kibana"))

        before = self.profile.read_text(encoding="utf-8")
        code, text = self.pull()
        self.assertNotIn("Rule settings changed in Kibana", text)
        self.assertEqual(self.profile.read_text(encoding="utf-8"), before)

    def test_a_profile_edit_not_pushed_yet_survives_a_pull(self):
        self.pull()
        # Push made Kibana match; its revision is recorded.
        state = self.root / "state" / "rules" / "kibana.example" / "default.yml"
        local = [{**copy.deepcopy(self.rule.payload), "rule_name_override": "rule.name"}]
        rule_settings.record_revisions(state, local, {self.rule.id: self.kibana})
        # The profile is edited locally; Kibana still has the old value at the same revision.
        data = yaml.safe_load(self.profile.read_text(encoding="utf-8"))
        data["rules"][self.rule.id]["rule_name_override"] = "host.name"
        self.profile.write_text(yaml.safe_dump(data), encoding="utf-8")
        code, text = self.pull()
        self.assertNotIn("Rule settings changed in Kibana", text)
        self.assertEqual(self.overrides()["rule_name_override"], "host.name")
        # An analyst edit since then counts again.
        self.kibana["revision"] = 2
        code, text = self.pull()
        self.assertIn("rule_name_override  host.name -> rule.name", text)
        self.assertEqual(self.overrides()["rule_name_override"], "rule.name")

    def test_push_records_the_revision_of_rules_it_made_match(self):
        self.pull()
        after = copy.deepcopy(self.kibana)
        after["revision"] = 7
        with (
            patch.object(sync, "kibana_client", return_value=object()),
            # The plan, the attachment refresh before importing, and the rules after it.
            patch.object(sync, "fetch_rules", side_effect=[{self.rule.id: self.kibana}, {self.rule.id: self.kibana},
                                                           {self.rule.id: after}]),
            patch.object(sync, "import_rules", return_value=ImportResult()),
            patch.object(sync, "set_enabled", return_value=BulkResult()),
            patch.object(sync, "DEFAULT_CHANGELOG_DIR", self.root / "changelogs"),
        ):
            self.kibana["severity"] = "low"  # something push changes back
            code, text = self.run_main(sync, "push", "--config", str(self.config), "--force",
                                       "--changelog-dir", str(self.root / "changelogs"))
        self.assertEqual(code, 0, text)
        state = self.root / "state" / "rules" / "kibana.example" / "default.yml"
        self.assertEqual(rule_settings.load_revisions(state), {self.rule.id: 7})

    def test_build_profile_keeps_customized_settings_too(self):
        output = self.root / "built.yml"
        with (
            patch.object(build_profile, "kibana_client", return_value=object()),
            patch.object(build_profile, "fetch_rules", return_value={self.rule.id: copy.deepcopy(self.kibana)}),
        ):
            code, text = self.run_main(build_profile, "--config", str(self.config), "--output", str(output))
        self.assertEqual(code, 0, text)
        self.assertIn("Rule settings changed in Kibana: 1, kept as per-rule overrides", text)
        built = yaml.safe_load(output.read_text(encoding="utf-8"))
        self.assertEqual(built["rules"][self.rule.id]["rule_name_override"], "rule.name")
