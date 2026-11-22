"""Pull reports the settings analysts change on prebuilt rules, build_profile keeps them; push records its state."""

import contextlib
import copy
import io
import shutil
from unittest.mock import patch

import yaml

import build_profile
import sync
from detection_tooling import ToolError, rule_settings
from detection_tooling.elastic import BulkResult, ImportResult
from detection_tooling.rules import load_rules
from tests.elastic import ELASTIC_CHECKOUT
from tests.elastic.test_validate import CommandTestCase

EXTERNAL_ALERTS = ELASTIC_CHECKOUT / "rules/promotions/external_alerts.toml"


class RuleSettingsTestCase(CommandTestCase):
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


class RuleSettingsSyncTests(RuleSettingsTestCase):
    def test_pull_reports_an_analysts_rule_name_override_without_changing_the_profile(self):
        before = self.profile.read_text(encoding="utf-8")
        code, text = self.pull()
        self.assertEqual(code, 0, text)
        self.assertIn(f"[{self.rule.id}] External Alerts: rule_name_override  message -> rule.name", text)
        self.assertIn("build_profile.py --update adds them as per-rule overrides", text)
        self.assertIn("rule_name_override: rule.name", text)
        self.assertEqual(self.profile.read_text(encoding="utf-8"), before)

    def test_pull_leaves_rules_alone_that_are_still_at_the_revision_push_recorded(self):
        # Push made Kibana match a profile that keeps the setting; its revision is recorded.
        state = self.root / "state" / "rules" / "kibana.example" / "default.yml"
        local = [{**copy.deepcopy(self.rule.payload), "rule_name_override": "rule.name"}]
        rule_settings.record_push(state, local, {self.rule.id: self.kibana})
        # The profile is edited locally; Kibana still has the old value at the same revision.
        self.profile.write_text(self.profile.read_text(encoding="utf-8") + "    rule_name_override: host.name\n",
                                encoding="utf-8")
        code, text = self.pull()
        self.assertNotIn("Rule settings changed in Kibana", text)
        # An analyst edit since then counts again.
        self.kibana["revision"] = 2
        code, text = self.pull()
        self.assertIn("rule_name_override  host.name -> rule.name", text)
        self.assertEqual(self.overrides()["rule_name_override"], "host.name")

    def test_push_records_the_revision_of_rules_it_made_match(self):
        self.profile.write_text(self.profile.read_text(encoding="utf-8") + "    rule_name_override: rule.name\n",
                                encoding="utf-8")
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
        recorded = rule_settings.RuleState.load(state)
        self.assertEqual((recorded.revisions, recorded.enabled), ({self.rule.id: 7}, {self.rule.id: True}))

    def test_push_records_enabled_states_as_kibana_has_them_after_enabling(self):
        self.profile.write_text(yaml.safe_dump({"schema_version": 1, "rules": {self.rule.id: {
            "enabled": False, "rule_name_override": "rule.name"}}}), encoding="utf-8")
        disabled = {**copy.deepcopy(self.kibana), "enabled": False}
        with (
            patch.object(sync, "kibana_client", return_value=object()),
            # The plan, the rules after importing (nothing to import), and after disabling.
            patch.object(sync, "fetch_rules", side_effect=[{self.rule.id: self.kibana}, {self.rule.id: self.kibana},
                                                           {self.rule.id: disabled}]),
            patch.object(sync, "set_enabled", return_value=BulkResult(succeeded=1)) as setter,
        ):
            code, text = self.run_main(sync, "push", "--config", str(self.config), "--force",
                                       "--changelog-dir", str(self.root / "changelogs"))
        self.assertEqual(code, 0, text)
        setter.assert_called_once()
        state = rule_settings.RuleState.load(self.root / "state" / "rules" / "kibana.example" / "default.yml")
        self.assertEqual((state.enabled, state.revisions), ({self.rule.id: False}, {self.rule.id: 1}))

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


class UpdateTests(RuleSettingsTestCase):
    """build_profile.py --update takes in what analysts changed in Kibana since the last push, and nothing else."""

    def push_state(self):
        """The state push records once Kibana holds the rule as the profile gives it."""
        pushed = {**copy.deepcopy(self.rule.payload), "id": "kibana-id", "enabled": True, "revision": 1,
                  "rule_source": {"type": "external", "is_customized": False, "customized_fields": []}}
        rule_settings.record_push(self.root / "state" / "rules" / "kibana.example" / "default.yml",
                                  [copy.deepcopy(self.rule.payload)], {self.rule.id: pushed})

    def update(self, *options, answer=None):
        with (
            patch.object(build_profile, "kibana_client", return_value=object()),
            patch.object(build_profile, "fetch_rules", side_effect=lambda _kibana: {self.rule.id: copy.deepcopy(self.kibana)}),
            patch("builtins.input", side_effect=[answer] if answer is not None else EOFError),
        ):
            return self.run_main(build_profile, "--config", str(self.config), "--update", *options)

    def test_an_analysts_changes_are_taken_as_per_rule_overrides(self):
        self.push_state()
        self.kibana.update(enabled=False, revision=2)  # disabled and its rule name override changed
        code, text = self.update("--yes")
        self.assertEqual(code, 0, text)
        self.assertIn(f"[{self.rule.id}] External Alerts: enabled  true -> false", text)
        self.assertIn(f"[{self.rule.id}] External Alerts: rule_name_override  message -> rule.name", text)
        self.assertIn(f"Rule profile updated: {self.profile}", text)
        updated = self.profile.read_text(encoding="utf-8")
        self.assertTrue(updated.startswith("# Generated from Kibana detection rule enablement.\n"))
        self.assertIn(f"{self.rule.id}:  # External Alerts", updated)
        self.assertEqual(self.overrides(), {"enabled": False, "rule_name_override": "rule.name"})

        code, text = self.update("--yes")
        self.assertIn("The profile needs no changes from Kibana.", text)
        self.assertEqual(self.profile.read_text(encoding="utf-8"), updated)

    def test_the_profile_is_only_written_once_confirmed(self):
        self.push_state()
        self.kibana["revision"] = 2
        before = self.profile.read_text(encoding="utf-8")
        for answer in ("n", None):  # declined, or no terminal to ask
            with self.subTest(answer=answer), self.assertRaisesRegex(ToolError, "the profile was not changed"):
                self.update(answer=answer)
            self.assertEqual(self.profile.read_text(encoding="utf-8"), before)
        code, text = self.update(answer="y")
        self.assertEqual(code, 0, text)
        self.assertEqual(self.overrides()["rule_name_override"], "rule.name")

    def test_without_a_push_record_nothing_is_taken(self):
        self.kibana["enabled"] = False
        before = self.profile.read_text(encoding="utf-8")
        code, text = self.update("--yes")
        self.assertEqual(code, 0, text)
        self.assertIn("No push has recorded the rules of this space", text)
        self.assertIn("Left alone: 1 rule(s) that differ from the profile, which no push recorded", text)
        self.assertEqual(self.profile.read_text(encoding="utf-8"), before)

    def test_update_options_that_do_not_combine(self):
        cases = [(("--update", "--output", "x.yml"), "--update cannot be used with"),
                 (("--update", "--base", "x.yml"), "--update cannot be used with"),
                 (("--update", "--overwrite"), "--update cannot be used with"),
                 (("--yes",), "--yes only applies to --update")]
        for options, message in cases:
            errors = io.StringIO()
            with self.subTest(options=options), contextlib.redirect_stderr(errors), \
                    self.assertRaises(SystemExit):
                build_profile.main(["--config", str(self.config), *options])
            self.assertIn(message, errors.getvalue())
