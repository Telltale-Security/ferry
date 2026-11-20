"""Settings analysts change on prebuilt rules in Kibana are kept in the profile."""

import copy
import tempfile
import unittest
from pathlib import Path

import yaml

from detection_tooling import rule_settings
from detection_tooling.profiles import apply_profile, load_profile

RULE_ID = "eb079c62-4481-4d6e-9643-3ca499df7aaa"


def local_rule(**fields):
    return {"rule_id": RULE_ID, "name": "External Alerts", "type": "query", "query": "event.kind:alert",
            "rule_name_override": "message", "interval": "1m", "from": "now-2m", "tags": ["Data Source: Alerts"],
            "severity": "medium", "risk_score": 47, **fields}


def kibana_rule(customized=(), revision=1, **fields):
    rule = {**local_rule(), "id": "kibana-id", "enabled": True, "version": 108, "revision": revision,
            "immutable": True, "updated_at": "2026-11-20T09:17:25.790Z",
            "rule_source": {"type": "external", "is_customized": bool(customized), "has_base_version": True,
                            "customized_fields": [{"field_name": name} for name in customized]}}
    rule.update(fields)
    return rule


class CustomizedSettingsTests(unittest.TestCase):
    def found(self, remote, local=None, **options):
        return rule_settings.customized_settings([local or local_rule()], {RULE_ID: remote}, **options)

    def test_customized_fields_that_differ_become_settings(self):
        remote = kibana_rule(["rule_name_override", "tags"], rule_name_override="rule.name")
        found = self.found(remote)
        self.assertEqual(found.settings, [rule_settings.RuleSetting(
            RULE_ID, "External Alerts", "rule_name_override", "message", "rule.name")])
        # tags are customized but already what the rule file and profile give.
        self.assertEqual((found.cleared, found.unnamed), ([], []))

    def test_rules_not_customized_in_kibana_are_left_alone(self):
        for remote in (kibana_rule(rule_name_override="rule.name"),  # not customized: e.g. another version
                       {**kibana_rule(["rule_name_override"], rule_name_override="rule.name"),
                        "rule_source": {"type": "internal"}}):
            self.assertTrue(self.found(remote).is_empty)
        self.assertTrue(rule_settings.customized_settings([local_rule()], {}).is_empty)

    def test_a_rule_at_the_revision_push_recorded_has_only_local_changes(self):
        remote = kibana_rule(["rule_name_override"], revision=4, rule_name_override="rule.name")
        self.assertTrue(self.found(remote, revisions={RULE_ID: 4}).is_empty)
        self.assertEqual(len(self.found(remote, revisions={RULE_ID: 3}).settings), 1)

    def test_grouped_field_names_and_fields_synced_elsewhere(self):
        remote = kibana_rule(["rule_schedule", "exceptions_list"], interval="5m",
                             exceptions_list=[{"list_id": "x", "namespace_type": "single", "type": "detection"}])
        remote["from"] = "now-6m"
        found = self.found(remote)
        self.assertEqual([(setting.field, setting.kibana) for setting in found.settings],
                         [("interval", "5m"), ("from", "now-6m")])

    def test_cleared_fields_and_unnamed_customizations_are_reported_only(self):
        remote = kibana_rule(["rule_name_override"])
        del remote["rule_name_override"]
        found = self.found(remote)
        self.assertEqual(found.settings, [])
        self.assertEqual([setting.field for setting in found.cleared], ["rule_name_override"])

        remote = kibana_rule(["rule_name_override"], rule_name_override="rule.name")
        del remote["rule_source"]["customized_fields"]  # Kibana before 9.1
        self.assertEqual(self.found(remote).unnamed, [f"[{RULE_ID}] External Alerts"])


class ProfileTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.setting = rule_settings.RuleSetting(RULE_ID, "External Alerts", "rule_name_override", "message",
                                                 "rule.name")

    def write(self, text):
        path = self.root / "profile.yml"
        path.write_text(text, encoding="utf-8")
        return load_profile(path)

    def test_settings_become_per_rule_overrides_next_to_existing_ones(self):
        data = rule_settings.with_settings({"schema_version": 1, "rules": {RULE_ID: {"enabled": True}}},
                                           [self.setting])
        self.assertEqual(data["rules"][RULE_ID], {"enabled": True, "rule_name_override": "rule.name"})
        self.assertEqual(rule_settings.with_settings({}, [self.setting]),
                         {"rules": {RULE_ID: {"rule_name_override": "rule.name"}}})

    def test_generated_profile_is_rewritten_with_its_header_and_then_matches_kibana(self):
        profile = self.write(
            "# Generated from Kibana detection rule enablement.\n"
            "schema_version: 1\nname: Lab\ndefaults:\n  enabled: false\n"
            f"rules:\n  {RULE_ID}:  # External Alerts\n    enabled: true\n"
        )
        problem = rule_settings.save_settings(profile, [self.setting], {RULE_ID: "External Alerts"})
        self.assertIsNone(problem)
        text = profile.path.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# Generated from Kibana detection rule enablement.\n"))
        self.assertIn(f"{RULE_ID}:  # External Alerts", text)
        saved = load_profile(profile.path)
        effective = [local_rule()]
        apply_profile(effective, saved.data)
        self.assertEqual(effective[0]["rule_name_override"], "rule.name")
        remote = kibana_rule(["rule_name_override"], rule_name_override="rule.name")
        self.assertTrue(rule_settings.customized_settings(effective, {RULE_ID: remote}).is_empty)

    def test_hand_written_comments_are_never_dropped(self):
        text = "schema_version: 1\nmatch: []\n  # Disable all macOS rules\nrules: {}\n"
        profile = self.write(text)
        problem = rule_settings.save_settings(profile, [self.setting], {})
        self.assertIn("comments that rewriting it would drop", problem)
        self.assertEqual(profile.path.read_text(encoding="utf-8"), text)
        self.assertEqual(yaml.safe_load(rule_settings.overrides_yaml([self.setting])),
                         {"rules": {RULE_ID: {"rule_name_override": "rule.name"}}})


class RevisionTests(unittest.TestCase):
    def test_push_records_revisions_of_rules_kibana_holds_as_local(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state" / "rules.yml"
            other = {**local_rule(), "rule_id": "other", "name": "Other"}
            remote = {RULE_ID: kibana_rule(revision=5), "other": {**kibana_rule(revision=9), "rule_id": "other",
                                                                   "name": "Other", "severity": "high"}}
            self.assertTrue(rule_settings.record_revisions(path, [local_rule(), other], remote))
            self.assertEqual(rule_settings.load_revisions(path), {RULE_ID: 5})
            self.assertFalse(rule_settings.record_revisions(path, [local_rule(), other], copy.deepcopy(remote)))

            remote["other"]["severity"] = "medium"
            remote[RULE_ID]["severity"] = "high"  # edited in Kibana: keeps its old record
            rule_settings.record_revisions(path, [local_rule(), other], remote)
            self.assertEqual(rule_settings.load_revisions(path), {RULE_ID: 5, "other": 9})

            path.write_text("revisions: [1]\n", encoding="utf-8")
            with self.assertRaisesRegex(Exception, "invalid rule sync state"):
                rule_settings.load_revisions(path)


if __name__ == "__main__":
    unittest.main()
