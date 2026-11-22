"""Settings analysts change on prebuilt rules in Kibana, as per-rule profile overrides."""

import tempfile
import unittest
from pathlib import Path

import yaml

from detection_tooling import rule_settings
from detection_tooling.profiles import apply_profile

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
        self.setting = rule_settings.RuleSetting(RULE_ID, "External Alerts", "rule_name_override", "message",
                                                 "rule.name")

    def test_settings_become_per_rule_overrides_next_to_existing_ones(self):
        data = rule_settings.with_settings({"schema_version": 1, "rules": {RULE_ID: {"enabled": True}}},
                                           [self.setting])
        self.assertEqual(data["rules"][RULE_ID], {"enabled": True, "rule_name_override": "rule.name"})
        self.assertEqual(rule_settings.with_settings({}, [self.setting]),
                         {"rules": {RULE_ID: {"rule_name_override": "rule.name"}}})
        self.assertEqual(yaml.safe_load(rule_settings.overrides_yaml([self.setting])),
                         {"rules": {RULE_ID: {"rule_name_override": "rule.name"}}})

    def test_once_the_profile_keeps_a_setting_it_is_no_longer_found(self):
        effective = [local_rule()]
        apply_profile(effective, rule_settings.with_settings({"schema_version": 1}, [self.setting]))
        self.assertEqual(effective[0]["rule_name_override"], "rule.name")
        remote = kibana_rule(["rule_name_override"], rule_name_override="rule.name")
        self.assertTrue(rule_settings.customized_settings(effective, {RULE_ID: remote}).is_empty)


class RuleStateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "state" / "rules.yml"
        self.other = {**local_rule(), "rule_id": "other", "name": "Other"}

    def remote(self):
        return {RULE_ID: kibana_rule(revision=5),
                "other": {**kibana_rule(revision=9), "rule_id": "other", "name": "Other", "severity": "high",
                          "enabled": False},
                "kibana-only": {**kibana_rule(revision=2), "rule_id": "kibana-only", "name": "Kibana only"}}

    def test_push_records_every_enabled_state_and_the_content_kibana_holds_as_local(self):
        self.assertTrue(rule_settings.record_push(self.path, [local_rule(), self.other], self.remote()))
        state = rule_settings.RuleState.load(self.path)
        self.assertEqual(state.enabled, {RULE_ID: True, "other": False, "kibana-only": True})
        self.assertEqual(state.revisions, {RULE_ID: 5})  # "other" differs from its rule file
        self.assertEqual(state.content, {RULE_ID: rule_settings.fingerprint(local_rule())})
        self.assertFalse(rule_settings.record_push(self.path, [local_rule(), self.other], self.remote()))
        self.assertIn(f"{RULE_ID}: {{enabled: true, revision: 5, content: ", self.path.read_text(encoding="utf-8"))

    def test_a_rule_edited_in_kibana_keeps_its_record_and_deleted_rules_lose_theirs(self):
        rule_settings.record_push(self.path, [local_rule(), self.other], self.remote())
        remote = self.remote()
        remote["other"]["severity"] = "medium"  # now matches its rule file
        remote[RULE_ID].update(severity="high", revision=6)  # edited in Kibana
        del remote["kibana-only"]
        rule_settings.record_push(self.path, [local_rule(), self.other], remote)
        state = rule_settings.RuleState.load(self.path)
        self.assertEqual(state.revisions, {RULE_ID: 5, "other": 9})
        self.assertNotIn("kibana-only", state.enabled)

    def test_the_fingerprint_leaves_out_exception_attachments_and_enablement(self):
        attached = local_rule(enabled=False, exceptions_list=[{"id": "x", "list_id": "x", "type": "detection",
                                                                  "namespace_type": "single"}])
        self.assertEqual(rule_settings.fingerprint(attached), rule_settings.fingerprint(local_rule()))
        self.assertNotEqual(rule_settings.fingerprint(local_rule(severity="high")),
                            rule_settings.fingerprint(local_rule()))

    def test_older_state_files_and_invalid_ones(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text(f"revisions:\n  {RULE_ID}: 4\n", encoding="utf-8")
        state = rule_settings.RuleState.load(self.path)
        self.assertEqual((state.revisions, state.enabled, state.is_empty), ({RULE_ID: 4}, {}, False))
        self.assertTrue(rule_settings.RuleState.load(self.path.with_name("absent.yml")).is_empty)
        for text in ("revisions: [1]\n", "rules: []\n", f"rules:\n  {RULE_ID}: {{enabled: 'yes'}}\n"):
            with self.subTest(text=text):
                self.path.write_text(text, encoding="utf-8")
                with self.assertRaisesRegex(Exception, "invalid rule sync state"):
                    rule_settings.RuleState.load(self.path)


if __name__ == "__main__":
    unittest.main()
