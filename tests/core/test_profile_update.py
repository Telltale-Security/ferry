"""build_profile.py --update: only what analysts changed in Kibana since the last push reaches the profile."""

import copy
import tempfile
import unittest
from pathlib import Path

import yaml

from detection_tooling import ToolError
from detection_tooling.profile_update import Change, plan_update, updated_profile, write_updated
from detection_tooling.profiles import apply_profile, dump_profile, load_profile
from detection_tooling.rule_settings import RuleState

ALERTS = "eb079c62-4481-4d6e-9643-3ca499df7aaa"


def rule(rule_id, **fields):
    return {"rule_id": rule_id, "name": rule_id.title(), "type": "query", "query": "event.kind:alert",
            "tags": ["OS: Windows"], "severity": "medium", "risk_score": 47, "interval": "5m", "from": "now-6m",
            **fields}


LOCAL = {
    ALERTS: rule(ALERTS, name="External Alerts", rule_name_override="message"),
    "linux": rule("linux", tags=["OS: Linux"]),
    "windows": rule("windows"),
}
PROFILE = {
    "schema_version": 1, "name": "Merged",
    "defaults": {"enabled": False},
    "match": [{"where": {"tags_contain_any": ["OS: Linux"]}, "set": {"enabled": True}}],
    "rules": {ALERTS: {"enabled": True}},
}


def effective(data, local=LOCAL):
    payloads = copy.deepcopy(list(local.values()))
    apply_profile(payloads, data)
    return {payload["rule_id"]: payload for payload in payloads}


def kibana(data=PROFILE, **changes):
    """Kibana as the profile's last push left it, with ``changes`` by rule_id on top."""
    snapshot = {}
    for rule_id, payload in effective(data).items():
        external = {"type": "external", "is_customized": False, "customized_fields": []}
        snapshot[rule_id] = {**payload, "enabled": payload.get("enabled") is not False, "revision": 3,
                             "rule_source": external}
    for rule_id, fields in changes.items():
        snapshot.setdefault(rule_id, {})
        snapshot[rule_id].update(fields)
    return snapshot


def pushed(data=PROFILE):
    """The rule state push records after pushing the profile."""
    state = RuleState()
    state.record(list(effective(data).values()), kibana(data))
    return state


class PlanTests(unittest.TestCase):
    def test_a_rule_disabled_in_kibana_since_the_push_is_taken_and_written_as_one_override(self):
        snapshot = kibana(linux={"enabled": False})
        plan = plan_update(PROFILE, LOCAL, snapshot, pushed())
        self.assertEqual(plan.changes, [Change("linux", "Linux", "enabled", True, False)])
        data = updated_profile(PROFILE, plan.changes, LOCAL, snapshot)
        self.assertEqual(data, {**PROFILE, "rules": {ALERTS: {"enabled": True}, "linux": {"enabled": False}}})

    def test_profile_changes_not_pushed_yet_are_left_alone(self):
        edited = copy.deepcopy(PROFILE)
        edited["rules"]["windows"] = {"enabled": True}
        plan = plan_update(edited, LOCAL, kibana(), pushed())
        self.assertEqual((plan.changes, plan.unpushed), ([], {"windows"}))

    def test_without_a_recorded_push_nothing_is_taken(self):
        plan = plan_update(PROFILE, LOCAL, kibana(linux={"enabled": False}), RuleState())
        self.assertFalse(plan.recorded)
        self.assertEqual((plan.changes, plan.unrecorded), ([], {"linux"}))

    def test_rules_created_or_deleted_in_kibana_since_the_push(self):
        snapshot = kibana(custom=rule("custom", enabled=True, rule_source={"type": "internal"}))
        del snapshot["linux"]
        plan = plan_update(PROFILE, LOCAL, snapshot, pushed())
        self.assertEqual(plan.changes, [
            Change("custom", "Custom", "enabled", False, True, "new in Kibana"),
            Change("linux", "Linux", "enabled", True, False, "deleted in Kibana"),
        ])
        data = updated_profile(PROFILE, plan.changes, LOCAL, snapshot)
        self.assertEqual(data["rules"], {"custom": {"enabled": True}, ALERTS: {"enabled": True},
                                         "linux": {"enabled": False}})

    def test_a_setting_customized_in_kibana_since_the_push(self):
        customized = {"rule_name_override": "rule.name", "revision": 4, "rule_source": {
            "type": "external", "is_customized": True, "customized_fields": [{"field_name": "rule_name_override"}]}}
        snapshot = kibana(**{ALERTS: customized})
        plan = plan_update(PROFILE, LOCAL, snapshot, pushed())
        self.assertEqual(plan.changes, [Change(ALERTS, "External Alerts", "rule_name_override", "message",
                                               "rule.name")])
        self.assertEqual(updated_profile(PROFILE, plan.changes, LOCAL, snapshot)["rules"][ALERTS],
                         {"enabled": True, "rule_name_override": "rule.name"})
        # At the recorded revision it's a local change instead.
        snapshot[ALERTS]["revision"] = 3
        self.assertEqual(plan_update(PROFILE, LOCAL, snapshot, pushed()).changes, [])

    def test_a_setting_changed_on_both_sides_is_a_conflict(self):
        state = pushed()
        edited = copy.deepcopy(PROFILE)
        edited["rules"][ALERTS]["severity"] = "high"  # not pushed yet
        customized = {"rule_name_override": "rule.name", "revision": 4, "rule_source": {
            "type": "external", "is_customized": True, "customized_fields": [{"field_name": "rule_name_override"}]}}
        plan = plan_update(edited, LOCAL, kibana(**{ALERTS: customized}), state)
        self.assertEqual(plan.changes, [])
        self.assertEqual([(change.field, change.profile, change.kibana) for change in plan.conflicts],
                         [("rule_name_override", "message", "rule.name")])

    def test_a_setting_reverted_to_elastics_in_kibana_drops_the_override(self):
        tuned = copy.deepcopy(PROFILE)
        tuned["rules"][ALERTS]["rule_name_override"] = "rule.name"
        state = pushed(tuned)
        snapshot = kibana(tuned, **{ALERTS: {"rule_name_override": "message", "revision": 4}})
        plan = plan_update(tuned, LOCAL, snapshot, state)
        self.assertEqual(plan.changes, [Change(ALERTS, "External Alerts", "rule_name_override", "rule.name",
                                               "message")])
        self.assertEqual(updated_profile(tuned, plan.changes, LOCAL, snapshot)["rules"][ALERTS], {"enabled": True})


class UpdatedProfileTests(unittest.TestCase):
    def test_an_override_the_rest_of_the_profile_makes_redundant_is_dropped(self):
        data = updated_profile(PROFILE, [Change(ALERTS, "External Alerts", "enabled", True, False)], LOCAL, kibana())
        self.assertEqual(data, {**PROFILE, "rules": {}})

    def test_order_match_entries_and_other_fields_stay_as_they_are(self):
        data = copy.deepcopy(PROFILE)
        data["rules"] = {"windows": {"severity": "low", "tags_append": ["Team: SOC"], "enabled": True},
                         ALERTS: {"enabled": True}}
        changes = [Change("windows", "Windows", "enabled", True, False),
                   Change("windows", "Windows", "tags", ["OS: Windows", "Team: SOC"], ["OS: Windows", "Noisy"]),
                   Change("linux", "Linux", "severity", "medium", "high")]
        result = updated_profile(data, changes, LOCAL, kibana())
        self.assertEqual(list(result["rules"]), ["windows", ALERTS, "linux"])  # unsorted: new rules at the end
        self.assertEqual(result["rules"]["windows"], {"severity": "low", "tags": ["OS: Windows", "Noisy"]})
        self.assertEqual({key: result[key] for key in ("defaults", "match")},
                         {key: PROFILE[key] for key in ("defaults", "match")})


class WriteTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "merged.yml"

    def test_the_header_and_rule_names_are_written_again(self):
        names = {ALERTS: "External Alerts", "linux": "Linux"}
        self.path.write_text("# Detection profile (detection-rules-v1).\n" + dump_profile(PROFILE, names),
                             encoding="utf-8")
        data = {**PROFILE, "rules": {**PROFILE["rules"], "linux": {"enabled": False}}}
        write_updated(self.path, data, {ALERTS: "External Alerts (renamed)", "linux": "Linux"})
        text = self.path.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# Detection profile (detection-rules-v1).\n"))
        self.assertIn(f"{ALERTS}:  # External Alerts (renamed)", text)
        self.assertIn("linux:  # Linux", text)
        self.assertEqual(load_profile(self.path).data, data)

    def test_comments_written_by_hand_are_never_dropped(self):
        text = dump_profile(PROFILE).replace("match:", "# Linux runs everything\nmatch:")
        self.path.write_text(text, encoding="utf-8")
        with self.assertRaisesRegex(ToolError, "comments that rewriting it would drop"):
            write_updated(self.path, PROFILE, {})
        self.assertEqual(self.path.read_text(encoding="utf-8"), text)
        self.assertEqual(yaml.safe_load(text), PROFILE)


if __name__ == "__main__":
    unittest.main()
