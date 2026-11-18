import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

from detection_tooling.build import build_profile_from_states
from detection_tooling.profiles import apply_profile
from detection_tooling.telemetry import (
    FieldTelemetryCheck, RuleTelemetryCheck, TelemetrySettings, TelemetryStats,
    summarize, validate_telemetry,
)
from detection_tooling.telemetry_cache import MappingCache


class BuildLibraryTests(unittest.TestCase):
    def test_build_is_quiet_exact_and_does_not_mutate_inputs(self):
        states = {"one": True, "two": False}
        catalog = {rule_id: {"rule_id": rule_id, "enabled": True, "tags": ["OS: Linux"]}
                   for rule_id in ("one", "two", "missing")}
        base = {"defaults": {"severity": "high"}, "rules": {"two": {"risk_score": 30}}}
        original = copy.deepcopy((states, catalog, base))
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            result = build_profile_from_states(states, catalog=catalog, base=base, name="Test",
                                               local_ids=catalog, disable_missing=True)
        self.assertEqual((output.getvalue(), errors.getvalue()), ("", ""))
        self.assertEqual((states, catalog, base), original)
        effective = copy.deepcopy(list(catalog.values()))
        apply_profile(effective, result.data)
        self.assertEqual({rule["rule_id"]: rule["enabled"] for rule in effective},
                         {"one": True, "two": False, "missing": False})
        self.assertEqual((result.captured_count, result.enabled_count, result.disabled_count), (2, 1, 1))
        self.assertEqual(result.matched_ids, frozenset(states))
        self.assertEqual(result.missing_ids, frozenset({"missing"}))
        self.assertEqual(result.remote_only_ids, frozenset())
        self.assertEqual(result.data["rules"]["two"]["risk_score"], 30)

    def test_local_rules_absent_remotely_are_disabled_unless_kept(self):
        # Rule files usually carry no enabled field, which counts as enabled.
        catalog = {"defend": {"rule_id": "defend", "tags": ["OS: Windows"]}}
        catalog.update({f"win-{index}": {"rule_id": f"win-{index}", "tags": ["OS: Windows"]} for index in range(40)})
        payloads = list(catalog.values())
        for options, expected in (({}, 1), ({"disable_missing": False}, 41)):
            with self.subTest(options=options):
                result = build_profile_from_states({"defend": True}, catalog=catalog, name="Test",
                                                   local_ids=catalog, **options)
                effective = copy.deepcopy(payloads)
                apply_profile(effective, result.data)
                self.assertEqual(sum(rule.get("enabled") is not False for rule in effective), expected)
                self.assertEqual(len(result.missing_ids), 40)

    def test_ungrouped_build_retains_explicit_states_and_base_tuning(self):
        result = build_profile_from_states({"one": False}, catalog={}, name="Test", group=False,
                                           base={"rules": {"one": {"severity": "high"}}})
        self.assertEqual(result.data["rules"], {"one": {"severity": "high", "enabled": False}})
        self.assertEqual(result.remote_only_ids, frozenset({"one"}))
        self.assertEqual(result.matches, ())

    def test_bad_states_fail_before_grouping(self):
        for states in ({"one": 1}, {"": True}, {"one": None}):
            with self.subTest(states=states), self.assertRaises(ValueError):
                build_profile_from_states(states, catalog={}, name="Test")


class TelemetryLibraryTests(unittest.TestCase):
    def test_serialization_and_summary_share_verdicts(self):
        field = FieldTelemetryCheck("event.action", "keyword", ("keyword",), 2, "available")
        ready = RuleTelemetryCheck("ready", "Ready", ("logs-*",), "available", fields=(field,))
        unknown = RuleTelemetryCheck("unknown", "Unknown", (), "unknown", reason="no metadata")
        unavailable = RuleTelemetryCheck("missing", "Missing", ("logs-*",), "unavailable")
        summary = summarize([ready, ready], rules=[{"enabled": True}, {"enabled": False}])
        self.assertEqual(summary.verdict, "Yes")
        self.assertEqual(summary.disabled_ready, (ready,))
        self.assertEqual(summary.total, 1)
        self.assertEqual(summarize([unknown]).verdict, "Unknown")
        self.assertEqual(summarize([unknown, unavailable]).verdict, "No")
        self.assertEqual(summarize([]).verdict, "Unknown")
        self.assertEqual(json.loads(json.dumps(ready.to_dict()))["fields"][0], field.to_dict())
        self.assertEqual(TelemetryStats(scopes=1).to_dict()["scopes"], 1)
        self.assertEqual(summary.to_dict()["disabled_ready"], [ready.to_dict()])

    def test_validation_with_fake_client_is_quiet_and_requires_no_workspace(self):
        class Client:
            def field_caps(self, **kwargs):
                return {"fields": {"event.action": {"keyword": {}}}}

            def msearch(self, **kwargs):
                return {"responses": [{"timed_out": False, "_shards": {"total": 1, "successful": 1},
                                       "aggregations": {"required_fields": {"buckets": {"field_0": {"doc_count": 1}}}}}]}

        rules = [{"rule_id": "one", "name": "One", "index": ["logs-*"],
                  "required_fields": [{"name": "event.action", "type": "keyword"}]}]
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            checks = validate_telemetry(rules, Client(), **TelemetrySettings().validation_options())
        self.assertEqual(summarize(checks).verdict, "Yes")
        self.assertEqual((output.getvalue(), errors.getvalue()), ("", ""))

    def test_mapping_cache_uses_only_the_explicit_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = MappingCache(endpoint="https://es.example", cloud_id=None, api_key="secret", directory=root)
            cache.put(("logs-*",), {"event.action": ("keyword",)})
            cache.save()
            self.assertEqual(len(list(root.glob("*.json"))), 1)
            self.assertNotIn("secret", cache.path.read_text())
            disabled = MappingCache(endpoint="https://es.example", cloud_id=None, api_key="secret")
            disabled.put(("logs-*",), {"event.action": ("keyword",)})
            disabled.save()
            self.assertIsNone(disabled.path)
            self.assertIsNone(disabled.get(("logs-*",), ["event.action"]))


if __name__ == "__main__":
    unittest.main()
