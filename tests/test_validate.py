import contextlib
import io
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

import sync
import validate
from detection_tooling import ELASTIC_RULES_ROOT, config as config_module
from detection_tooling.rules import load_rules

from tests.test_telemetry import FakeElasticsearch

SAMPLE_RULE = ELASTIC_RULES_ROOT / "rules/windows/discovery_enumerating_domain_trusts_via_nltest.toml"


class FakeClient(FakeElasticsearch):
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None


class CommandTestCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.rules_dir = self.root / "rules"
        self.rules_dir.mkdir()
        patcher = patch.object(config_module, "DEFAULT_CONFIG", self.root / "absent.yml")
        patcher.start()
        self.addCleanup(patcher.stop)
        environment = patch.dict(os.environ, {
            "KIBANA_URL": "https://kibana.example",
            "ELASTICSEARCH_URL": "https://es.example",
            "ELASTIC_API_KEY": "key",
        }, clear=True)
        environment.start()
        self.addCleanup(environment.stop)

    def run_main(self, module, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = module.main(list(arguments))
        return code, output.getvalue()


class ValidateRulesTests(CommandTestCase):
    def test_validates_real_rules_and_reports_profile_impact(self):
        shutil.copyfile(SAMPLE_RULE, self.rules_dir / SAMPLE_RULE.name)
        profile = self.root / "profile.yml"
        profile.write_text(yaml.safe_dump({"defaults": {"enabled": False}, "rules": {"unknown-id": {}}}))

        code, text = self.run_main(validate, "rules", "--rules-dir", str(self.rules_dir), "--profile", str(profile))

        self.assertEqual(code, 0)
        self.assertIn("Profile: 1 rule(s) modified, 1 disabled", text)
        self.assertIn("1 rule ID(s) in the profile are not in the rule directories", text)
        self.assertIn("Results: 1 passed, 0 failed out of 1 rules", text)

    def test_lists_every_failing_rule_and_rechecks_only_changed_files(self):
        shutil.copyfile(SAMPLE_RULE, self.rules_dir / SAMPLE_RULE.name)
        (self.rules_dir / "broken_one.toml").write_text("not = toml = at all", encoding="utf-8")
        text = SAMPLE_RULE.read_text(encoding="utf-8")
        text = text.replace('severity = "', 'severity = "urgent" #', 1)
        text = re.sub(r'^rule_id = ".*"$', 'rule_id = "00000000-0000-0000-0000-000000000003"', text, flags=re.M)
        text = re.sub(r'^name = ".*"$', 'name = "Broken severity"', text, flags=re.M)
        (self.rules_dir / "broken_two.toml").write_text(text, encoding="utf-8")

        code, output = self.run_main(validate, "rules", "--rules-dir", str(self.rules_dir))

        self.assertEqual(code, 1)
        self.assertIn("Results: 1 passed, 2 failed out of 3 rules", output)
        self.assertIn(f"  {self.rules_dir / 'broken_one.toml'}\n", output)
        self.assertIn(f"  {self.rules_dir / 'broken_two.toml'}\n    severity: Must be one of", output)

        code, output = self.run_main(validate, "rules", "--rules-dir", str(self.rules_dir))
        self.assertIn("Loaded 1 rules (1 from cache)", output)
        self.assertIn("1 unchanged rule(s) passed these checks before", output)
        code, output = self.run_main(validate, "rules", "--rules-dir", str(self.rules_dir), "--no-cache")
        self.assertIn("Loaded 1 rules (1 parsed)", output)


class ValidateTelemetryTests(CommandTestCase):
    rule = {
        "rule_id": "kibana-rule", "name": "Kibana rule", "enabled": True, "index": ["logs-*"],
        "required_fields": [{"name": "event.action", "type": "keyword"}],
    }

    def test_from_kibana_checks_enabled_kibana_rules_without_the_profile(self):
        with (
            patch.object(validate, "kibana_client", return_value=object()),
            patch.object(validate, "fetch_enabled_rules", return_value=[dict(self.rule)]),
            patch.object(validate, "elasticsearch_client", return_value=FakeClient()) as es_client,
            patch.object(validate, "load_rules") as load,
        ):
            code, text = self.run_main(
                validate, "telemetry", "--from-kibana", "--profile", str(self.root / "missing.yml"),
            )

        self.assertEqual(code, 0)
        load.assert_not_called()
        self.assertEqual(es_client.call_args.kwargs["timeout"], 60)
        self.assertIn("the profile is not used", text)
        self.assertIn("Result: YES", text)

    def test_unavailable_telemetry_fails(self):
        rule = {**self.rule, "required_fields": [{"name": "user.name", "type": "keyword"}]}
        with (
            patch.object(validate, "kibana_client", return_value=object()),
            patch.object(validate, "fetch_enabled_rules", return_value=[rule]),
            patch.object(validate, "elasticsearch_client", return_value=FakeClient()),
        ):
            code, text = self.run_main(validate, "telemetry", "--from-kibana", "--lookback", "7d")
        self.assertEqual(code, 1)
        self.assertIn("Observation window: 7d", text)
        self.assertIn("Result: NO", text)


class PullTests(CommandTestCase):
    def test_adds_new_kibana_rules_as_toml(self):
        source_dir = self.root / "source"
        source_dir.mkdir()
        shutil.copyfile(SAMPLE_RULE, source_dir / SAMPLE_RULE.name)
        with contextlib.redirect_stdout(io.StringIO()):
            [source] = load_rules([source_dir])
        exported = dict(source.payload)
        exported.update({"id": "object-1", "revision": 2, "created_by": "analyst"})

        with (
            patch.object(sync, "kibana_client", return_value=object()),
            patch.object(sync, "export_custom_rules", return_value=[exported]),
        ):
            code, text = self.run_main(sync, "pull", "--rules-dir", str(self.rules_dir), "--yes")

        self.assertEqual(code, 0)
        self.assertIn("Comparison: 1 new, 0 changed, 0 unchanged, 0 local-only", text)
        written = list((self.rules_dir / "pulled").glob("*.toml"))
        self.assertEqual(len(written), 1)
        with contextlib.redirect_stdout(io.StringIO()):
            pulled = load_rules([self.rules_dir])
        self.assertEqual([rule.id for rule in pulled], [exported["rule_id"]])

        # A second pull finds nothing new and leaves the file alone.
        with (
            patch.object(sync, "kibana_client", return_value=object()),
            patch.object(sync, "export_custom_rules", return_value=[exported]),
        ):
            code, text = self.run_main(sync, "pull", "--rules-dir", str(self.rules_dir), "--yes")
        self.assertEqual(code, 0)
        self.assertIn("0 new, 0 changed, 1 unchanged", text)


if __name__ == "__main__":
    unittest.main()
