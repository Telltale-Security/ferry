import contextlib
import io
import os
import re
import shutil
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest.mock import patch

import yaml

import sync
import validate
from detection_tooling import config as config_module
from tests import ELASTIC_CHECKOUT
from detection_tooling.rules import load_rules
from detection_tooling import telemetry_cache, telemetry_report

from tests.test_telemetry import FakeElasticsearch

SAMPLE_RULE = ELASTIC_CHECKOUT / "rules/windows/discovery_enumerating_domain_trusts_via_nltest.toml"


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
        for module, name, value in (
            (telemetry_cache, "CACHE_DIR", self.root / "cache"),
            (telemetry_report, "DEFAULT_REPORT_DIR", self.root / "reports"),
        ):
            patcher = patch.object(module, name, value)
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
        self.assertNotIn("TLS certificate verification is disabled", text)

    def test_unverified_tls_warns_once_per_run_and_preserves_other_warnings(self):
        from elastic_transport import SecurityWarning
        from urllib3.exceptions import InsecureRequestWarning

        class WarningClient(FakeClient):
            def field_caps(self, **kwargs):
                warnings.warn("Unverified HTTPS request to es.example", InsecureRequestWarning)
                return super().field_caps(**kwargs)

            def search(self, **kwargs):
                warnings.warn("Unverified HTTPS request to es.example", InsecureRequestWarning)
                return super().search(**kwargs)

        def make_client(config, **_kwargs):
            self.assertTrue(config.ignore_ssl_errors)
            warnings.warn(
                "Connecting to 'https://es.example' using TLS with verify_certs=False is insecure",
                SecurityWarning,
            )
            warnings.warn("Unverified HTTPS request to es.example", InsecureRequestWarning)
            warnings.warn("A different security warning", SecurityWarning)
            warnings.warn("An unrelated warning", RuntimeWarning)
            return WarningClient()

        def make_kibana(config):
            self.assertTrue(config.ignore_ssl_errors)
            warnings.warn("Unverified HTTPS request to kibana.example", InsecureRequestWarning)
            return object()

        with (
            patch.dict(os.environ, {"IGNORE_SSL_ERRORS": "true"}),
            patch.object(validate, "kibana_client", side_effect=make_kibana),
            patch.object(validate, "fetch_enabled_rules", return_value=[dict(self.rule)]),
            patch.object(validate, "elasticsearch_client", side_effect=make_client),
            warnings.catch_warnings(record=True) as recorded,
        ):
            warnings.simplefilter("always")
            original_filters = list(warnings.filters)
            for _ in range(2):
                code, text = self.run_main(validate, "telemetry", "--from-kibana")
                self.assertEqual(code, 0)
                self.assertEqual(text.count("TLS certificate verification is disabled"), 1)
                self.assertEqual(warnings.filters, original_filters)

        self.assertEqual(
            [(warning.category, str(warning.message)) for warning in recorded],
            [(SecurityWarning, "A different security warning"), (RuntimeWarning, "An unrelated warning")] * 2,
        )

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

    def test_performance_overrides_report_path_and_timings(self):
        client = FakeClient()
        with (
            patch.object(validate, "kibana_client", return_value=object()),
            patch.object(validate, "fetch_enabled_rules", return_value=[dict(self.rule)]),
            patch.object(validate, "elasticsearch_client", return_value=client),
        ):
            code, text = self.run_main(
                validate, "telemetry", "--from-kibana", "--workers", "2", "--msearch-batch-size", "3",
                "--mapping-cache-ttl", "0", "--report-dir", str(self.root / "custom-reports"),
            )
        self.assertEqual(code, 0)
        self.assertIn("Timings: rule loading", text)
        self.assertIn("mapping checks", text)
        self.assertIn("document searches", text)
        self.assertIn("1 index scopes, 1 mapping requests, 0 mapping cache hits, 1 multi-search requests", text)
        self.assertEqual(client.search_requests[0]["max_concurrent_searches"], 2)
        self.assertFalse((self.root / "cache").exists())
        [report] = (self.root / "custom-reports").glob("*.txt")
        self.assertIn(f"Telemetry report written to: {report}", text)
        self.assertIn("Result: YES", report.read_text())

    def test_profile_disabled_advice_is_skipped_only_when_enabled_only_is_selected(self):
        profile = self.root / "profile.yml"
        profile.write_text("defaults:\n  enabled: false\nrules:\n  enabled:\n    enabled: true\n")
        rules = [
            {**self.rule, "rule_id": "enabled", "name": "Enabled", "index": ["logs-enabled-*"]},
            {**self.rule, "rule_id": "disabled", "name": "Disabled", "index": ["logs-disabled-*"]},
        ]
        for flag, expected_scopes in (([], 2), (["--enabled-only"], 1), (["--no-enabled-only"], 2)):
            client = FakeClient()
            with (
                self.subTest(flag=flag),
                patch.object(validate, "load_rules", return_value=rules),
                patch.object(validate, "payloads", side_effect=lambda values: [dict(value) for value in values]),
                patch.object(validate, "elasticsearch_client", return_value=client),
            ):
                code, text = self.run_main(
                    validate, "telemetry", "--rules-dir", str(self.rules_dir), "--profile", str(profile),
                    "--mapping-cache-ttl", "0", *flag,
                )
            self.assertEqual(code, 0)
            self.assertEqual(len(client.mapping_requests), expected_scopes)
            self.assertEqual("effective profile disables" in text, expected_scopes == 2)
            self.assertIn("out of 1 enabled rules", text)

    def test_config_performance_defaults_cli_overrides_and_mapping_refresh(self):
        config = self.root / "config.yml"
        config.write_text("telemetry:\n  workers: 2\n  msearch_batch_size: 1\n  mapping_cache_ttl: 300\n  enabled_only: true\n")
        client = FakeClient()
        with (
            patch.object(validate, "kibana_client", return_value=object()),
            patch.object(validate, "fetch_enabled_rules", return_value=[dict(self.rule)]),
            patch.object(validate, "elasticsearch_client", return_value=client),
        ):
            first_code, first = self.run_main(validate, "telemetry", "--from-kibana", "--config", str(config))
            second_code, second = self.run_main(validate, "telemetry", "--from-kibana", "--config", str(config))
            refresh_code, refresh = self.run_main(
                validate, "telemetry", "--from-kibana", "--config", str(config), "--refresh-mappings", "--workers", "1",
            )
        self.assertEqual((first_code, second_code, refresh_code), (0, 0, 0))
        self.assertIn("1 mapping requests, 0 mapping cache hits", first)
        self.assertIn("0 mapping requests, 1 mapping cache hits", second)
        self.assertIn("1 mapping requests, 0 mapping cache hits", refresh)
        self.assertEqual(len(client.mapping_requests), 2)
        self.assertEqual([request["max_concurrent_searches"] for request in client.search_requests], [2, 2, 1])

    def test_request_failures_exit_nonzero_and_saved_report_calls_them_unknown(self):
        client = FakeClient()
        with (
            patch.object(validate, "kibana_client", return_value=object()),
            patch.object(validate, "fetch_enabled_rules", return_value=[dict(self.rule)]),
            patch.object(validate, "elasticsearch_client", return_value=client),
            patch.object(client, "msearch", side_effect=TimeoutError("unreachable")),
        ):
            code, text = self.run_main(validate, "telemetry", "--from-kibana")
        self.assertEqual(code, 1)
        self.assertIn("0 unavailable, 1 unknown", text)
        self.assertIn("document search failed: unreachable", text)
        [report] = (self.root / "reports").glob("*.txt")
        self.assertIn("Result: UNKNOWN", report.read_text())

    def test_invalid_performance_cli_values_are_rejected(self):
        for flag, value in (("--workers", "0"), ("--workers", "-1"), ("--msearch-batch-size", "0"), ("--mapping-cache-ttl", "-1")):
            with self.subTest(flag=flag, value=value), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                validate.parse_args(["telemetry", flag, value])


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
            code, text = self.run_main(sync, "pull", "--rules-dir", str(self.rules_dir), "--yes", "--no-exceptions")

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
            code, text = self.run_main(sync, "pull", "--rules-dir", str(self.rules_dir), "--yes", "--no-exceptions")
        self.assertEqual(code, 0)
        self.assertIn("0 new, 0 changed, 1 unchanged", text)


if __name__ == "__main__":
    unittest.main()
