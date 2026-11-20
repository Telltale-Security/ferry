import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detection_tooling import ToolError, config as config_module
from detection_tooling.config import load_config
from detection_tooling.workspace import Workspace


class ConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.first = self.root / "repos" / "first" / "rules"
        self.second = self.root / "repos" / "second" / "rules"
        self.first.mkdir(parents=True)
        self.second.mkdir(parents=True)
        self.config_dir = self.root / "environments"
        self.config_dir.mkdir()
        # Never pick up the developer's own config.yml or environment.
        patcher = patch.object(config_module, "DEFAULT_CONFIG", self.root / "absent.yml")
        patcher.start()
        self.addCleanup(patcher.stop)
        environment = patch.dict(os.environ, {}, clear=True)
        environment.start()
        self.addCleanup(environment.stop)

    def write(self, text: str) -> Path:
        path = self.config_dir / "acme.yml"
        path.write_text(text, encoding="utf-8")
        return path

    def test_paths_are_relative_to_the_config_file(self) -> None:
        path = self.write(
            "rule_dirs:\n  - ../repos/first/rules\n  - ../repos/second/rules\n  - ../repos/first/rules\n"
            "pull_directory: ../repos/first/rules/pulled\n"
            "profile: ../profiles/acme.yml\n"
        )
        config = load_config(str(path))
        self.assertEqual(config.path, path)
        self.assertEqual(config.rule_dirs, (self.first, self.second))
        self.assertEqual(config.pull_directory, self.first / "pulled")
        self.assertEqual(config.profile, self.root / "profiles" / "acme.yml")

    def test_cli_paths_replace_config_values_and_resolve_from_the_working_directory(self) -> None:
        path = self.write("rule_dirs: [../repos/first/rules]\nprofile: ../profiles/acme.yml\n")
        with patch.object(Path, "cwd", return_value=self.root / "repos"):
            config = load_config(str(path), rule_dirs=["second/rules"], profile="other.yml")
        self.assertEqual(config.rule_dirs, (self.second,))
        self.assertEqual(config.profile, self.root / "repos" / "other.yml")

    def test_config_values_win_over_the_environment(self) -> None:
        os.environ.update({
            "KIBANA_URL": "https://from-env:5601",
            "KIBANA_SPACE": "env-space",
            "ELASTICSEARCH_URL": "https://es-from-env:9200",
            "IGNORE_SSL_ERRORS": "1",
            "ELASTIC_API_KEY": "default-key",
            "ACME_API_KEY": "acme-key",
        })
        path = self.write(
            "kibana:\n  url: https://acme:5601\n"
            "api_key_env: ACME_API_KEY\n"
            "ignore_ssl_errors: false\n"
        )
        config = load_config(str(path))
        self.assertEqual(config.kibana_url, "https://acme:5601")
        self.assertEqual(config.api_key, "acme-key")
        self.assertFalse(config.ignore_ssl_errors)
        # The environment fills in what the file leaves out.
        self.assertEqual(config.kibana_space, "env-space")
        self.assertEqual(config.elasticsearch_url, "https://es-from-env:9200")

    def test_runs_without_a_config_file(self) -> None:
        os.environ["KIBANA_URL"] = "https://from-env:5601"
        config = load_config()
        self.assertIsNone(config.path)
        self.assertEqual(config.rule_dirs, ())
        self.assertEqual(config.kibana_url, "https://from-env:5601")
        self.assertEqual(config.telemetry.lookback, "24h")
        with self.assertRaisesRegex(ToolError, "no rule directories configured"):
            config.require_rule_dirs()
        with self.assertRaisesRegex(ToolError, "set ELASTIC_API_KEY"):
            config.require_api_key()

    def test_default_config_is_used_when_present(self) -> None:
        path = self.write("telemetry:\n  lookback: 7d\n  fallback_index_patterns: [logs-*]\n")
        with patch.object(config_module, "DEFAULT_CONFIG", path):
            config = load_config()
        self.assertEqual(config.path, path)
        self.assertEqual(config.telemetry.lookback, "7d")
        self.assertEqual(config.telemetry.fallback_index_patterns, ("logs-*",))

    def test_replacing_a_bundled_config_with_the_example_keeps_the_bundled_version(self):
        workspace = Workspace(self.root)
        workspace.bundle_manifest.write_text(json.dumps({
            "schema_version": 1, "elastic": {"branch": "9.2", "commit": "a" * 40},
        }))
        example = Path(config_module.__file__).resolve().parent.parent / "config.example.yml"
        workspace.config.write_text(example.read_text())
        config = load_config(workspace=workspace, validate_rule_dirs=False)
        self.assertEqual(config.upstream.elastic_branch, "9.2")
        self.assertEqual(config.rule_dirs, (workspace.elastic_root / "detection-rules-9.2/rules",))

    def test_an_explicit_version_overrides_the_bundle_default(self):
        workspace = Workspace(self.root)
        workspace.bundle_manifest.write_text(json.dumps({
            "schema_version": 1, "elastic": {"branch": "9.2", "commit": "a" * 40},
        }))
        config = load_config(str(self.write("upstream:\n  elastic:\n    version: '9.5'\n")), workspace=workspace)
        self.assertEqual(config.upstream.elastic_branch, "9.5")

    def test_without_a_bundle_manifest_the_default_remains_main(self):
        with patch.object(config_module, "DEFAULT_ELASTIC_BRANCH", "main"):
            config = load_config(workspace=Workspace(self.root))
        self.assertEqual(config.upstream.elastic_branch, "main")

    def test_rejects_invalid_bundle_metadata_instead_of_guessing_a_version(self):
        workspace = Workspace(self.root)
        for data in ("not json", "[]", '{"schema_version": true}', json.dumps({
            "schema_version": 1, "elastic": {"branch": "9.2", "commit": "not-a-commit"},
        })):
            with self.subTest(data=data):
                workspace.bundle_manifest.write_text(data)
                with self.assertRaisesRegex(ToolError, "bundle manifest"):
                    load_config(workspace=workspace)

    def test_upstream_commands_can_load_config_before_kibana_rule_directories_exist(self):
        path = self.write("rule_dirs: [../missing]\nupstream:\n  elastic:\n    version: '9.5'\n")
        config = load_config(str(path), validate_rule_dirs=False)
        self.assertEqual(config.upstream.elastic_version, "9.5")
        self.assertEqual(config.rule_dirs, (self.root / "missing",))
        with self.assertRaisesRegex(ToolError, "rule directories do not exist"):
            load_config(str(path))

    def test_telemetry_performance_defaults_and_configuration(self):
        defaults = load_config().telemetry
        self.assertEqual((defaults.workers, defaults.msearch_batch_size, defaults.mapping_cache_ttl), (4, 20, 300))
        self.assertFalse(defaults.enabled_only)
        settings = load_config(str(self.write(
            "telemetry:\n  workers: 2\n  msearch_batch_size: 8\n  mapping_cache_ttl: 0\n  enabled_only: true\n"
        ))).telemetry
        self.assertEqual((settings.workers, settings.msearch_batch_size, settings.mapping_cache_ttl), (2, 8, 0))
        self.assertTrue(settings.enabled_only)

    def test_exception_preservation_is_on_by_default_and_can_be_disabled(self) -> None:
        self.assertTrue(load_config().preserve_exceptions)
        self.assertTrue(load_config(str(self.write("{}\n"))).preserve_exceptions)
        self.assertTrue(load_config(str(self.write("preserve_exceptions: true\n"))).preserve_exceptions)
        self.assertFalse(load_config(str(self.write("preserve_exceptions: false\n"))).preserve_exceptions)

    def test_exception_pulling_is_on_by_default_with_a_configurable_directory(self) -> None:
        config = load_config()
        self.assertTrue(config.pull_exceptions)
        self.assertIsNone(config.exceptions_directory)
        config = load_config(str(self.write("pull_exceptions: false\nexceptions_directory: ../exceptions/acme\n")))
        self.assertFalse(config.pull_exceptions)
        self.assertEqual(config.exceptions_directory, self.root / "exceptions" / "acme")

    def test_null_exception_directions_follow_sync_exceptions(self) -> None:
        config = load_config(str(self.write("sync_exceptions: false\npull_exceptions: null\npush_exceptions: null\n")))
        self.assertFalse(config.pull_exceptions)
        self.assertFalse(config.push_exceptions)
        config = load_config(str(self.write("sync_exceptions: false\npush_exceptions: true\n")))
        self.assertFalse(config.pull_exceptions)
        self.assertTrue(config.push_exceptions)

    def test_the_example_config_spells_out_the_defaults(self) -> None:
        """config.example.yml lists every setting: its values are the defaults, and its nulls defer to .env."""
        workspace = Workspace(self.root)
        example = Path(config_module.__file__).resolve().parent.parent / "config.example.yml"
        workspace.config.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
        os.environ.update({
            "KIBANA_URL": "https://from-env:5601", "KIBANA_SPACE": "env-space",
            "ELASTICSEARCH_URL": "https://es-from-env:9200", "IGNORE_SSL_ERRORS": "true",
        })
        config = load_config(workspace=workspace, validate_rule_dirs=False)
        self.assertEqual((config.kibana_url, config.kibana_space, config.elasticsearch_url),
                         ("https://from-env:5601", "env-space", "https://es-from-env:9200"))
        self.assertTrue(config.ignore_ssl_errors)
        top_level = {line.split(":")[0] for line in example.read_text(encoding="utf-8").splitlines()
                     if line[:1].isalpha()}
        self.assertEqual(top_level, set(config_module.TOP_LEVEL_KEYS))
        # Apart from the paths and index patterns it sets, the example leaves every setting at its default.
        workspace.config.write_text(
            'rule_dirs: ["{elastic}/rules"]\npull_directory: ./rules/pulled\nprofile: profiles/example.yml\n'
            "telemetry:\n  fallback_index_patterns: [logs-*]\n", encoding="utf-8",
        )
        self.assertEqual(config, load_config(workspace=workspace, validate_rule_dirs=False))

    def test_fleet_sync_is_opt_in_and_has_an_independent_profile(self) -> None:
        defaults = load_config()
        self.assertFalse(defaults.sync_fleet)
        self.assertIsNone(defaults.fleet_profile)
        config = load_config(str(self.write(
            "sync_fleet: true\nfleet_profile: ../fleet-profiles/acme.yml\nprofile: ../profiles/rules.yml\n"
        )))
        self.assertTrue(config.sync_fleet)
        self.assertEqual(config.fleet_profile, self.root / "fleet-profiles" / "acme.yml")
        self.assertEqual(config.profile, self.root / "profiles" / "rules.yml")
        self.assertFalse(load_config(str(self.write("fleet_profile: ../fleet-profiles/acme.yml\n"))).sync_fleet)

    def test_creating_missing_rules_is_opt_in(self) -> None:
        self.assertFalse(load_config().create_missing)
        self.assertFalse(load_config(str(self.write("{}\n"))).create_missing)
        self.assertTrue(load_config(str(self.write("create_missing: true\n"))).create_missing)

    def test_starting_ml_jobs_is_opt_in(self) -> None:
        self.assertFalse(load_config().start_ml_jobs)
        self.assertTrue(load_config(str(self.write("start_ml_jobs: true\n"))).start_ml_jobs)

    def test_recreating_deleted_exceptions_is_opt_in(self) -> None:
        self.assertFalse(load_config().recreate_exceptions)
        self.assertFalse(load_config(str(self.write("{}\n"))).recreate_exceptions)
        self.assertTrue(load_config(str(self.write("recreate_exceptions: true\n"))).recreate_exceptions)

    def test_installing_integrations_is_on_unless_turned_off(self) -> None:
        self.assertTrue(load_config().install_integrations)
        self.assertTrue(load_config(str(self.write("{}\n"))).install_integrations)
        self.assertFalse(load_config(str(self.write("install_integrations: false\n"))).install_integrations)

    def test_rejects_invalid_configs(self) -> None:
        cases = [
            ("rules: {}\n", "unknown config key"),
            ("kibana:\n  api_key: secret\n", "unknown kibana key"),
            ("kibana: https://acme\n", "kibana must be a mapping"),
            ("rule_dirs: ../repos/first/rules\n", "rule_dirs must be a list"),
            ("rule_dirs: [../missing]\n", "rule directories do not exist"),
            ("ignore_ssl_errors: yes please\n", "ignore_ssl_errors must be true or false"),
            ('preserve_exceptions: "false"\n', "preserve_exceptions must be true or false"),
            ('preserve_exceptions: "true"\n', "preserve_exceptions must be true or false"),
            ("preserve_exceptions: null\n", "preserve_exceptions must be true or false"),
            ("preserve_exceptions: 0\n", "preserve_exceptions must be true or false"),
            ("preserve_exceptions: []\n", "preserve_exceptions must be true or false"),
            ('pull_exceptions: "no"\n', "pull_exceptions must be true or false"),
            ("push_exceptions: 0\n", "push_exceptions must be true or false"),
            ("exceptions_directory: []\n", "exceptions_directory must be a non-empty string"),
            ('sync_fleet: "true"\n', "sync_fleet must be true or false"),
            ("sync_fleet: null\n", "sync_fleet must be true or false"),
            ("sync_fleet: 1\n", "sync_fleet must be true or false"),
            ("fleet_profile: []\n", "fleet_profile must be a non-empty string"),
            ('create_missing: "true"\n', "create_missing must be true or false"),
            ("create_missing: null\n", "create_missing must be true or false"),
            ('install_integrations: "no"\n', "install_integrations must be true or false"),
            ("recreate_exceptions: null\n", "recreate_exceptions must be true or false"),
            ('start_ml_jobs: "yes"\n', "start_ml_jobs must be true or false"),
            ("telemetry:\n  fallback_index_patterns: logs-*\n", "fallback_index_patterns must be a list"),
            ("telemetry:\n  workers: 0\n", "workers must be an integer >= 1"),
            ("telemetry:\n  workers: true\n", "workers must be an integer >= 1"),
            ("telemetry:\n  msearch_batch_size: 0\n", "msearch_batch_size must be an integer >= 1"),
            ("telemetry:\n  mapping_cache_ttl: -1\n", "mapping_cache_ttl must be an integer >= 0"),
            ('telemetry:\n  mapping_cache_ttl: "300"\n', "mapping_cache_ttl must be an integer >= 0"),
            ('telemetry:\n  enabled_only: "false"\n', "enabled_only must be true or false"),
            ("- not a mapping\n", "must be a mapping"),
        ]
        for text, message in cases:
            with self.subTest(text=text), self.assertRaisesRegex(ToolError, message):
                load_config(str(self.write(text)))
        with self.assertRaisesRegex(ToolError, "config file not found"):
            load_config(str(self.root / "missing.yml"))


if __name__ == "__main__":
    unittest.main()
