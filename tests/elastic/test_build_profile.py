import contextlib
import copy
import io
import json
import os
import shutil
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import requests
import yaml

import build_profile
from detection_tooling import ToolError, cli, config as config_module
from detection_tooling.client import KibanaClient
from detection_tooling.connection import ElasticConnection
from detection_tooling.workspace import Workspace
from tests.elastic import ELASTIC_CHECKOUT
from detection_tooling.profiles import ProfileError, apply_profile, load_profile
from detection_tooling.rules import LocalRule


class BuildProfileCommandTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.output = self.root / "profiles" / "customer.yml"
        self.session = Mock()
        self.kibana = KibanaClient(ElasticConnection(kibana_url="https://kibana.example", api_key="test-key"),
                                    session=self.session)
        self.remote_rules = [
            {"id": "object-1", "rule_id": "one", "enabled": True},
            {"id": "object-2", "rule_id": "two", "enabled": False, "immutable": True},
        ]
        self.environment = {
            "KIBANA_URL": "https://kibana.example",
            "ELASTIC_API_KEY": "test-key",
            "KIBANA_SPACE": "customer",
        }
        self.stdout = io.StringIO()
        for name, value in (("workspace_for", Workspace(self.root)), ("ensure_checkout", ELASTIC_CHECKOUT),
                            ("check_requirements", None), ("use_elastic_library", None)):
            patcher = patch.object(cli, name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(config_module, "DEFAULT_CONFIG", self.root / "absent.yml")
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_command(self, *arguments, rules=None, local_rules=()):
        """Run the command; local_rules are SimpleNamespaces with an id and optional name or payload."""
        response_rules = self.remote_rules if rules is None else rules
        loaded = [
            LocalRule(
                rule.id, getattr(rule, "name", None), self.root / f"{rule.id}.toml",
                getattr(rule, "payload", None) or {"rule_id": rule.id, "enabled": True, "tags": []},
            )
            for rule in local_rules
        ]
        self.session.request.return_value = Mock(status_code=200, json=lambda: {"data": response_rules, "total": len(response_rules)})
        with (
            patch.dict(os.environ, self.environment, clear=True),
            patch.object(build_profile, "kibana_client", return_value=self.kibana) as client_factory,
            patch.object(build_profile, "load_rules", return_value=loaded) as load_rules,
            contextlib.redirect_stdout(self.stdout),
        ):
            build_profile.main(["--output", str(self.output), *arguments])
        return client_factory, load_rules

    def rules_dir(self, name="rules"):
        path = self.root / name
        path.mkdir()
        return path

    def test_captures_both_states_without_local_sources(self):
        factory, load_rules = self.run_command("--no-group")
        profile = load_profile(self.output)

        self.assertEqual(profile.data, {
            "schema_version": 1,
            "name": "customer",
            "rules": {"one": {"enabled": True}, "two": {"enabled": False}},
        })
        connection = factory.call_args.args[0]
        self.assertEqual((connection.api_key, connection.kibana_url, connection.kibana_space, connection.verify_tls),
                         ("test-key", "https://kibana.example", "customer", True))
        load_rules.assert_not_called()
        self.assertIn("1 enabled, 1 disabled", self.stdout.getvalue())
        self.assertIn("No rule directories configured", self.stdout.getvalue())
        self.assertNotIn("test-key", self.output.read_text())
        self.assertNotIn("https://kibana.example", self.output.read_text())

    def test_groups_kibana_categories_and_related_exceptions_without_local_sources(self):
        remote_rules = [
            {"rule_id": f"win-{index}", "enabled": True, "tags": ["OS: Windows"]}
            for index in range(20)
        ] + [
            {"rule_id": f"off-{index}", "enabled": False, "tags": ["OS: Windows", "Noisy"]}
            for index in range(2)
        ]

        self.run_command(rules=remote_rules)

        data = yaml.safe_load(self.output.read_text())
        self.assertEqual(data["rules"], {})
        self.assertEqual(len(data["match"]), 2)
        effective = [{**rule, "enabled": not rule["enabled"]} for rule in remote_rules]
        apply_profile(effective, data)
        self.assertEqual([rule["enabled"] for rule in effective], [rule["enabled"] for rule in remote_rules])
        self.assertIn("2 category match(es), 0 individual override(s)", self.stdout.getvalue())
        self.assertIn("disable  Noisy", self.stdout.getvalue())
        self.assertEqual(list(data), ["schema_version", "name", "match", "rules"])

    def test_individual_overrides_name_their_rules(self):
        remote_rules = [
            {"rule_id": "one", "name": "Remote One", "enabled": True},
            {"rule_id": "two", "name": "Remote Two", "enabled": False},
        ]
        local_rules = [SimpleNamespace(id="one", name="Local One")]

        self.run_command(
            "--rules-dir", str(self.rules_dir()), "--no-group", rules=remote_rules, local_rules=local_rules,
        )

        text = self.output.read_text()
        self.assertIn("  one:  # Local One\n", text)
        self.assertIn("  two:  # Remote Two\n", text)

    def test_default_state_is_written_before_category_matches(self):
        remote_rules = [
            {"rule_id": f"win-{index}", "enabled": True, "tags": ["OS: Windows"]}
            for index in range(10)
        ] + [
            {"rule_id": f"off-{index}", "enabled": False, "tags": [f"Domain: D{index}"]}
            for index in range(8)
        ]

        self.run_command("--name", "Acme production", rules=remote_rules)

        data = yaml.safe_load(self.output.read_text())
        self.assertEqual(data, {
            "schema_version": 1,
            "name": "Acme production",
            "defaults": {"enabled": False},
            "match": [{"where": {"tags_contain_all": ["OS: Windows"]}, "set": {"enabled": True}}],
            "rules": {},
        })
        self.assertIn("  default  disabled\n  enable   OS: Windows\n", self.stdout.getvalue())

    def test_no_group_keeps_an_explicit_override_for_every_captured_rule(self):
        remote_rules = [
            {"rule_id": f"win-{index}", "enabled": True, "tags": ["OS: Windows"]}
            for index in range(20)
        ]

        self.run_command("--no-group", rules=remote_rules)

        data = yaml.safe_load(self.output.read_text())
        self.assertNotIn("match", data)
        self.assertEqual(len(data["rules"]), 20)

    def test_verification_failure_preserves_existing_output(self):
        self.output.parent.mkdir()
        original = b"rules: {}\n"
        self.output.write_bytes(original)
        remote_rules = [
            {"rule_id": f"win-{index}", "enabled": True, "tags": ["OS: Windows"]}
            for index in range(20)
        ]
        invalid_matches = [{"where": {"tags_contain_all": ["OS: Windows"]}, "set": {"enabled": False}}]
        with patch("detection_tooling.grouping.group_rule_states", return_value=(None, invalid_matches, {})):
            with self.assertRaisesRegex(ToolError, "grouping changed effective rule"):
                self.run_command("--overwrite", rules=remote_rules)
        self.assertEqual(self.output.read_bytes(), original)

    def test_grouping_uses_local_tags_and_preserves_local_only_rules(self):
        remote_rules = [
            {"rule_id": f"win-{index}", "enabled": False, "tags": ["Remote tag"]}
            for index in range(20)
        ]
        local_api = [
            {"rule_id": rule["rule_id"], "enabled": True, "tags": ["OS: Windows"]}
            for rule in remote_rules
        ] + [{"rule_id": "local-only", "enabled": True, "tags": ["OS: Windows"]}]
        local_rules = [
            SimpleNamespace(id=rule["rule_id"], payload=dict(rule))
            for rule in local_api
        ]

        self.run_command("--rules-dir", str(self.rules_dir()), "--keep-missing",
                         rules=remote_rules, local_rules=local_rules)

        data = yaml.safe_load(self.output.read_text())
        self.assertEqual(data["match"], [
            {"where": {"tags_contain_all": ["OS: Windows"]}, "set": {"enabled": False}},
        ])
        self.assertEqual(data["rules"], {"local-only": {"enabled": True}})
        apply_profile(local_api, data)
        self.assertTrue(local_api[-1]["enabled"])
        self.assertTrue(all(rule["enabled"] is False for rule in local_api[:-1]))

    def test_base_profile_round_trip_preserves_tuning(self):
        base_path = self.root / "base.yml"
        base_data = {
            "name": "Base",
            "match": [{"where": {"tags_contain_all": []}, "set": {"enabled": False}}],
            "rules": {
                "one": {"enabled": False, "severity": "low"},
                "two": {"enabled": True, "risk_score": 21},
                "local-only": {"enabled": True, "tags_append": ["Reviewed"]},
            },
        }
        base_path.write_text(yaml.safe_dump(base_data), encoding="utf-8")

        self.run_command(
            "--base", str(base_path), "--rules-dir", str(self.rules_dir()), "--keep-missing",
            local_rules=[SimpleNamespace(id=rule_id) for rule_id in ("one", "two", "local-only")],
        )

        profile = load_profile(self.output)
        self.assertEqual(profile.data["name"], "Base")
        self.assertEqual(profile.data["match"], base_data["match"])
        self.assertEqual(profile.data["rules"]["local-only"], base_data["rules"]["local-only"])
        rules = [{"rule_id": rule_id, "enabled": True} for rule_id in ("one", "two", "local-only")]
        apply_profile(rules, profile.data)
        self.assertEqual([rule["enabled"] for rule in rules], [True, False, True])
        self.assertEqual(rules[0]["severity"], "low")
        self.assertEqual(rules[1]["risk_score"], 21)
        self.assertEqual(yaml.safe_load(base_path.read_text()), base_data)
        self.assertIn("1 absent from Kibana; kept their rule-file state, 1 enabled", self.stdout.getvalue())

    def test_old_base_profiles_with_paths_are_rejected(self):
        base_path = self.root / "base.yml"
        base_path.write_text("rule_dirs: [rules]\nrules: {}\n", encoding="utf-8")
        with self.assertRaisesRegex(ProfileError, "move them to the config file"):
            self.run_command("--base", str(base_path))
        self.assertFalse(self.output.exists())

    def test_builds_usable_profile_with_real_rule_loading_and_http_client(self):
        sources = [
            ELASTIC_CHECKOUT / "rules/windows/discovery_enumerating_domain_trusts_via_nltest.toml",
            ELASTIC_CHECKOUT / "rules/windows/persistence_powershell_profiles.toml",
        ]
        rule_dirs = [self.root / "first", self.root / "second"]
        rule_data = []
        arguments = []
        for source, directory in zip(sources, rule_dirs, strict=True):
            directory.mkdir()
            shutil.copyfile(source, directory / source.name)
            rule_data.append(tomllib.loads(source.read_text())["rule"])
            arguments.extend(["--rules-dir", str(directory)])
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps({
            "page": 1, "perPage": 100, "total": 2,
            "data": [
                {"rule_id": rule["rule_id"], "enabled": enabled}
                for rule, enabled in zip(rule_data, (True, False), strict=True)
            ],
        }).encode()

        with (
            patch.dict(os.environ, self.environment, clear=True),
            patch("requests.Session.request", return_value=response) as request,
            contextlib.redirect_stdout(self.stdout),
        ):
            build_profile.main(["--output", str(self.output), *arguments])

        request.assert_called_once()
        self.assertEqual(request.call_args.args[0], "GET")
        self.assertEqual(request.call_args.args[1],
                         "https://kibana.example/s/customer/api/detection_engine/rules/_find")
        profile = load_profile(self.output)
        apply_profile(rule_data, profile.data)
        self.assertEqual([rule["enabled"] for rule in rule_data], [True, False])
        for source, directory in zip(sources, rule_dirs, strict=True):
            self.assertEqual((directory / source.name).read_bytes(), source.read_bytes())
        self.assertIn("Matched 2 rule(s) to local rules", self.stdout.getvalue())

    def test_local_only_rules_are_disabled_by_default(self):
        first, second = self.rules_dir("first"), self.rules_dir("second")
        self.run_command(
            "--rules-dir", str(first), "--rules-dir", str(second),
            local_rules=[SimpleNamespace(id="one"), SimpleNamespace(id="local-only")],
        )
        data = yaml.safe_load(self.output.read_text())
        local_api = [{"rule_id": rule_id, "enabled": True, "tags": []} for rule_id in ("one", "local-only")]
        apply_profile(local_api, data)
        self.assertEqual([rule["enabled"] for rule in local_api], [True, False])
        self.assertIn("1 Kibana rule(s) are not in the rule directories", self.stdout.getvalue())
        self.assertIn("1 absent from Kibana; disabled in the profile", self.stdout.getvalue())

    def test_rules_missing_from_kibana_do_not_widen_the_enabled_set(self):
        # Kibana runs one rule; the local checkout has many more that Kibana
        # never installed. Elastic rule files carry no enabled field.
        remote_rules = [{"rule_id": "defend", "enabled": True, "tags": ["Data Source: Elastic Defend"]}]
        local_payloads = [{"rule_id": "defend", "tags": ["Data Source: Elastic Defend", "OS: Windows"]}] + [
            {"rule_id": f"{os_tag}-{index}", "tags": [f"OS: {os_tag}", "Data Source: Elastic Defend"]}
            for os_tag in ("Windows", "Linux", "macOS")
            for index in range(30)
        ]
        local_rules = [SimpleNamespace(id=payload["rule_id"], payload=payload) for payload in local_payloads]

        self.run_command("--rules-dir", str(self.rules_dir()), rules=remote_rules, local_rules=local_rules)

        data = yaml.safe_load(self.output.read_text())
        effective = copy.deepcopy(local_payloads)
        apply_profile(effective, data)
        self.assertEqual([rule["rule_id"] for rule in effective if rule.get("enabled") is not False], ["defend"])
        self.assertFalse([entry for entry in data.get("match") or [] if entry["set"]["enabled"]])
        # Rules that appear later start disabled too.
        future = [{"rule_id": "future", "tags": ["OS: Windows", "Data Source: Elastic Defend"]}]
        apply_profile(future, data)
        self.assertIs(future[0]["enabled"], False)
        self.assertIn("90 absent from Kibana; disabled in the profile", self.stdout.getvalue())

    def test_keep_missing_keeps_rule_file_state_of_local_only_rules(self):
        remote_rules = [{"rule_id": "defend", "enabled": True, "tags": []}]
        local_payloads = [{"rule_id": "defend", "tags": []}, {"rule_id": "new", "tags": []},
                          {"rule_id": "off", "enabled": False, "tags": []}]
        local_rules = [SimpleNamespace(id=payload["rule_id"], payload=payload) for payload in local_payloads]

        self.run_command("--rules-dir", str(self.rules_dir()), "--keep-missing",
                         rules=remote_rules, local_rules=local_rules)

        effective = copy.deepcopy(local_payloads)
        apply_profile(effective, yaml.safe_load(self.output.read_text()))
        self.assertEqual([rule.get("enabled") is not False for rule in effective], [True, True, False])
        self.assertIn("2 absent from Kibana; kept their rule-file state, 1 enabled", self.stdout.getvalue())

    def test_removed_disable_missing_option_is_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit):
            self.run_command("--rules-dir", str(self.rules_dir()), "--disable-missing")
        self.assertIn("unrecognized arguments: --disable-missing", errors.getvalue())
        self.assertFalse(self.output.exists())

    def test_config_file_supplies_rule_directories_and_connection(self):
        rules_dir = self.rules_dir()
        config_path = self.root / "acme.yml"
        config_path.write_text(
            "rule_dirs: [rules]\nkibana:\n  url: https://acme.example\n  space: acme\nignore_ssl_errors: true\n",
            encoding="utf-8",
        )
        factory, load_rules = self.run_command("--config", str(config_path), local_rules=[SimpleNamespace(id="one")])
        self.assertEqual(load_rules.call_args.args, ((rules_dir,),))
        self.assertEqual(load_rules.call_args.kwargs["cache_dir"], self.root / ".cache/rules")
        connection = factory.call_args.args[0]
        self.assertEqual((connection.api_key, connection.kibana_url, connection.kibana_space, connection.verify_tls),
                         ("test-key", "https://acme.example", "acme", False))
        self.assertNotIn("rule_dirs", yaml.safe_load(self.output.read_text()))

    def test_keep_missing_requires_local_sources(self):
        with self.assertRaisesRegex(ToolError, "--keep-missing requires local rule directories"):
            self.run_command("--keep-missing")
        self.assertFalse(self.output.exists())


    def test_existing_output_requires_overwrite_and_can_be_refreshed_in_place(self):
        self.output.parent.mkdir()
        original = {"rules": {"one": {"severity": "low", "enabled": False}}}
        self.output.write_text(yaml.safe_dump(original))
        with self.assertRaisesRegex(ToolError, "or --overwrite to build a new one"):
            self.run_command()
        self.assertEqual(yaml.safe_load(self.output.read_text()), original)
        self.run_command("--base", str(self.output), "--overwrite")
        data = yaml.safe_load(self.output.read_text())
        self.assertEqual(data["rules"]["one"], {"severity": "low", "enabled": True})
        self.assertEqual(data["rules"]["two"], {"enabled": False})

    def test_empty_or_malformed_response_does_not_replace_profile(self):
        self.output.parent.mkdir()
        original = b"# retain this profile\nrules: {}\n"
        self.output.write_bytes(original)
        for rules in ([], [{"rule_id": "one", "enabled": None}], self.remote_rules * 2):
            with self.subTest(rules=rules), self.assertRaises(ToolError):
                self.run_command("--overwrite", rules=rules)
            self.assertEqual(self.output.read_bytes(), original)
            self.assertEqual(list(self.output.parent.iterdir()), [self.output])

    def test_failure_on_later_page_does_not_publish_partial_profile(self):
        self.session.request.side_effect = [
            Mock(status_code=200, json=lambda: {"data": self.remote_rules[:1], "total": 2}),
            requests.ConnectionError("second page unavailable"),
        ]
        with (
            patch.dict(os.environ, self.environment, clear=True),
            patch.object(build_profile, "kibana_client", return_value=self.kibana),
            contextlib.redirect_stdout(self.stdout),
            self.assertRaisesRegex(ToolError, "could not connect to Kibana"),
        ):
            build_profile.main(["--output", str(self.output)])
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
