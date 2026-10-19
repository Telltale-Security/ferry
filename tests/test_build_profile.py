import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import requests
import yaml
from kibana import Kibana, RuleResource

import main as cli


class KibanaRuleStateTests(unittest.TestCase):
    def test_reads_every_page_and_uses_rule_id_for_custom_and_prebuilt_rules(self):
        rules = [
            {
                "id": f"saved-object-{index}",
                "rule_id": f"rule-{index:03}",
                "enabled": index % 2 == 0,
                "immutable": index % 3 == 0,
                "tags": ["OS: Windows"],
            }
            for index in range(201)
        ]
        kibana = Kibana(kibana_url="https://kibana.example", api_key="test-key")

        def get_page(uri, *, params, error):
            self.assertEqual(uri, "/api/detection_engine/rules/_find")
            self.assertNotIn("filter", params)
            start = (params["page"] - 1) * params["per_page"]
            return {
                "page": params["page"],
                "perPage": params["per_page"],
                "total": len(rules),
                "data": rules[start:start + params["per_page"]],
            }

        with patch.object(kibana, "get", side_effect=get_page) as get:
            snapshot = cli._load_kibana_rule_snapshot(kibana)

        self.assertEqual(
            {rule_id: rule["enabled"] for rule_id, rule in snapshot.items()},
            {rule["rule_id"]: rule["enabled"] for rule in rules},
        )
        self.assertEqual(snapshot["rule-000"]["tags"], ["OS: Windows"])
        self.assertEqual([call.kwargs["params"]["page"] for call in get.call_args_list], [1, 2, 3])

    def test_rejects_empty_duplicate_or_malformed_snapshots(self):
        cases = [
            ([], "no detection rules"),
            ([{"id": "saved-id", "enabled": True}], "valid rule_id"),
            ([{"rule_id": "  ", "enabled": True}], "valid rule_id"),
            ([{"rule_id": "one"}], "boolean enabled"),
            ([{"rule_id": "one", "enabled": "false"}], "boolean enabled"),
            ([{"rule_id": "one", "enabled": 1}], "boolean enabled"),
            ([{"rule_id": "one", "enabled": True}] * 2, "duplicate rule_id"),
        ]
        kibana = Kibana(kibana_url="https://kibana.example", api_key="test-key")
        for rules, message in cases:
            with self.subTest(rules=rules), patch.object(RuleResource, "find", return_value=iter(rules)):
                with self.assertRaisesRegex(ValueError, message):
                    cli._load_kibana_rule_snapshot(kibana)

    def test_rejects_response_that_stops_before_the_advertised_total(self):
        kibana = Kibana(kibana_url="https://kibana.example", api_key="test-key")
        with patch.object(kibana, "get", return_value={
            "page": 1, "perPage": 100, "total": 2,
            "data": [{"rule_id": "one", "enabled": True}],
        }):
            with self.assertRaisesRegex(ValueError, "expected 2 rules, received 1"):
                cli._load_kibana_rule_snapshot(kibana)


class ProfileWriterTests(unittest.TestCase):
    def test_rule_overrides_are_annotated_with_rule_names(self):
        data = {
            "defaults": {"enabled": False},
            "match": [{"where": {"tags_contain_all": ["OS: Windows"]}, "set": {"enabled": True}}],
            "rules": {
                "9a1a2dae-0b5f-4c3d-8305-a268d404c306": {"enabled": True},
                "unnamed": {"enabled": False},
            },
        }

        text = cli._dump_profile(data, {"9a1a2dae-0b5f-4c3d-8305-a268d404c306": "Endpoint Security"})

        self.assertIn("  9a1a2dae-0b5f-4c3d-8305-a268d404c306:  # Endpoint Security\n    enabled: true\n", text)
        self.assertIn("  unnamed:\n    enabled: false\n", text)
        self.assertTrue(text.startswith(yaml.safe_dump(
            {"defaults": data["defaults"], "match": data["match"]}, sort_keys=False,
        )))
        self.assertEqual(yaml.safe_load(text), data)

    def test_annotations_survive_awkward_ids_names_and_values(self):
        long_id = "x" * 200
        data = {"rules": {
            "123": {"enabled": True},
            "yes": {"tags": ["a: b", "#c"], "enabled": False},
            "a: b": {"query": "first line\n  second line\n", "enabled": True},
            long_id: {"enabled": False},
            "empty": {},
        }}
        names = {
            "123": "Name with # hash", "yes": "Multi\nline   name", "a: b": "Colon: name",
            long_id: "Long identifier", "empty": "Empty overrides",
        }

        text = cli._dump_profile(data, names)

        self.assertEqual(yaml.safe_load(text), data)
        self.assertIn("# Multi line name\n", text)
        self.assertIn("  # Long identifier\n  ? ", text)
        self.assertEqual(text.count("#"), len(names) + 2)  # Two hashes come from data.

    def test_profiles_without_names_are_unchanged(self):
        data = {"rules": {"one": {"enabled": True}}}

        self.assertEqual(cli._dump_profile(data, {}), yaml.safe_dump(data, sort_keys=False))


class BuildProfileCommandTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / "profiles" / "customer.yml"
        self.kibana = Kibana(kibana_url="https://kibana.example", api_key="test-key")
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
        self.stderr = io.StringIO()

    def run_command(self, *arguments, rules=None, local_rules=()):
        response_rules = self.remote_rules if rules is None else rules
        for rule in local_rules:
            if not hasattr(rule, "name"):
                rule.name = None
            if not hasattr(rule, "contents"):
                rule.contents = SimpleNamespace(to_api_format=lambda rule_id=rule.id: {
                    "rule_id": rule_id, "enabled": True, "tags": [],
                })
        with (
            patch.dict(os.environ, self.environment, clear=True),
            patch.object(sys, "argv", ["main.py", "build-profile", "--output", str(self.output), *arguments]),
            patch.object(cli.dotenv, "load_dotenv"),
            patch("detection_rules.misc.get_kibana_client", return_value=self.kibana) as client_factory,
            patch.object(RuleResource, "find", return_value=iter(response_rules)),
            patch.object(cli, "_load_rules", return_value=list(local_rules)) as load_rules,
            contextlib.redirect_stdout(self.stdout),
            contextlib.redirect_stderr(self.stderr),
        ):
            cli.main()
        return client_factory, load_rules

    def test_captures_both_states_without_local_sources(self):
        factory, load_rules = self.run_command()
        profile = cli._load_profile(str(self.output))

        self.assertEqual(profile.data, {"rules": {"one": {"enabled": True}, "two": {"enabled": False}}})
        factory.assert_called_once_with(
            api_key="test-key", kibana_url="https://kibana.example", space="customer", ignore_ssl_errors=False,
        )
        load_rules.assert_not_called()
        self.assertIn("1 enabled, 1 disabled", self.stdout.getvalue())
        self.assertIn("No local sources configured", self.stdout.getvalue())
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
        cli._apply_profile(effective, data)
        self.assertEqual([rule["enabled"] for rule in effective], [rule["enabled"] for rule in remote_rules])
        self.assertIn("2 category match(es), 0 individual override(s)", self.stdout.getvalue())
        self.assertIn("disable  Noisy", self.stdout.getvalue())
        self.assertEqual(list(data), ["match", "rules"])

    def test_individual_overrides_name_their_rules(self):
        rules_dir = self.root / "rules"
        rules_dir.mkdir()
        remote_rules = [
            {"rule_id": "one", "name": "Remote One", "enabled": True},
            {"rule_id": "two", "name": "Remote Two", "enabled": False},
        ]
        local_rules = [SimpleNamespace(id="one", name="Local One")]

        self.run_command("--rules-dir", str(rules_dir), "--no-group", rules=remote_rules, local_rules=local_rules)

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

        self.run_command(rules=remote_rules)

        data = yaml.safe_load(self.output.read_text())
        self.assertEqual(data, {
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
        with patch("profile_grouping.group_rule_states", return_value=(None, invalid_matches, {})):
            with self.assertRaises(SystemExit):
                self.run_command("--overwrite", rules=remote_rules)
        self.assertEqual(self.output.read_bytes(), original)
        self.assertIn("Grouping changed effective rule", self.stderr.getvalue())

    def test_grouping_uses_local_tags_and_preserves_local_only_rules(self):
        rules_dir = self.root / "rules"
        rules_dir.mkdir()
        remote_rules = [
            {"rule_id": f"win-{index}", "enabled": False, "tags": ["Remote tag"]}
            for index in range(20)
        ]
        local_api = [
            {"rule_id": rule["rule_id"], "enabled": True, "tags": ["OS: Windows"]}
            for rule in remote_rules
        ] + [{"rule_id": "local-only", "enabled": True, "tags": ["OS: Windows"]}]
        local_rules = [
            SimpleNamespace(id=rule["rule_id"], contents=SimpleNamespace(to_api_format=lambda value=rule: dict(value)))
            for rule in local_api
        ]

        self.run_command("--rules-dir", str(rules_dir), rules=remote_rules, local_rules=local_rules)

        data = yaml.safe_load(self.output.read_text())
        self.assertEqual(data["match"], [
            {"where": {"tags_contain_all": ["OS: Windows"]}, "set": {"enabled": False}},
        ])
        self.assertEqual(data["rules"], {"local-only": {"enabled": True}})
        cli._apply_profile(local_api, data)
        self.assertTrue(local_api[-1]["enabled"])
        self.assertTrue(all(rule["enabled"] is False for rule in local_api[:-1]))

    def test_base_profile_round_trip_preserves_tuning_and_rebases_paths(self):
        first = self.root / "repos" / "first"
        second = self.root / "repos" / "second"
        first.mkdir(parents=True)
        second.mkdir(parents=True)
        base_path = self.root / "base.yml"
        base_data = {
            "rule_dirs": ["repos/first", "repos/second"],
            "pull_directory": "repos/first/pulled",
            "telemetry": {"lookback": "7d", "fallback_index_patterns": ["logs-*"]},
            "match": [{"where": {"tags_contain_all": []}, "set": {"enabled": False}}],
            "rules": {
                "one": {"enabled": False, "severity": "low"},
                "two": {"enabled": True, "risk_score": 21},
                "local-only": {"enabled": True, "tags_append": ["Reviewed"]},
            },
        }
        base_path.write_text(yaml.safe_dump(base_data), encoding="utf-8")
        self.environment["PROFILE"] = str(base_path)

        self.run_command(local_rules=[SimpleNamespace(id=rule_id) for rule_id in ("one", "two", "local-only")])
        profile = cli._load_profile(str(self.output))
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(cli._resolve_dirs(SimpleNamespace(rule_dirs=None), profile), [first, second])
        self.assertEqual(
            cli._resolve_pull_directory(SimpleNamespace(directory=None), profile, [first, second]),
            first / "pulled",
        )
        self.assertEqual(profile.data["match"], base_data["match"])
        self.assertEqual(profile.data["telemetry"], base_data["telemetry"])
        self.assertEqual(profile.data["rules"]["local-only"], base_data["rules"]["local-only"])
        rules = [{"rule_id": rule_id, "enabled": True} for rule_id in ("one", "two", "local-only")]
        cli._apply_profile(rules, profile.data)
        self.assertEqual([rule["enabled"] for rule in rules], [True, False, True])
        self.assertEqual(rules[0]["severity"], "low")
        self.assertEqual(rules[1]["risk_score"], 21)
        self.assertEqual(yaml.safe_load(base_path.read_text()), base_data)
        self.assertIn("1 absent from Kibana; left unchanged", self.stdout.getvalue())

    def test_builds_usable_profile_with_real_rule_loading_and_http_client(self):
        sources = [
            cli.ELASTIC_RULES_ROOT / "rules/windows/discovery_enumerating_domain_trusts_via_nltest.toml",
            cli.ELASTIC_RULES_ROOT / "rules/windows/persistence_powershell_profiles.toml",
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
            patch.object(sys, "argv", ["main.py", "build-profile", "--output", str(self.output), *arguments]),
            patch.object(cli.dotenv, "load_dotenv"),
            patch("requests.Session.request", return_value=response) as request,
            contextlib.redirect_stdout(self.stdout),
            contextlib.redirect_stderr(self.stderr),
        ):
            cli.main()

        request.assert_called_once()
        self.assertEqual(request.call_args.args, (
            "GET", "https://kibana.example/s/customer/api/detection_engine/rules/_find",
        ))
        profile = cli._load_profile(str(self.output))
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(cli._resolve_dirs(SimpleNamespace(rule_dirs=None), profile), rule_dirs)
        cli._apply_profile(rule_data, profile.data)
        self.assertEqual([rule["enabled"] for rule in rule_data], [True, False])
        for source, directory in zip(sources, rule_dirs, strict=True):
            self.assertEqual((directory / source.name).read_bytes(), source.read_bytes())
        self.assertIn("Matched 2 rule(s) to local sources", self.stdout.getvalue())

    def test_disable_missing_and_cli_sources_override_environment(self):
        first = self.root / "first"
        second = self.root / "second"
        first.mkdir()
        second.mkdir()
        self.environment["RULE_DIRS"] = str(self.root / "unused")
        factory, _ = self.run_command(
            "--rules-dir", str(first), "--rules-dir", str(second), "--disable-missing",
            "--space", "selected", "--kibana-url", "https://selected.example",
            "--api-key", "selected-key", "--ignore-ssl-errors",
            local_rules=[SimpleNamespace(id="one"), SimpleNamespace(id="local-only")],
        )
        factory.assert_called_once_with(
            api_key="selected-key", kibana_url="https://selected.example",
            space="selected", ignore_ssl_errors=True,
        )
        data = yaml.safe_load(self.output.read_text())
        local_api = [{"rule_id": rule_id, "enabled": True, "tags": []} for rule_id in ("one", "local-only")]
        cli._apply_profile(local_api, data)
        self.assertEqual([rule["enabled"] for rule in local_api], [True, False])
        self.assertEqual(data["rule_dirs"], ["../first", "../second"])
        self.assertIn("1 Kibana rule(s) are absent from local sources", self.stdout.getvalue())
        self.assertIn("disabled in the profile", self.stdout.getvalue())

    def test_environment_rule_sources_are_saved(self):
        rules_dir = self.root / "rules"
        rules_dir.mkdir()
        self.environment["RULE_DIRS"] = str(rules_dir)
        _, load_rules = self.run_command(local_rules=[SimpleNamespace(id="one")])
        self.assertEqual(yaml.safe_load(self.output.read_text())["rule_dirs"], ["../rules"])
        load_rules.assert_called_once_with([rules_dir])

    def test_disable_missing_requires_local_sources(self):
        with self.assertRaises(SystemExit) as exc:
            self.run_command("--disable-missing")
        self.assertEqual(exc.exception.code, 1)
        self.assertFalse(self.output.exists())
        self.assertIn("requires local rule directories", self.stderr.getvalue())

    def test_existing_output_requires_overwrite_and_can_be_refreshed_in_place(self):
        self.output.parent.mkdir()
        original = {"rules": {"one": {"severity": "low", "enabled": False}}}
        self.output.write_text(yaml.safe_dump(original))
        with self.assertRaises(SystemExit):
            self.run_command()
        self.assertEqual(yaml.safe_load(self.output.read_text()), original)
        self.run_command("--profile", str(self.output), "--overwrite")
        data = yaml.safe_load(self.output.read_text())
        self.assertEqual(data["rules"]["one"], {"severity": "low", "enabled": True})
        self.assertEqual(data["rules"]["two"], {"enabled": False})

    def test_empty_or_malformed_response_does_not_replace_profile(self):
        self.output.parent.mkdir()
        original = b"# retain this profile\nrules: {}\n"
        self.output.write_bytes(original)
        for rules in ([], [{"rule_id": "one", "enabled": None}], self.remote_rules * 2):
            with self.subTest(rules=rules), self.assertRaises(SystemExit):
                self.run_command("--overwrite", rules=rules)
            self.assertEqual(self.output.read_bytes(), original)
            self.assertEqual(list(self.output.parent.iterdir()), [self.output])

    def test_failure_on_later_page_does_not_publish_partial_profile(self):
        def partial_response(*_args, **_kwargs):
            yield self.remote_rules[0]
            raise RuntimeError("second page unavailable")

        with (
            patch.dict(os.environ, self.environment, clear=True),
            patch("detection_rules.misc.get_kibana_client", return_value=self.kibana),
            patch.object(RuleResource, "find", side_effect=partial_response),
            contextlib.redirect_stdout(self.stdout),
            contextlib.redirect_stderr(self.stderr),
        ):
            args = SimpleNamespace(
                output=str(self.output), profile=None, rule_dirs=None,
                kibana_url=None, api_key=None, space=None,
                ignore_ssl_errors=False, overwrite=False, disable_missing=False,
            )
            with self.assertRaises(SystemExit):
                cli.cmd_build_profile(args)
        self.assertFalse(self.output.exists())
        self.assertIn("second page unavailable", self.stderr.getvalue())


class ProfileWriteTests(unittest.TestCase):
    def test_failed_atomic_replace_preserves_destination_and_removes_temporary_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "profile.yml"
            path.write_text("original")
            with patch.object(cli.os, "replace", side_effect=OSError("disk error")):
                with self.assertRaises(OSError):
                    cli._write_profile(path, {"rules": {}}, overwrite=True)
            self.assertEqual(path.read_text(), "original")
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_output_created_during_fetch_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "profile.yml"
            path.write_text("created concurrently")
            with self.assertRaises(FileExistsError):
                cli._write_profile(path, {"rules": {}}, overwrite=False)
            self.assertEqual(path.read_text(), "created concurrently")
            self.assertEqual(list(path.parent.iterdir()), [path])


if __name__ == "__main__":
    unittest.main()
