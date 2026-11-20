import contextlib
import copy
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sync
from tests.elastic import isolate_cli
from detection_tooling import ToolError, config as config_module, rules as rules_module
from tests.elastic import ELASTIC_CHECKOUT
from detection_tooling.rules import LocalRule, parse_rule_files


class PullStackMetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = [
            ELASTIC_CHECKOUT / "rules/windows/execution_lure_themed_internet_delivered_rmm_executable.toml",
            ELASTIC_CHECKOUT / "rules/windows/command_and_control_rmm_software_execution_from_commonly_abused_web_service.toml",
        ]
        cls.parsed = parse_rule_files([str(path) for path in cls.sources])
        for path, kind, value in cls.parsed:
            if kind != "rule":
                raise AssertionError(f"could not load regression fixture {path}: {value}")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        isolate_cli(self, self.root)
        self.rules_dir = self.root / "rules"
        self.rules_dir.mkdir()
        self.local = {}
        self.exported = []
        for source, (_path, _kind, (rule_id, name, payload)) in zip(self.sources, self.parsed, strict=True):
            path = self.rules_dir / source.name
            shutil.copyfile(source, path)
            self.local[rule_id] = LocalRule(rule_id, name, path, copy.deepcopy(payload))
            self.exported.append(copy.deepcopy(payload))
        for module, name, value in (
            (config_module, "DEFAULT_CONFIG", self.root / "absent.yml"),
            (rules_module, "CACHE_DIR", self.root / "cache"),
        ):
            patcher = patch.object(module, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        environment = patch.dict(os.environ, {"KIBANA_URL": "https://kibana.example"}, clear=True)
        environment.start()
        self.addCleanup(environment.stop)

    def run_pull(self):
        output = io.StringIO()
        with (
            patch.object(sync, "kibana_client", return_value=object()),
            patch.object(sync, "export_custom_rules", return_value=copy.deepcopy(self.exported)),
            patch.object(sync, "fetch_rules", return_value={}),
            contextlib.redirect_stdout(output),
        ):
            code = sync.main(["pull", "--rules-dir", str(self.rules_dir), "--yes", "--no-exceptions"])
        return code, output.getvalue()

    def test_both_rmm_rules_validate_with_their_local_minimum_stack(self):
        original = copy.deepcopy(self.exported)
        converted, warnings, skipped = sync.convert_exported_rules(self.exported, local_rules=self.local)

        self.assertEqual(warnings, {})
        self.assertEqual(skipped, [])
        self.assertEqual(len(converted), 2)
        self.assertEqual(self.exported, original)
        for rule, exported in zip(converted, self.exported, strict=True):
            self.assertEqual(rule.contents.metadata.min_stack_version, "9.5.0")
            self.assertTrue(rule.contents.metadata.min_stack_comments)
            self.assertIsNot(rule.contents.metadata.query_schema_validation, False)
            self.assertEqual(rule.contents.to_api_format()["query"], exported["query"])

    def test_new_rules_keep_the_normal_validation_targets_and_warning_fallback(self):
        existing_id = self.exported[0]["rule_id"]
        new_id = self.exported[1]["rule_id"]
        converted, warnings, skipped = sync.convert_exported_rules(
            self.exported, local_rules={existing_id: self.local[existing_id]},
        )

        self.assertEqual(skipped, [])
        self.assertEqual(set(warnings), {new_id})
        self.assertIn("Query-schema validation was bypassed", warnings[new_id])
        self.assertEqual(converted[0].contents.metadata.min_stack_version, "9.5.0")
        self.assertIsNot(converted[0].contents.metadata.query_schema_validation, False)
        self.assertIsNone(converted[1].contents.metadata.min_stack_version)
        self.assertIs(converted[1].contents.metadata.query_schema_validation, False)

    def test_local_validation_bypass_is_not_inherited(self):
        for rule in self.local.values():
            text = rule.path.read_text(encoding="utf-8")
            rule.path.write_text(text.replace("[metadata]\n", "[metadata]\nquery_schema_validation = false\n", 1))
        converted, warnings, skipped = sync.convert_exported_rules(self.exported, local_rules=self.local)

        self.assertEqual(warnings, {})
        self.assertEqual(skipped, [])
        self.assertTrue(all(rule.contents.metadata.query_schema_validation is not False for rule in converted))

    def test_invalid_remote_query_is_still_rejected(self):
        invalid_id = self.exported[0]["rule_id"]
        self.exported[0]["query"] = "FROM\n("
        converted, _warnings, skipped = sync.convert_exported_rules(self.exported, local_rules=self.local)

        self.assertEqual([rule.id for rule in converted], [self.exported[1]["rule_id"]])
        self.assertEqual(len(skipped), 1)
        self.assertIn(invalid_id, skipped[0])
        self.assertIn("could not be converted", skipped[0])

    def test_pull_is_warning_free_with_cold_and_warm_rule_caches(self):
        original = {rule.path: rule.path.read_bytes() for rule in self.local.values()}
        for expected_load in ("2 parsed", "2 from cache"):
            with self.subTest(expected_load=expected_load):
                code, output = self.run_pull()
                self.assertEqual(code, 0)
                self.assertIn(expected_load, output)
                self.assertIn("Comparison: 0 new, 0 changed, 2 unchanged, 0 local-only", output)
                self.assertNotIn("Warnings:", output)
                self.assertNotIn("validation was bypassed", output)
                self.assertFalse((self.rules_dir / "pulled").exists())
                self.assertEqual({path: path.read_bytes() for path in original}, original)

    def test_remote_content_changes_are_still_reported_and_local_files_are_preserved(self):
        original = {rule.path: rule.path.read_bytes() for rule in self.local.values()}
        query = self.exported[0]["query"]
        self.assertIn('"windows"', query)
        self.exported[0]["query"] = query.replace('"windows"', '"linux"', 1)
        code, output = self.run_pull()

        self.assertEqual(code, 0)
        self.assertIn("Comparison: 0 new, 1 changed, 1 unchanged, 0 local-only", output)
        self.assertIn("(query)", output)
        self.assertNotIn("Warnings:", output)
        self.assertEqual({path: path.read_bytes() for path in original}, original)

    def test_unreadable_local_metadata_does_not_silently_relax_validation(self):
        next(iter(self.local.values())).path.unlink()
        with self.assertRaisesRegex(ToolError, "could not read local rule metadata for pull validation"):
            sync.convert_exported_rules(self.exported, local_rules=self.local)


if __name__ == "__main__":
    unittest.main()
