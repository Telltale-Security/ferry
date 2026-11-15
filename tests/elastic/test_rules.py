import contextlib
import io
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detection_tooling import ToolError, rules
from tests.elastic import ELASTIC_CHECKOUT
from detection_tooling.rules import load_rule_files, load_rules

SOURCES = ELASTIC_CHECKOUT / "rules"
KQL_RULE = SOURCES / "windows/collection_posh_screen_grabber.toml"
EQL_RULE = SOURCES / "linux/command_and_control_elastic_endpoint_shell_execution.toml"
DEPRECATED_RULE = SOURCES / "_deprecated/apm_null_user_agent.toml"


def renamed_text(text: str, rule_id: str, name: str) -> str:
    """Rule file text with another rule_id and name."""
    text = re.sub(r'^rule_id = ".*"$', f'rule_id = "{rule_id}"', text, count=1, flags=re.M)
    return re.sub(r'^name = ".*"$', f'name = "{name}"', text, count=1, flags=re.M)


def renamed(source: Path, rule_id: str, name: str) -> str:
    return renamed_text(source.read_text(encoding="utf-8"), rule_id, name)


class LoaderTestCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.rules_dir = self.root / "rules"
        self.rules_dir.mkdir()
        patcher = patch.object(rules, "CACHE_DIR", self.root / "cache")
        patcher.start()
        self.addCleanup(patcher.stop)

    def add(self, source: Path, name: str | None = None, text: str | None = None) -> Path:
        target = self.rules_dir / (name or source.name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text if text is not None else source.read_text(encoding="utf-8"), encoding="utf-8")
        return target

    def load(self, **options):
        with contextlib.redirect_stdout(io.StringIO()):
            return load_rule_files([self.rules_dir], cache_dir=self.root / "cache", progress=print, **options)


class CacheTests(LoaderTestCase):
    def test_second_load_comes_from_the_cache_with_identical_rules(self):
        self.add(KQL_RULE)
        self.add(EQL_RULE)
        self.add(DEPRECATED_RULE)

        first = self.load()
        with patch.object(rules, "parse_rule_files", side_effect=AssertionError("parsed again")):
            second = self.load()

        self.assertEqual((first.parsed, first.cached, len(first.rules)), (2, 0, 2))
        self.assertEqual((second.parsed, second.cached), (0, 2))
        self.assertEqual(first.rules, second.rules)
        self.assertEqual([rule.path.name for rule in second.rules], sorted([KQL_RULE.name, EQL_RULE.name]))
        self.assertEqual(len(list((self.root / "cache").glob("*.json"))), 1)

    def test_only_changed_files_are_parsed_again(self):
        self.add(KQL_RULE)
        changed = self.add(EQL_RULE)
        self.load()
        changed.write_text(changed.read_text(encoding="utf-8") + "\n# edited\n", encoding="utf-8")

        with patch.object(rules, "parse_rule_files", wraps=rules.parse_rule_files) as parse:
            result = self.load()

        parse.assert_called_once_with([str(changed)])
        self.assertEqual((result.parsed, result.cached), (1, 1))

    def test_a_library_change_starts_a_fresh_cache(self):
        self.add(KQL_RULE)
        self.load()
        with patch.object(rules, "_library_fingerprint", return_value="f" * 64):
            result = self.load()
        self.assertEqual((result.parsed, result.cached), (1, 0))
        self.assertEqual(len(list((self.root / "cache").glob("*.json"))), 2)

    def test_no_cache_neither_reads_nor_writes_it(self):
        self.add(KQL_RULE)
        self.load()
        result = self.load(use_cache=False)
        self.assertEqual((result.parsed, result.cached), (1, 0))
        shutil.rmtree(self.root / "cache")
        self.load(use_cache=False)
        self.assertFalse((self.root / "cache").exists())

    def test_unusable_cache_never_fails_a_run(self):
        self.add(KQL_RULE)
        cache = self.root / "cache"
        cache.mkdir()
        with patch.object(rules, "_library_fingerprint", return_value="a" * 64):
            (cache / f"{'a' * 32}.json").write_text("{not json", encoding="utf-8")
            self.assertEqual(len(self.load().rules), 1)  # corrupt file: parsed instead

        shutil.rmtree(cache)
        cache.write_text("a file blocks the cache directory", encoding="utf-8")
        stderr = io.StringIO()
        with self.assertLogs("detection_tooling", level="WARNING") as logged:
            self.assertEqual(len(self.load().rules), 1)
        self.assertIn("could not update the rule cache", "\n".join(logged.output))


class FailureTests(LoaderTestCase):
    def test_every_invalid_file_is_reported_and_none_are_cached(self):
        self.add(KQL_RULE)
        source = EQL_RULE.read_text(encoding="utf-8")
        bad_query = re.sub(r"query = '''\n.*?'''", "query = '''\nprocess where and and (\n'''", source, flags=re.S)
        self.add(EQL_RULE, "bad_query.toml", renamed_text(bad_query, "00000000-0000-0000-0000-000000000001", "Bad query"))
        self.add(KQL_RULE, "bad_severity.toml", re.sub(
            r'^severity = ".*"$', 'severity = "urgent"',
            renamed(KQL_RULE, "00000000-0000-0000-0000-000000000002", "Bad severity"), flags=re.M,
        ))

        result = self.load()

        self.assertEqual([rule.path.name for rule in result.rules], [KQL_RULE.name])
        failures = {path.name: message for path, message in result.failures}
        self.assertEqual(set(failures), {"bad_query.toml", "bad_severity.toml"})
        self.assertIn("Invalid syntax", failures["bad_query.toml"])
        # Only the error for the rule's own type is reported.
        self.assertEqual(failures["bad_severity.toml"], "severity: Must be one of: low, medium, high, critical.")
        with patch.object(rules, "parse_rule_files", wraps=rules.parse_rule_files) as parse:
            self.assertEqual(len(self.load().failures), 2)
        self.assertEqual(len(parse.call_args.args[0]), 2)  # failures are checked again

    def test_duplicate_ids_and_names_across_directories_fail_the_later_file(self):
        self.add(KQL_RULE)
        other = self.root / "other"
        other.mkdir()
        (other / "same_id.toml").write_text(renamed(KQL_RULE, "x", "Unique name").replace(
            'rule_id = "x"', f'rule_id = "{self.load().rules[0].id}"'), encoding="utf-8")
        (other / "same_name.toml").write_text(
            renamed(EQL_RULE, "99999999-0000-0000-0000-000000000000", self.load().rules[0].name), encoding="utf-8",
        )

        with contextlib.redirect_stdout(io.StringIO()):
            result = load_rule_files([self.rules_dir, other])

        self.assertEqual(len(result.rules), 1)
        failures = {path.name: message for path, message in result.failures}
        self.assertIn("collides with", failures["same_id.toml"])
        self.assertIn("rule name", failures["same_name.toml"].lower())

    def test_load_rules_raises_with_a_short_list(self):
        for index in range(12):
            self.add(KQL_RULE, f"broken_{index:02}.toml", "this is not toml = = =")
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ToolError) as raised:
            load_rules([self.rules_dir])
        message = str(raised.exception)
        self.assertIn("12 rule file(s) could not be loaded; run validate.py rules", message)
        self.assertIn("broken_09.toml", message)
        self.assertNotIn("broken_10.toml", message)
        self.assertIn("... and 2 more", message)


class ParallelTests(LoaderTestCase):
    def test_worker_processes_give_the_same_rules_as_in_process_parsing(self):
        self.add(KQL_RULE)
        self.add(EQL_RULE)
        self.add(DEPRECATED_RULE)
        self.add(KQL_RULE, "broken.toml", "this is not toml = = =")
        serial = self.load(use_cache=False)

        output = io.StringIO()
        with (
            patch.object(rules, "SERIAL_LIMIT", 0),
            patch.object(rules, "worker_count", return_value=2),
            contextlib.redirect_stdout(output),
        ):
            parallel = load_rule_files([self.rules_dir], use_cache=False, progress=print)

        self.assertIn("Parsing 4 rule files with 2 workers", output.getvalue())
        self.assertEqual(parallel.rules, serial.rules)
        self.assertEqual([path.name for path, _ in parallel.failures], ["broken.toml"])

    def test_worker_count_respects_cpus_memory_and_work(self):
        gib = 1 << 30
        with patch.object(rules.os, "process_cpu_count", return_value=22, create=True), \
                patch.object(rules.os, "cpu_count", return_value=22):
            with patch.object(rules, "_available_memory", return_value=64 * gib):
                self.assertEqual(rules.worker_count(2000), 8)
                self.assertEqual(rules.worker_count(60), 3)  # about 20 files per worker
            with patch.object(rules, "_available_memory", return_value=3 * gib):
                self.assertEqual(rules.worker_count(2000), 3)
            with patch.object(rules, "_available_memory", return_value=None):
                self.assertEqual(rules.worker_count(2000), 8)


class CachedPayloadTests(LoaderTestCase):
    def test_cache_file_holds_plain_json_payloads(self):
        self.add(KQL_RULE)
        [rule] = self.load().rules
        [cache_file] = (self.root / "cache").glob("*.json")
        data = json.loads(cache_file.read_text(encoding="utf-8"))
        self.assertEqual(data["format"], rules.CACHE_FORMAT)
        self.assertIn({"id": rule.id, "name": rule.name, "payload": rule.payload}, data["entries"].values())


if __name__ == "__main__":
    unittest.main()
