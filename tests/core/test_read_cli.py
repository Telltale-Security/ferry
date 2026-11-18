"""Read-only commands use HTTP without fetching an Elastic library checkout."""

import contextlib
import copy
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detection_tooling import cli
from detection_tooling.build import build_profile_from_kibana, build_profile_from_states
from detection_tooling.commands import build_profile, validate
from detection_tooling.connection import ElasticConnection, PermissionDenied
from detection_tooling.profiles import load_profile


class Response:
    def __init__(self, body, status=200):
        self.body, self.status_code = body, status
        self.headers = {"Content-Type": "application/json"}

    def json(self):
        return copy.deepcopy(self.body)

    def close(self):
        pass


class ReadCliTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = self.root / "config.yml"
        self.config.write_text(
            "kibana:\n  url: https://kb.example\n  space: engineering\n"
            "elasticsearch:\n  url: https://es.example\n"
            "upstream:\n  elastic:\n    version: '9.5'\n"
            "telemetry:\n  workers: 1\n"
        )
        self.rules = [
            {"rule_id": "one", "name": "One", "enabled": True, "tags": ["OS: Linux"],
             "index": ["logs-*"], "required_fields": [{"name": "event.action", "type": "keyword"}]},
            {"rule_id": "two", "name": "Two", "enabled": False, "tags": ["OS: Windows"]},
        ]
        self.calls = []
        for name in ("ensure_checkout", "check_requirements", "use_elastic_library"):
            patcher = patch.object(cli, name, side_effect=AssertionError(f"read-only command called {name}"))
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.dict(os.environ, {"ELASTIC_API_KEY": "test-read-key"}, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch("requests.request", side_effect=self.http)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch("requests.Session.request", side_effect=self.http)
        self.request = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch("socket.create_connection", side_effect=AssertionError("unexpected network access"))
        patcher.start()
        self.addCleanup(patcher.stop)

    def http(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        self.assertEqual(kwargs["headers"]["Authorization"], "ApiKey test-read-key")
        if url == "https://kb.example/s/engineering/api/detection_engine/rules/_find":
            rules = self.rules
            if kwargs["params"].get("filter"):
                rules = [rule for rule in rules if rule["enabled"]]
            return Response({"data": rules, "total": len(rules), "page": 1})
        if url == "https://es.example/logs-*/_field_caps":
            return Response({"fields": {"event.action": {"keyword": {}}}})
        if url == "https://es.example/_msearch":
            return Response({"responses": [{"timed_out": False,
                                             "_shards": {"total": 1, "successful": 1},
                                             "aggregations": {"required_fields": {"buckets": {
                                                 "field_0": {"doc_count": 4},
                                             }}}}]})
        self.fail(f"unexpected HTTP operation: {method} {url}")

    def run_command(self, command, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = command.main(["--workspace", str(self.root), *args])
        self.assertFalse((self.root / "external").exists())
        self.assertFalse((self.root / "upstream.lock").exists())
        return code, output.getvalue()

    def test_build_profile_without_local_rules_matches_the_pure_builder(self):
        output = self.root / "captured.yml"
        with patch.object(build_profile, "load_rules", side_effect=AssertionError("local rules loaded")):
            code, text = self.run_command(build_profile, "--output", str(output), "--name", "Captured")
        self.assertEqual(code, 0)
        self.assertIn("Captured 2 Kibana rule(s): 1 enabled, 1 disabled", text)
        snapshot = {rule["rule_id"]: rule for rule in self.rules}
        expected = build_profile_from_states({rule_id: rule["enabled"] for rule_id, rule in snapshot.items()},
                                             catalog=snapshot, name="Captured")
        self.assertEqual(load_profile(output).data, expected.data)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][0], "GET")

    def test_remote_telemetry_ignores_local_rule_dirs_and_profile_and_saves_inside_workspace(self):
        with self.config.open("a") as stream:
            stream.write("rule_dirs: [missing-rules]\nprofile: missing-profile.yml\n")
        output = io.StringIO()
        with patch.object(validate, "load_rules", side_effect=AssertionError("local rules loaded")), \
                contextlib.redirect_stdout(output):
            code = validate.main(["telemetry", "--from-kibana", "--workspace", str(self.root)])
        self.assertEqual(code, 0)
        self.assertIn("Checking 1 enabled Kibana rule(s); the profile is not used", output.getvalue())
        self.assertIn("YES", output.getvalue())
        self.assertEqual(len(list((self.root / "reports/telemetry").glob("*.txt"))), 1)
        self.assertFalse((self.root / "external").exists())
        self.assertFalse((self.root / "upstream.lock").exists())
        self.assertEqual(len(self.calls), 3)

    def test_remote_profile_library_wrapper_is_quiet_and_preserves_inputs(self):
        original = copy.deepcopy(self.rules)
        output, errors = io.StringIO(), io.StringIO()
        connection = ElasticConnection(kibana_url="https://kb.example", kibana_space="engineering", api_key="test-read-key")
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            result = build_profile_from_kibana(connection, name="Library")
        self.assertEqual(result.captured_count, 2)
        self.assertEqual(self.rules, original)
        self.assertEqual((output.getvalue(), errors.getvalue()), ("", ""))
        self.assertEqual(set(self.root.iterdir()), {self.config})

    def test_permission_failure_names_the_space_and_leaves_no_profile_file(self):
        output = self.root / "denied.yml"
        self.request.side_effect = None
        self.request.return_value = Response({"message": "test-read-key"}, status=403)
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(PermissionDenied) as raised:
            build_profile.main(["--workspace", str(self.root), "--output", str(output)])
        self.assertIn("Security rules read access in space 'engineering'", str(raised.exception))
        self.assertNotIn("test-read-key", str(raised.exception))
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
