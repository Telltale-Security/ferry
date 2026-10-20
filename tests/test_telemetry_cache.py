import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detection_tooling import telemetry_cache
from detection_tooling.telemetry import TelemetryStats, validate_telemetry
from detection_tooling.telemetry_cache import MappingCache
from tests import test_telemetry
from tests.test_telemetry import FakeElasticsearch


class MappingCacheTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        patcher = patch.object(telemetry_cache, "CACHE_DIR", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def cache(self, **kwargs):
        options = {"endpoint": "https://es.example", "cloud_id": None, "api_key": "secret-key", "ttl": 300}
        return MappingCache(**(options | kwargs))

    def test_persists_mappings_but_always_searches_live_documents(self):
        rule = test_telemetry.TelemetryValidationTests.rule()
        client = FakeElasticsearch()
        first, second = TelemetryStats(), TelemetryStats()
        validate_telemetry([rule], client, mapping_cache=self.cache(), stats=first)
        client.document_counts["event.action"] = 0
        checks = validate_telemetry([rule], client, mapping_cache=self.cache(), stats=second)
        self.assertEqual((first.mapping_requests, second.mapping_requests, second.mapping_cache_hits), (1, 0, 1))
        self.assertEqual((first.search_requests, second.search_requests), (1, 1))
        self.assertEqual(checks[0].fields[0].status, "not_observed")
        [path] = self.root.glob("*.json")
        self.assertNotIn("secret-key", path.read_text())
        self.assertNotIn("es.example", path.read_text())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_isolates_endpoint_cloud_id_credentials_scope_and_fields(self):
        cache = self.cache()
        cache.put(("logs-*",), {"event.action": ("keyword",)})
        cache.save()
        self.assertEqual(self.cache().get(("logs-*",), ["event.action"]), {"event.action": ("keyword",)})
        for options in (
            {"endpoint": "https://other-es.example"}, {"cloud_id": "other:cloud"}, {"api_key": "different-key"},
        ):
            with self.subTest(options=options):
                self.assertIsNone(self.cache(**options).get(("logs-*",), ["event.action"]))
        self.assertIsNone(self.cache().get(("other-*",), ["event.action"]))
        self.assertIsNone(self.cache().get(("logs-*",), ["event.action", "host.name"]))

    def test_expiry_clock_rollback_refresh_and_disabled_cache(self):
        with patch.object(telemetry_cache.time, "time", return_value=1000):
            cache = self.cache()
            cache.put(("logs-*",), {"event.action": ("keyword",)})
            cache.save()
        for instant, hit in ((999, False), (1299, True), (1300, False), (1400, False)):
            with self.subTest(instant=instant), patch.object(telemetry_cache.time, "time", return_value=instant):
                self.assertEqual(self.cache().get(("logs-*",), ["event.action"]) is not None, hit)
        with patch.object(telemetry_cache.time, "time", return_value=1001):
            self.assertIsNone(self.cache(refresh=True).get(("logs-*",), ["event.action"]))
            self.assertIsNone(self.cache(ttl=0).get(("logs-*",), ["event.action"]))

    def test_refresh_updates_mappings_and_errors_invalidate_older_success(self):
        client = FakeElasticsearch()
        rule = test_telemetry.TelemetryValidationTests.rule()
        validate_telemetry([rule], client, mapping_cache=self.cache())
        client.field_caps_response = {"fields": {}}
        checks = validate_telemetry([rule], client, mapping_cache=self.cache(refresh=True))
        self.assertEqual(checks[0].fields[0].status, "missing")
        self.assertEqual(self.cache().get(("logs-*",), ["event.action"]), {"event.action": ()})
        with patch.object(client, "field_caps", side_effect=RuntimeError("denied")):
            checks = validate_telemetry([rule], client, mapping_cache=self.cache(refresh=True))
        self.assertEqual(checks[0].status, "unknown")
        self.assertIsNone(self.cache().get(("logs-*",), ["event.action"]))

    def test_disabled_cache_writes_nothing(self):
        cache = self.cache(ttl=0)
        validate_telemetry([test_telemetry.TelemetryValidationTests.rule()], FakeElasticsearch(), mapping_cache=cache)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_corrupt_cache_is_ignored_and_unwritable_cache_does_not_fail_validation(self):
        cache = self.cache()
        for content in ("broken json", "[]", '{"format": 1, "entries": []}'):
            cache.path.write_text(content)
            self.assertIsNone(self.cache().get(("logs-*",), ["event.action"]))
        cache = self.cache()
        cache.put(("logs-*",), {"event.action": ("keyword",)})
        cache.save()
        data = json.loads(cache.path.read_text())
        next(iter(data["entries"].values()))["types"] = {"event.action": 42}
        cache.path.write_text(json.dumps(data))
        self.assertIsNone(self.cache().get(("logs-*",), ["event.action"]))
        with patch.object(telemetry_cache.os, "replace", side_effect=OSError("read only")):
            output = io.StringIO()
            with contextlib.redirect_stderr(output):
                checks = validate_telemetry([test_telemetry.TelemetryValidationTests.rule()], FakeElasticsearch(), mapping_cache=self.cache(refresh=True))
        self.assertEqual(checks[0].status, "available")
        self.assertIn("WARNING: could not update", output.getvalue())
        self.assertEqual(list(self.root.glob(".mappings-*")), [])


if __name__ == "__main__":
    unittest.main()
