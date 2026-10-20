import contextlib
import io
import threading
import unittest
from copy import deepcopy
from unittest.mock import patch

from detection_tooling.telemetry import TelemetryStats, print_disabled_rule_warnings, validate_telemetry


class FakeElasticsearch:
    def __init__(self) -> None:
        self.mapping_requests = []
        self.search_requests = []
        self.field_caps_response = {
            "fields": {
                "event.action": {"keyword": {}},
                "process.pid": {"keyword": {}},
                "user.name": {"keyword": {}},
            }
        }
        self.document_counts = {
            "event.action": 4,
            "process.pid": 8,
            "user.name": 0,
        }

    def field_caps(self, **kwargs):
        self.mapping_requests.append(kwargs)
        return self.field_caps_response

    def msearch(self, **kwargs):
        self.search_requests.append(kwargs)
        return {"responses": [self.search(**body) for body in kwargs["searches"][1::2]]}

    def search(self, **kwargs):
        filters = kwargs["aggs"]["required_fields"]["filters"]["filters"]
        return {
            "timed_out": False,
            "_shards": {"total": 1, "successful": 1, "failed": 0},
            "aggregations": {
                "required_fields": {
                    "buckets": {
                        key: {
                            "doc_count": self.document_counts[query["exists"]["field"]]
                        }
                        for key, query in filters.items()
                    }
                }
            }
        }


class TelemetryValidationTests(unittest.TestCase):
    @staticmethod
    def rule(rule_id="one", patterns=None, expected_type="keyword"):
        return {
            "rule_id": rule_id, "name": rule_id, "index": patterns or ["logs-*"],
            "required_fields": [{"name": "event.action", "type": expected_type}],
        }

    def test_reports_available_missing_mismatched_and_unobserved_fields(self) -> None:
        rules = [
            {
                "rule_id": "rule-one",
                "name": "Rule one",
                "index": ["logs-endpoint.events-*"],
                "required_fields": [
                    {"name": "event.action", "type": "keyword", "ecs": True},
                    {"name": "host.name", "type": "keyword", "ecs": True},
                    {"name": "process.pid", "type": "long", "ecs": True},
                    {"name": "user.name", "type": "keyword", "ecs": True},
                ],
            }
        ]

        result = validate_telemetry(rules, FakeElasticsearch())[0]

        self.assertEqual(result.status, "unavailable")
        self.assertEqual(
            {field.name: field.status for field in result.fields},
            {
                "event.action": "available",
                "host.name": "missing",
                "process.pid": "type_mismatch",
                "user.name": "not_observed",
            },
        )

    def test_empty_required_fields_is_unknown(self) -> None:
        rules = [
            {
                "rule_id": "rule-one",
                "name": "Rule one",
                "index": ["logs-*"],
                "required_fields": [],
            }
        ]

        result = validate_telemetry(rules, FakeElasticsearch())[0]

        self.assertEqual(result.status, "unknown")
        self.assertIn("empty", result.reason)

    def test_fallback_indices_cover_rules_without_index_metadata(self) -> None:
        rules = [
            {
                "rule_id": "rule-one",
                "name": "Rule one",
                "required_fields": [
                    {"name": "event.action", "type": "keyword", "ecs": True}
                ],
            }
        ]

        result = validate_telemetry(
            rules,
            FakeElasticsearch(),
            fallback_index_patterns=["logs-*"],
        )[0]

        self.assertEqual(result.status, "available")
        self.assertEqual(result.index_patterns, ("logs-*",))

    def test_warns_when_profile_disabled_rule_has_available_telemetry(self) -> None:
        rules = [
            {
                "rule_id": "rule-one",
                "name": "Rule one",
                "enabled": False,
                "index": ["logs-*"],
                "required_fields": [
                    {"name": "event.action", "type": "keyword", "ecs": True}
                ],
            }
        ]
        checks = validate_telemetry(rules, FakeElasticsearch())
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            warning_count = print_disabled_rule_warnings(rules, checks)

        self.assertEqual(warning_count, 1)
        self.assertIn("effective profile disables", output.getvalue())
        self.assertIn("Rule one", output.getvalue())

    def test_equivalent_positive_scopes_are_sorted_and_deduplicated(self):
        client = FakeElasticsearch()
        stats = TelemetryStats()
        rules = [
            self.rule("one", ["logs-b*", " logs-a* ", "logs-b*"]),
            self.rule("two", ["logs-a*", "logs-b*"]),
        ]

        checks = validate_telemetry(rules, client, stats=stats)

        self.assertEqual([check.rule_id for check in checks], ["one", "two"])
        self.assertTrue(all(check.status == "available" for check in checks))
        self.assertEqual(stats.scopes, 1)
        self.assertEqual(len(client.mapping_requests), 1)
        self.assertEqual(client.mapping_requests[0]["index"], ["logs-a*", "logs-b*"])

    def test_exclusions_and_date_math_keep_original_order_and_duplicates(self):
        scopes = [
            ["logs-*", "-logs-secret*", "logs-extra*", "logs-*"],
            ["logs-*", "logs-extra*", "-logs-secret*", "logs-*"],
            ["remote:logs-*", "remote:-logs-secret*", "logs-local*"],
            ["logs-*,-logs-secret*", "logs-extra*"],
            ["<logs-{now/d}>", "logs-*", "logs-*"],
        ]
        client = FakeElasticsearch()
        validate_telemetry([self.rule(str(index), scope) for index, scope in enumerate(scopes)], client)
        self.assertCountEqual([request["index"] for request in client.mapping_requests], scopes)
        self.assertEqual([request["index"] for request in client.search_requests[0]["searches"][::2]], scopes)

    def test_mapping_concurrency_is_bounded_and_results_keep_rule_order(self):
        lock = threading.Lock()
        barrier = threading.Barrier(2)

        class ConcurrentClient(FakeElasticsearch):
            active = 0
            peak = 0

            def field_caps(self, **kwargs):
                with lock:
                    self.active += 1
                    self.peak = max(self.active, self.peak)
                barrier.wait(timeout=5)
                try:
                    return super().field_caps(**kwargs)
                finally:
                    with lock:
                        self.active -= 1

        client = ConcurrentClient()
        rules = [self.rule(str(index), [f"logs-{index}*"]) for index in range(6)]
        checks = validate_telemetry(rules, client, workers=2)
        self.assertEqual(client.peak, 2)
        self.assertEqual([check.rule_id for check in checks], [str(index) for index in range(6)])
        self.assertTrue(all(check.status == "available" for check in checks))

    def test_msearch_batches_scopes_and_uses_one_fixed_window(self):
        client = FakeElasticsearch()
        stats = TelemetryStats()
        rules = [self.rule(str(index), [f"logs-{index}*"]) for index in range(5)]
        anchor = "2026-10-19T10:00:00.000+00:00"

        checks = validate_telemetry(
            rules, client, workers=2, msearch_batch_size=2, stats=stats,
            lookback="7d", timestamp_field="event.ingested", observed_at=anchor,
        )

        self.assertEqual([len(request["searches"]) for request in client.search_requests], [4, 4, 2])
        self.assertEqual((stats.mapping_requests, stats.search_requests), (5, 3))
        self.assertTrue(all(check.status == "available" for check in checks))
        for request in client.search_requests:
            self.assertEqual(request["max_concurrent_searches"], 2)
            self.assertEqual(request["max_concurrent_shard_requests"], 1)
            for header, body in zip(request["searches"][::2], request["searches"][1::2], strict=True):
                self.assertFalse(header["allow_partial_search_results"])
                self.assertTrue(header["allow_no_indices"])
                self.assertTrue(header["ignore_unavailable"])
                self.assertEqual(body["query"], {"range": {"event.ingested": {"gte": anchor + "||-7d", "lte": anchor}}})
        self.assertGreaterEqual(stats.mapping_seconds, 0)
        self.assertGreaterEqual(stats.search_seconds, 0)

    def test_different_expected_types_do_not_hide_a_valid_field_observation(self):
        checks = validate_telemetry([self.rule("valid"), self.rule("invalid", expected_type="long")], FakeElasticsearch())
        self.assertEqual([check.status for check in checks], ["available", "unavailable"])
        self.assertEqual(checks[1].fields[0].status, "type_mismatch")

    def test_partial_failed_and_malformed_subsearches_are_unknown_not_missing(self):
        partials = [
            {"error": {"type": "security_exception"}, "status": 403},
            {"timed_out": True},
            {"terminated_early": True},
            {"_shards": {"total": 2, "successful": 1, "failed": 1}},
            {"_shards": {"total": 2, "successful": 1, "failed": 0}},
            {"_clusters": {"total": 2, "successful": 1, "skipped": 1}},
            {"_clusters": {"partial": 1}},
            {"aggregations": {}},
            {"aggregations": {"required_fields": {"buckets": {}}}},
            {"aggregations": {"required_fields": {"buckets": {"field_0": {"doc_count": -1}}}}},
        ]
        rules = [self.rule("bad", ["bad-*"]), self.rule("good", ["good-*"])]
        for partial in partials:
            client = FakeElasticsearch()
            original = client.msearch

            def respond(**kwargs):
                response = original(**kwargs)
                response["responses"][0].update(deepcopy(partial))
                return response

            with self.subTest(partial=partial), patch.object(client, "msearch", side_effect=respond):
                checks = validate_telemetry(rules, client)
                self.assertEqual([check.status for check in checks], ["unknown", "available"])
                self.assertIn("document search failed", checks[0].reason)

    def test_mapping_and_batch_request_errors_affect_only_their_scopes(self):
        client = FakeElasticsearch()
        original = client.field_caps

        def mapping(**kwargs):
            if kwargs["index"] == ["denied-*"]:
                raise RuntimeError("permission denied")
            return original(**kwargs)

        rules = [self.rule("denied", ["denied-*"]), self.rule("good", ["good-*"])]
        with patch.object(client, "field_caps", side_effect=mapping):
            checks = validate_telemetry(rules, client)
        self.assertEqual([check.status for check in checks], ["unknown", "available"])
        self.assertIn("permission denied", checks[0].reason)

        for response in ({}, {"responses": []}, {"responses": [{}, {}]}):
            with self.subTest(response=response), patch.object(client, "msearch", return_value=response):
                checks = validate_telemetry([self.rule()], client)
                self.assertEqual(checks[0].status, "unknown")
        with patch.object(client, "msearch", side_effect=TimeoutError("request timeout")):
            checks = validate_telemetry([self.rule()], client)
            self.assertEqual(checks[0].status, "unknown")

    def test_malformed_mapping_response_is_unknown_and_not_cached(self):
        for response in ({}, {"fields": []}, {"fields": {"event.action": []}}, {"error": "bad"}):
            with self.subTest(response=response):
                client = FakeElasticsearch()
                client.field_caps_response = response
                checks = validate_telemetry([self.rule()], client)
                self.assertEqual(checks[0].status, "unknown")
                self.assertEqual(client.search_requests, [])

    def test_no_requests_for_unknown_metadata_or_no_mapped_fields(self):
        client = FakeElasticsearch()
        client.field_caps_response = {"fields": {}}
        checks = validate_telemetry([self.rule(), {"rule_id": "empty"}], client)
        self.assertEqual([check.status for check in checks], ["unavailable", "unknown"])
        self.assertEqual(client.search_requests, [])

    def test_invalid_concurrency_or_batch_size_is_rejected(self):
        for kwargs in ({"workers": 0}, {"workers": True}, {"msearch_batch_size": -1}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                validate_telemetry([self.rule()], FakeElasticsearch(), **kwargs)

    def test_pinned_elasticsearch_client_serializes_msearch_as_ndjson(self):
        from elastic_transport import ApiResponseMeta, BaseNode, HttpHeaders
        from elastic_transport._node._base import NodeApiResponse
        from elasticsearch import Elasticsearch
        import json

        requests = []

        class RecordingNode(BaseNode):
            def perform_request(self, method, target, body=None, headers=None, request_timeout=None):
                requests.append((method, target, body, headers))
                if "_field_caps" in target:
                    response = {"fields": {"event.action": {"keyword": {}}}}
                else:
                    response = {"responses": [{
                        "timed_out": False, "_shards": {"total": 1, "successful": 1, "failed": 0},
                        "aggregations": {"required_fields": {"buckets": {"field_0": {"doc_count": 2}}}},
                    }]}
                return NodeApiResponse(
                    ApiResponseMeta(200, "1.1", HttpHeaders({"content-type": "application/json", "x-elastic-product": "Elasticsearch"}), 0, self.config),
                    json.dumps(response).encode(),
                )

        with Elasticsearch("http://example.invalid:9200", node_class=RecordingNode) as client:
            checks = validate_telemetry([self.rule()], client, workers=2)

        self.assertEqual(checks[0].status, "available")
        method, target, body, headers = requests[-1]
        self.assertEqual(method, "POST")
        self.assertIn("/_msearch?", target)
        self.assertIn("max_concurrent_searches=2", target)
        self.assertTrue(body.endswith(b"\n"))
        self.assertIn("ndjson", headers["content-type"])
        header, search = [json.loads(line) for line in body.splitlines()]
        self.assertEqual(header["index"], ["logs-*"])
        self.assertFalse(header["allow_partial_search_results"])
        self.assertEqual(search["size"], 0)


if __name__ == "__main__":
    unittest.main()
