"""Telemetry serialization against the optional Elastic SDK, outside the core suite."""
import unittest

from detection_tooling.telemetry import validate_telemetry


class ElasticsearchSerializationTests(unittest.TestCase):
    @staticmethod
    def rule():
        return {"rule_id": "one", "name": "one", "index": ["logs-*"],
                "required_fields": [{"name": "event.action", "type": "keyword"}]}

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
