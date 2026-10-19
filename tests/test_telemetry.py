import contextlib
import io
import unittest

from detection_tooling.telemetry import print_disabled_rule_warnings, validate_telemetry


class FakeElasticsearch:
    def __init__(self) -> None:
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

    def field_caps(self, **_kwargs):
        return self.field_caps_response

    def search(self, **kwargs):
        filters = kwargs["aggs"]["required_fields"]["filters"]["filters"]
        return {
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


if __name__ == "__main__":
    unittest.main()
