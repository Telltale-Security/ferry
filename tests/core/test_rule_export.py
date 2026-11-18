"""Parse actual export response shapes without importing the Elastic SDK."""

import json
import unittest
from unittest.mock import MagicMock

from detection_tooling import ToolError
from detection_tooling.elastic import export_custom_rules


class Response:
    def __init__(self, text, status=200, content_type="application/ndjson"):
        self.text, self.status_code = text, status
        self.headers = {"Content-Type": content_type}
        self.closed = False

    def close(self):
        self.closed = True


def client(response):
    result = MagicMock()
    result.post.return_value = response
    return result


class RuleExportTests(unittest.TestCase):
    def test_zero_custom_rules_with_blank_lines_and_summary_is_a_success(self):
        response = Response('\n\r\n{"exported_rules_count":0,"exported_count":0}\n\n')
        kibana = client(response)
        self.assertEqual(export_custom_rules(kibana), [])
        self.assertTrue(response.closed)
        args, kwargs = kibana.post.call_args
        self.assertEqual(args, ("/api/detection_engine/rules/_bulk_action",))
        self.assertEqual(kwargs["data"]["action"], "export")
        self.assertIn("immutable: false", kwargs["data"]["query"])
        self.assertTrue(kwargs["raw"])
        self.assertFalse(kwargs["allow_redirects"])

    def test_whitespace_only_ndjson_export_contains_no_custom_rules(self):
        self.assertEqual(export_custom_rules(client(Response("\n \r\n"))), [])

    def test_rules_are_separated_from_interleaved_exceptions_connectors_and_summary(self):
        first, second = {"rule_id": "first", "name": "One"}, {"rule_id": "second", "name": "Two"}
        entries = [first, {"list_id": "list"}, {"type": "action", "attributes": {}},
                   second, {"item_id": "item"}, {"exported_rules_count": 2, "exported_count": 5}]
        response = Response("\n\n".join(json.dumps(item) for item in entries) + "\n\n")
        self.assertEqual(export_custom_rules(client(response)), [first, second])

    def test_legacy_summary_with_only_exported_count_is_checked(self):
        self.assertEqual(export_custom_rules(client(Response('{"exported_count":0}'))), [])
        with self.assertRaisesRegex(ToolError, "invalid export count"):
            export_custom_rules(client(Response('{"exported_count":1}')))

    def test_valid_rule_only_export_is_accepted(self):
        rule = {"rule_id": "custom"}
        self.assertEqual(export_custom_rules(client(Response(json.dumps(rule)))), [rule])

    def test_html_login_response_has_an_actionable_error_without_echoing_body(self):
        response = Response("<html>private-value</html>", content_type="text/html")
        with self.assertRaisesRegex(ToolError, "HTTP 200 returned HTML") as error:
            export_custom_rules(client(response))
        self.assertNotIn("private-value", str(error.exception))
        self.assertTrue(response.closed)

    def test_http_failures_report_status_and_do_not_echo_body(self):
        for status in (301, 302, 401, 403, 404, 500, 503):
            response = Response("private-value", status=status)
            with self.subTest(status=status), self.assertRaisesRegex(ToolError, f"HTTP {status}") as error:
                export_custom_rules(client(response))
            self.assertNotIn("private-value", str(error.exception))
            self.assertTrue(response.closed)

    def test_invalid_export_line_reports_its_number_without_echoing_body(self):
        response = Response('\n{"rule_id":"one"}\nprivate-value\n')
        with self.assertRaisesRegex(ToolError, "invalid NDJSON at line 3") as error:
            export_custom_rules(client(response))
        self.assertNotIn("private-value", str(error.exception))
        self.assertTrue(response.closed)

    def test_empty_or_unexpected_json_response_is_not_silently_an_empty_export(self):
        for response in (None, Response("", content_type="application/json"),
                         Response('{"success":false,"message":"private-value"}'), Response("[]")):
            with self.subTest(response=response), self.assertRaises(ToolError) as error:
                export_custom_rules(client(response))
            self.assertNotIn("private-value", str(error.exception))

    def test_partial_or_invalid_summary_is_rejected(self):
        for summary in ({"exported_rules_count": 1}, {"exported_rules_count": True},
                        {"exported_rules_count": 0, "missing_rules_count": 1},
                        {"exported_rules_count": 0, "missing_rules": [{"rule_id": "missing"}]},
                        {"exported_rules_count": 0, "exported_count": -1}):
            with self.subTest(summary=summary), self.assertRaisesRegex(ToolError, "incomplete export"):
                export_custom_rules(client(Response(json.dumps(summary))))

    def test_invalid_or_duplicate_rule_ids_are_rejected(self):
        for text in ('{"rule_id":"one"}\n{"rule_id":"one"}', '{"rule_id":""}', '{"rule_id":1}'):
            with self.subTest(text=text), self.assertRaisesRegex(ToolError, "rule identity"):
                export_custom_rules(client(Response(text)))

    def test_network_errors_do_not_echo_exception_credentials(self):
        kibana = client(None)
        kibana.post.side_effect = RuntimeError("private-value")
        with self.assertRaisesRegex(ToolError, "RuntimeError") as error:
            export_custom_rules(kibana)
        self.assertNotIn("private-value", str(error.exception))

    def test_actionable_browser_login_errors_are_preserved(self):
        from detection_tooling.connection import AuthenticationFailed

        kibana = client(None)
        kibana.post.side_effect = AuthenticationFailed("interactive login needs a graphical desktop")
        with self.assertRaisesRegex(AuthenticationFailed, "graphical desktop"):
            export_custom_rules(kibana)


if __name__ == "__main__":
    unittest.main()
