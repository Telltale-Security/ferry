import contextlib
import io
import unittest
from unittest.mock import patch

from kibana import Kibana, RuleResource

from detection_tooling import ToolError, elastic


def kibana():
    return Kibana(kibana_url="https://kibana.example", api_key="test-key")


class FetchRulesTests(unittest.TestCase):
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
        client = kibana()

        def get_page(uri, *, params, error):
            self.assertEqual(uri, "/api/detection_engine/rules/_find")
            self.assertNotIn("filter", params)
            start = (params["page"] - 1) * params["per_page"]
            return {
                "page": params["page"], "perPage": params["per_page"], "total": len(rules),
                "data": rules[start:start + params["per_page"]],
            }

        with patch.object(elastic, "FIND_PAGE_SIZE", 100), patch.object(client, "get", side_effect=get_page) as get:
            fetched = elastic.fetch_rules(client)

        self.assertEqual(
            {rule_id: rule["enabled"] for rule_id, rule in fetched.items()},
            {rule["rule_id"]: rule["enabled"] for rule in rules},
        )
        self.assertEqual(fetched["rule-000"]["id"], "saved-object-0")
        self.assertEqual([call.kwargs["params"]["page"] for call in get.call_args_list], [1, 2, 3])

    def test_rejects_duplicate_or_malformed_rules(self):
        cases = [
            ([{"id": "saved-id", "enabled": True}], "valid rule_id"),
            ([{"rule_id": "  ", "enabled": True}], "valid rule_id"),
            ([{"rule_id": "one"}], "boolean enabled"),
            ([{"rule_id": "one", "enabled": "false"}], "boolean enabled"),
            ([{"rule_id": "one", "enabled": True}] * 2, "duplicate rule_id"),
        ]
        for rules, message in cases:
            with self.subTest(rules=rules), patch.object(RuleResource, "find", return_value=iter(rules)):
                with self.assertRaisesRegex(ToolError, message):
                    elastic.fetch_rules(kibana())

    def test_rejects_response_that_stops_before_the_advertised_total(self):
        client = kibana()
        with patch.object(client, "get", return_value={
            "page": 1, "perPage": 100, "total": 2, "data": [{"rule_id": "one", "enabled": True}],
        }):
            with self.assertRaisesRegex(ToolError, "expected 2 rules, received 1"):
                elastic.fetch_rules(client)

    def test_enabled_rule_loader_keeps_only_enabled_rules(self):
        rules = [{"rule_id": "enabled", "enabled": True}, {"rule_id": "disabled", "enabled": False}]
        with patch.object(RuleResource, "find", return_value=iter(rules)) as find:
            self.assertEqual(elastic.fetch_enabled_rules(kibana()), [rules[0]])
        self.assertEqual(find.call_args.kwargs["filter"], "alert.attributes.enabled:true")


class ChangeRulesTests(unittest.TestCase):
    def test_set_enabled_sends_at_most_100_ids_per_request(self):
        responses = [
            {"attributes": {"summary": {"succeeded": 100, "failed": 0, "skipped": 0}}},
            {"attributes": {
                "summary": {"succeeded": 49, "failed": 1, "skipped": 0},
                "errors": [{"message": "rule is broken", "rules": [{"id": "x", "name": "Broken"}]}],
            }},
        ]
        ids = [f"id-{index}" for index in range(150)]
        with patch.object(RuleResource, "bulk_action", side_effect=responses) as bulk:
            result = elastic.set_enabled(kibana(), ids, False)

        self.assertEqual([len(call.kwargs["rule_ids"]) for call in bulk.call_args_list], [100, 50])
        self.assertEqual({call.args[0] for call in bulk.call_args_list}, {"disable"})
        self.assertEqual((result.succeeded, result.failed), (149, 1))
        self.assertEqual(result.errors, ["rule is broken: Broken"])

    def test_set_enabled_counts_a_failed_request_as_failed(self):
        with patch.object(RuleResource, "bulk_action", side_effect=RuntimeError("timeout")):
            result = elastic.set_enabled(kibana(), ["a", "b"], True)
        self.assertEqual((result.succeeded, result.failed), (0, 2))
        self.assertIn("timeout", result.errors[0])

    def test_import_overwrites_in_batches_and_reports_failed_rules(self):
        payloads = [{"rule_id": f"rule-{index}", "name": f"Rule {index}"} for index in range(120)]
        client = kibana()
        responses = [
            {"success_count": 99, "errors": [
                {"rule_id": "rule-5", "error": {"status_code": 400, "message": "bad query"}},
            ]},
            {"success_count": 20, "errors": []},
        ]
        with (
            patch.object(client, "post", side_effect=responses) as post,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            result = elastic.import_rules(client, payloads)

        self.assertEqual(post.call_count, 2)
        self.assertEqual(post.call_args.kwargs["params"]["overwrite"], "true")
        self.assertEqual(post.call_args.kwargs["params"]["overwrite_exceptions"], "false")
        self.assertEqual(len(result.imported), 119)
        self.assertNotIn("rule-5", result.imported)
        self.assertEqual(result.errors, ["[rule-5] (400) bad query"])


if __name__ == "__main__":
    unittest.main()
