"""HTTP contract tests; no Elastic checkout or network access is required."""

import base64
import contextlib
import io
import json
import os
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import requests

from detection_tooling import ToolError
from detection_tooling import client
from detection_tooling.client import ElasticsearchClient, KibanaClient
from detection_tooling.connection import (
    AuthenticationFailed, ConnectionFailed, ElasticConnection, IncompleteResponse,
    PermissionDenied, TLSFailure, decode_cloud_id,
)


class Response:
    def __init__(self, body=None, status=200):
        self.body = body
        self.status_code = status
        self.closed = False

    def json(self):
        if isinstance(self.body, Exception):
            raise self.body
        return self.body

    def close(self):
        self.closed = True


class Session:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def connection(**kwargs):
    return ElasticConnection(
        kibana_url="https://kibana.test/base", elasticsearch_url="https://elastic.test",
        api_key="secret-key", **kwargs,
    )


def page(*rules, total=None, number=None):
    body = {"total": len(rules) if total is None else total, "data": list(rules)}
    if number is not None:
        body["page"] = number
    return Response(body)


def rule(rule_id="one", enabled=True):
    return {"rule_id": rule_id, "enabled": enabled, "name": "Rule " + rule_id}


class ConnectionTests(unittest.TestCase):
    def cloud(self, payload):
        return "deployment:" + base64.b64encode(payload.encode()).decode()

    def test_cloud_id_supplies_endpoints_and_supports_custom_ports_and_missing_kibana(self):
        conn = ElasticConnection(cloud_id=self.cloud("cloud.test$elastic-id$kibana-id"))
        self.assertEqual(conn.elasticsearch_url, "https://elastic-id.cloud.test")
        self.assertEqual(conn.kibana_url, "https://kibana-id.cloud.test")
        self.assertEqual(decode_cloud_id(self.cloud("cloud.test:9243$es$kb")),
                         ("https://es.cloud.test:9243", "https://kb.cloud.test:9243"))
        self.assertEqual(decode_cloud_id(self.cloud("cloud.test$es")), ("https://es.cloud.test", None))
        self.assertEqual(decode_cloud_id(self.cloud("cloud.test$$kb")), (None, "https://kb.cloud.test"))
        self.assertEqual(decode_cloud_id(self.cloud("cloud.test$es$kb").partition(":")[2].rstrip("=")),
                         ("https://es.cloud.test", "https://kb.cloud.test"))

    def test_explicit_urls_override_cloud_endpoints_and_trailing_slashes_are_removed(self):
        conn = ElasticConnection(kibana_url="https://internal.test/base/",
                                 cloud_id=self.cloud("cloud.test$es$kb"))
        self.assertEqual((conn.kibana_url, conn.elasticsearch_url),
                         ("https://internal.test/base", "https://es.cloud.test"))

    def test_rejects_invalid_cloud_ids_without_echoing_them(self):
        for cloud_id in ("secret-key", "x:!not-base64!", self.cloud("$es$kb"),
                         self.cloud("cloud.test$$"), self.cloud("cloud.test$es/path$kb"),
                         self.cloud("cloud.test$es$kb$extra"), self.cloud("user@cloud.test$es$kb")):
            with self.subTest(cloud_id=cloud_id), self.assertRaisesRegex(ValueError, "^invalid Elastic Cloud ID$"):
                ElasticConnection(cloud_id=cloud_id)

    def test_key_is_never_in_repr_and_settings_are_frozen(self):
        conn = connection()
        self.assertNotIn("secret-key", repr(conn))
        with self.assertRaises(AttributeError):
            conn.api_key = "changed"
        self.assertTrue(conn.verify_tls)

    def test_rejects_invalid_urls_credentials_timeouts_and_tokens_without_echoing_them(self):
        for settings in ({"kibana_url": "ftp://host"}, {"elasticsearch_url": "https://user:secret@host"},
                         {"kibana_url": "https://host?secret-key"}, {"kibana_url": "https://host:bad"},
                         {"kibana_url": "https://[secret-key]"}, {"api_key": "secret\x00key"},
                         {"timeout": 0}, {"timeout": float("inf")}, {"timeout": True},
                         {"api_key": "secret key"}, {"verify_tls": "false"}, {"ca_certs": False}):
            with self.subTest(settings=settings), self.assertRaises(ValueError) as raised:
                ElasticConnection(**settings)
            self.assertNotIn("secret", str(raised.exception))

    def test_from_config_uses_the_supplied_key_and_tls_setting_without_cli_advice(self):
        config = SimpleNamespace(kibana_url="https://kb", kibana_space=None,
                                 elasticsearch_url="https://es", cloud_id=None,
                                 api_key="config-key", ignore_ssl_errors=True)
        conn = ElasticConnection.from_config(config)
        self.assertEqual((conn.kibana_url, conn.elasticsearch_url, conn.kibana_space),
                         ("https://kb", "https://es", "default"))
        self.assertEqual(conn.api_key, "config-key")
        self.assertFalse(conn.verify_tls)
        config.api_key = None
        self.assertIsNone(ElasticConnection.from_config(config).api_key)

    def test_from_env_is_prefix_scoped_and_does_not_read_dotenv(self):
        environment = {"KIBANA_URL": "https://wrong.test", "ELASTIC_API_KEY": "wrong-key",
                       "ACME_KIBANA_URL": "https://kb.test", "ACME_ELASTICSEARCH_URL": "https://es.test",
                       "ACME_ELASTIC_API_KEY": "right-key", "ACME_KIBANA_SPACE": "acme",
                       "ACME_IGNORE_SSL_ERRORS": "true", "ACME_ELASTIC_TIMEOUT": "4.5",
                       "ACME_ELASTIC_CA_CERTS": "/tmp/ca.pem"}
        with patch.dict(os.environ, environment, clear=True):
            conn = ElasticConnection.from_env("ACME_")
        self.assertEqual((conn.kibana_url, conn.elasticsearch_url, conn.api_key),
                         ("https://kb.test", "https://es.test", "right-key"))
        self.assertEqual((conn.kibana_space, conn.verify_tls, conn.timeout, conn.ca_certs),
                         ("acme", False, 4.5, "/tmp/ca.pem"))
        with patch.dict(os.environ, {"IGNORE_SSL_ERRORS": "maybe"}, clear=True), self.assertRaises(ValueError):
            ElasticConnection.from_env()


class KibanaTests(unittest.TestCase):
    def test_reads_every_page_validates_snapshot_and_encodes_space(self):
        responses = [page(rule("one"), rule("two", False), total=3, number=1),
                     page(rule("three"), total=3, number=2)]
        session = Session(*responses)
        with patch.object(client, "FIND_PAGE_SIZE", 2):
            rules = client.fetch_rules(KibanaClient(connection(kibana_space="customer / blue"), session=session))
        self.assertEqual(list(rules), ["one", "two", "three"])
        self.assertEqual([call[2]["params"]["page"] for call in session.calls], [1, 2])
        self.assertTrue(all(call[1] == "https://kibana.test/base/s/customer%20%2F%20blue/api/detection_engine/rules/_find"
                            for call in session.calls))
        self.assertTrue(all(response.closed for response in responses))

    def test_rejects_malformed_rules_duplicate_ids_and_nonboolean_states(self):
        cases = [(page({"enabled": True}), "valid rule_id"),
                 (page({"rule_id": "  ", "enabled": True}), "valid rule_id"),
                 (page({"rule_id": "one", "enabled": 1}), "boolean enabled"),
                 (page(rule(), rule()), "duplicate rule_id"),
                 (page("not an object"), "non-object rule"),
                 (Response({"total": True, "data": []}), "valid total"),
                 (Response({"total": 0}), "valid total"),
                 (Response({"total": -1, "data": []}), "valid total")]
        for response, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(IncompleteResponse, message):
                KibanaClient(connection(), session=Session(response)).fetch_rules()

    def test_rejects_early_end_changed_total_wrong_page_and_more_rules_than_total(self):
        cases = [([page(rule(), total=2), page(total=2)], "expected 2 rules, received 1"),
                 ([page(rule(), total=2), page(rule("two"), total=3)], "total changed"),
                 ([page(number=2)], "page number"),
                 ([page(rule(), total=0)], "expected 0 rules, received 1"),
                 ([page(rule(), total=2), page(rule(), total=2)], "duplicate rule_id")]
        for responses, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(IncompleteResponse, message):
                KibanaClient(connection(), session=Session(*responses)).fetch_rules()

    def test_empty_snapshot_and_enabled_rule_filter(self):
        self.assertEqual(client.fetch_rules(KibanaClient(connection(), session=Session(page()))), {})
        session = Session(page(rule("yes"), rule("no", False)))
        self.assertEqual(client.fetch_enabled_rules(KibanaClient(connection(), session=session)), [rule("yes")])
        self.assertEqual(session.calls[0][2]["params"]["filter"], "alert.attributes.enabled:true")
        # A stable order keeps pages from overlapping while running rules are updated.
        self.assertEqual({key: session.calls[0][2]["params"][key] for key in ("sort_field", "sort_order")},
                         {"sort_field": "name", "sort_order": "asc"})

    def test_status_reports_version_and_privilege_probe_only_reads_rules(self):
        session = Session(Response({"version": {"number": "9.5.4"}}), page())
        kb = KibanaClient(connection(kibana_space="acme"), session=session)
        self.assertEqual(client.kibana_status(kb), "9.5.4")
        self.assertTrue(client.check_rules_read_privileges(kb))
        self.assertEqual(session.calls[1][0], "GET")
        self.assertEqual(session.calls[1][2]["params"],
                         {"page": 1, "per_page": 1, "sort_field": "name", "sort_order": "asc"})
        self.assertIn("/s/acme/api/detection_engine/rules/_find", session.calls[1][1])
        with self.assertRaises(IncompleteResponse):
            KibanaClient(connection(), session=Session(Response({"version": {}}))).status()


    def test_space_reads_the_exact_selected_space_without_a_space_prefix(self):
        body = {"id": "a/b", "name": "Customer environment"}
        session = Session(Response(body))
        result = KibanaClient(connection(kibana_space="a/b"), session=session).space()
        self.assertEqual(result, body)
        self.assertEqual(session.calls[0][:2], ("GET", "https://kibana.test/base/api/spaces/space/a%2Fb"))

    def test_missing_or_mismatched_space_identity_is_incomplete(self):
        for body in ({}, {"id": "different"}, {"id": None}):
            with self.subTest(body=body), self.assertRaises(IncompleteResponse):
                KibanaClient(connection(), session=Session(Response(body))).space()

    def test_elasticsearch_info_returns_validated_server_information(self):
        body = {"version": {"number": "9.2.1"}, "cluster_name": "customer"}
        session = Session(Response(body))
        self.assertEqual(ElasticsearchClient(connection(), session=session).info(), body)
        self.assertEqual(session.calls[0][:2], ("GET", "https://elastic.test/"))

    def test_elasticsearch_info_rejects_missing_or_invalid_versions(self):
        for body in ({}, {"version": []}, {"version": {"number": " "}}, {"version": {"number": 9}}):
            with self.subTest(body=body), self.assertRaises(IncompleteResponse):
                ElasticsearchClient(connection(), session=Session(Response(body))).info()


class HttpFailureTests(unittest.TestCase):
    def test_401_and_403_are_typed_and_do_not_echo_server_content(self):
        for status, error in ((401, AuthenticationFailed), (403, PermissionDenied)):
            response = Response({"message": "server reflected secret-key"}, status=status)
            with self.subTest(status=status), self.assertRaises(error) as raised:
                KibanaClient(connection(kibana_space="acme"), session=Session(response)).fetch_rules()
            self.assertIsInstance(raised.exception, ToolError)
            self.assertNotIn("secret-key", str(raised.exception))
            self.assertNotIn(".env", str(raised.exception))
            self.assertTrue(response.closed)
            if status == 403:
                self.assertIn("Security rules read access in space 'acme'", str(raised.exception))

    def test_tls_timeouts_missing_key_and_malformed_json_have_typed_failures(self):
        cases = [(requests.exceptions.SSLError("secret-key"), TLSFailure),
                 (requests.exceptions.Timeout("secret-key"), ConnectionFailed),
                 (Response(ValueError("secret-key")), IncompleteResponse),
                 (Response(["wrong"]), IncompleteResponse),
                 (Response({}, status=302), ConnectionFailed),
                 (Response({"message": "secret-key"}, status=500), ConnectionFailed)]
        for response, error in cases:
            with self.subTest(error=error), self.assertRaises(error) as raised:
                KibanaClient(connection(), session=Session(response)).fetch_rules()
            self.assertNotIn("secret-key", str(raised.exception))
        with self.assertRaises(AuthenticationFailed):
            KibanaClient(ElasticConnection(kibana_url="https://kb.test"), session=Session()).fetch_rules()

    def test_server_echoed_keys_are_redacted_from_rule_validation_errors(self):
        for rules in ([rule("secret-key"), rule("secret-key")],
                      [{"rule_id": "secret-key", "enabled": "invalid"}]):
            with self.subTest(rules=rules), self.assertRaises(IncompleteResponse) as raised:
                KibanaClient(connection(), session=Session(page(*rules))).fetch_rules()
            self.assertNotIn("secret-key", str(raised.exception))

    def test_headers_timeouts_ca_paths_and_redirects_are_explicit(self):
        session = Session(page())
        KibanaClient(connection(timeout=5.5, ca_certs=Path("/tmp/private-ca.pem")), session=session).fetch_rules()
        kwargs = session.calls[0][2]
        self.assertEqual(kwargs["headers"]["Authorization"], "ApiKey secret-key")
        self.assertEqual(kwargs["headers"]["kbn-xsrf"], "detection-tooling")
        self.assertEqual((kwargs["timeout"], kwargs["verify"], kwargs["allow_redirects"]),
                         (5.5, "/tmp/private-ca.pem", False))
        session = Session(page())
        KibanaClient(connection(verify_tls=False), session=session).fetch_rules()
        self.assertIs(session.calls[0][2]["verify"], False)

    def test_pem_ca_exists_only_during_request_even_when_http_fails(self):
        pem = "-----BEGIN CERTIFICATE-----\nexample\n-----END CERTIFICATE-----\n"
        files = []
        def request(*args, **kwargs):
            path = Path(kwargs["verify"])
            self.assertEqual(path.read_text(), pem)
            files.append(path)
            raise requests.exceptions.SSLError("secret-key")
        with patch.object(requests, "request", side_effect=request), self.assertRaises(TLSFailure):
            KibanaClient(connection(ca_certs=pem)).fetch_rules()
        self.assertEqual(len(files), 1)
        self.assertFalse(files[0].exists())

    def test_clients_emit_no_output(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            client.fetch_rules(KibanaClient(connection(), session=Session(page())))
            ElasticsearchClient(connection(), session=Session(Response({"username": "reader"}))).authenticate()
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))


class ElasticsearchTests(unittest.TestCase):
    def test_field_caps_uses_expected_indices_fields_and_mapping_privileges(self):
        response = {"fields": {"process.name": {"keyword": {}}}}
        session = Session(Response(response))
        es = client.elasticsearch_client(connection(), timeout=90, session=session)
        self.assertEqual(es.field_caps(index=["logs-*", "-logs-secret*"], fields=["process.name"]), response)
        method, url, kwargs = session.calls[0]
        self.assertEqual((method, url), ("POST", "https://elastic.test/logs-*,-logs-secret*/_field_caps"))
        self.assertEqual(kwargs["json"], {"fields": ["process.name"]})
        self.assertEqual(kwargs["params"], {"allow_no_indices": "true", "ignore_unavailable": "true",
                                            "include_unmapped": "true"})
        self.assertEqual(kwargs["timeout"], 90)
        with self.assertRaisesRegex(PermissionDenied, "view_index_metadata"):
            ElasticsearchClient(connection(), session=Session(Response({}, status=403))).field_caps(index="logs-*", fields="*")

    def test_msearch_posts_ndjson_with_trailing_newline_and_concurrency_bounds(self):
        searches = [{"index": ["logs-*"]}, {"size": 0}, {"index": ["audit-*"]}, {"size": 0}]
        response = {"responses": [{"hits": {}}, {"hits": {}}]}
        session = Session(Response(response))
        es = ElasticsearchClient(connection(), session=session)
        self.assertEqual(es.msearch(searches=searches, max_concurrent_searches=3), response)
        method, url, kwargs = session.calls[0]
        self.assertEqual((method, url), ("POST", "https://elastic.test/_msearch"))
        self.assertEqual(kwargs["headers"]["Content-Type"], "application/x-ndjson")
        self.assertEqual([json.loads(line) for line in kwargs["data"].splitlines()], searches)
        self.assertTrue(kwargs["data"].endswith("\n"))
        self.assertEqual(kwargs["params"], {"max_concurrent_searches": 3, "max_concurrent_shard_requests": 1})
        with self.assertRaises(ValueError):
            es.msearch(searches=[{}])
        with self.assertRaises(IncompleteResponse):
            ElasticsearchClient(connection(), session=Session(Response({"responses": []}))).msearch(searches=[{}, {}])

    def test_esql_alert_search_authentication_and_privilege_probe(self):
        session = Session(Response({"columns": [], "values": []}), Response({"hits": {"hits": []}}),
                          Response({"username": "reader"}),
                          Response({"has_all_requested": False, "index": {"logs-*": {"read": False}}}))
        es = ElasticsearchClient(connection(), session=session)
        self.assertEqual(es.esql("FROM logs-* | LIMIT 1"), {"columns": [], "values": []})
        self.assertEqual(es.search(".alerts-security.alerts-default", {"size": 1}), {"hits": {"hits": []}})
        self.assertEqual(es.authenticate(), {"username": "reader"})
        self.assertFalse(es.has_privileges(["logs-*"])["has_all_requested"])
        self.assertEqual([call[1].partition("elastic.test")[2] for call in session.calls],
                         ["/_query", "/.alerts-security.alerts-default/_search", "/_security/_authenticate",
                          "/_security/user/_has_privileges"])
        self.assertEqual(session.calls[0][2]["json"], {"query": "FROM logs-* | LIMIT 1"})
        self.assertEqual(session.calls[3][2]["json"], {"index": [{"names": ["logs-*"],
                                                                      "privileges": ["read", "view_index_metadata"]}]})

    def test_partial_responses_fail_instead_of_appearing_as_missing_data(self):
        for body in ({"timed_out": True}, {"is_partial": True}, {"_shards": {"failed": 1}},
                     {"_clusters": {"partial": 1}}, {"failed_indices": ["logs-one"]}):
            with self.subTest(body=body), self.assertRaises(IncompleteResponse):
                ElasticsearchClient(connection(), session=Session(Response(body))).search("logs-*", {})

    def test_malformed_success_bodies_and_incomplete_shards_are_typed_failures(self):
        cases = [
            ("field_caps", {"index": "logs-*", "fields": "*"}, {"fields": {"event.action": []}}),
            ("esql", {"query": "FROM logs-*"}, {"columns": []}),
            ("search", {"index": "logs-*", "body": {}}, {"hits": {}}),
            ("authenticate", {}, {}),
            ("search", {"index": "logs-*", "body": {}}, {"_shards": []}),
            ("search", {"index": "logs-*", "body": {}}, {"_clusters": False}),
            ("search", {"index": "logs-*", "body": {}}, {"_shards": {"total": 2, "successful": 1}}),
        ]
        for method, kwargs, body in cases:
            with self.subTest(method=method, body=body), self.assertRaises(IncompleteResponse):
                getattr(ElasticsearchClient(connection(), session=Session(Response(body))), method)(**kwargs)

    def test_multi_search_failure_does_not_persist_or_print_echoed_credentials(self):
        from detection_tooling.telemetry import validate_telemetry
        from detection_tooling.telemetry_report import print_report

        secret = "release-review-secret"
        for error in ({"reason": "echoed ApiKey " + secret}, "echoed " + secret):
            session = Session(
                Response({"fields": {"event.action": {"keyword": {}}}}),
                Response({"responses": [{"error": error, "status": 403}]}),
            )
            rules = [{"rule_id": "one", "name": "One", "index": ["logs-*"],
                      "required_fields": [{"name": "event.action", "type": "keyword"}]}]
            checks = validate_telemetry(rules, ElasticsearchClient(
                ElasticConnection(elasticsearch_url="https://elastic.test", api_key=secret), session=session,
            ))
            self.assertEqual(checks[0].status, "unknown")
            self.assertIn("HTTP 403", checks[0].reason)
            self.assertNotIn(secret, json.dumps([check.to_dict() for check in checks]))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                print_report(checks, lookback="24h", timestamp_field="@timestamp")
            self.assertNotIn(secret, output.getvalue())
            self.assertNotIn("echoed", output.getvalue())

    def test_real_telemetry_validator_uses_the_lightweight_http_client(self):
        from detection_tooling.telemetry import validate_telemetry

        session = Session(
            Response({"fields": {"process.name": {"keyword": {}}}}),
            Response({"responses": [{"timed_out": False,
                                      "_shards": {"total": 1, "successful": 1, "failed": 0},
                                      "aggregations": {"required_fields": {"buckets": {
                                          "field_0": {"doc_count": 3},
                                      }}}}]}),
        )
        checks = validate_telemetry([
            {"rule_id": "one", "name": "One", "index": ["logs-*"],
             "required_fields": [{"name": "process.name", "type": "keyword"}]},
        ], ElasticsearchClient(connection(), session=session), workers=1)
        self.assertEqual(len(checks), 1)
        self.assertEqual(checks[0].status, "available")
        self.assertEqual(checks[0].fields[0].document_count, 3)


if __name__ == "__main__":
    unittest.main()
