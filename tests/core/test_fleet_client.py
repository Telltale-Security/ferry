"""Fleet HTTP contracts; no lab, registry or Elastic SDK is needed."""

import copy
import contextlib
import io
import os
import unittest
from unittest.mock import patch

import requests

from detection_tooling import ToolError
from detection_tooling.config import Config
from detection_tooling.connection import (
    AuthenticationFailed, ConnectionFailed, ElasticConnection, IncompleteResponse,
    PermissionDenied, TLSFailure,
)
from detection_tooling import fleet_client as module
from detection_tooling.fleet_client import FleetClient, fleet_client


class Response:
    def __init__(self, body=None, status=200):
        self.body, self.status_code, self.closed = body, status, False

    def json(self):
        if isinstance(self.body, Exception):
            raise self.body
        return self.body

    def close(self):
        self.closed = True


class Session:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def connection(**kwargs):
    return ElasticConnection(kibana_url="https://kibana.test/base", api_key="test-secret-key", **kwargs)


def agent(policy_id="a", **extra):
    return {"id": policy_id, "name": "Agent " + policy_id, "namespace": "default", **extra}


def package(resource_id="p", **extra):
    return {"id": resource_id, "name": "Integration " + resource_id, "enabled": True,
            "package": {"name": "system", "version": "2.0.0"}, "policy_ids": ["a"],
            "inputs": [], **extra}


def page(*items, total=None, number=1, **extra):
    return Response({"items": list(items), "total": len(items) if total is None else total,
                     "page": number, "perPage": 1000, **extra})


class FleetReadTests(unittest.TestCase):
    def test_policy_pagination_spaces_headers_and_explicit_legacy_format(self):
        responses = [page(agent("a"), total=2), page(agent("b"), total=2, number=2)]
        session = Session(*responses)
        with patch.object(module, "PAGE_SIZE", 1):
            client = FleetClient(connection(kibana_space="team / blue"), session=session)
            self.assertEqual(list(client.agent_policies()), ["a", "b"])
        self.assertEqual([call[2]["params"]["page"] for call in session.calls], [1, 2])
        for method, url, options in session.calls:
            self.assertEqual(method, "GET")
            self.assertEqual(url, "https://kibana.test/base/s/team%20%2F%20blue/api/fleet/agent_policies")
            self.assertEqual(options["params"]["perPage"], 1)
            self.assertEqual(options["params"]["format"], "legacy")
            self.assertEqual(options["headers"]["Authorization"], "ApiKey test-secret-key")
            self.assertEqual(options["headers"]["kbn-xsrf"], "detection-tooling")
            self.assertEqual(options["timeout"], 30)
            self.assertTrue(options["verify"])
            self.assertFalse(options["allow_redirects"])
        self.assertTrue(all(response.closed for response in responses))

    def test_empty_policy_snapshots_are_valid_and_do_not_write(self):
        session = Session(page(), page())
        client = FleetClient(connection(), session=session)
        self.assertEqual(client.agent_policies(), {})
        self.assertEqual(client.package_policies(), {})
        self.assertTrue(all(method == "GET" for method, _, _ in session.calls))

    def test_packages_keep_distinct_instances_of_the_same_integration(self):
        session = Session(page(package("first"), package("second")))
        policies = FleetClient(connection(), session=session).package_policies()
        self.assertEqual(list(policies), ["first", "second"])

    def test_partial_duplicate_and_changing_snapshots_are_rejected(self):
        cases = [
            ([page(agent(), total=2), page(total=2, number=2)], "incomplete"),
            ([page(agent(), total=2), page(agent(), total=2, number=2)], "duplicate"),
            ([page(agent(), total=2), page(agent("b"), total=3, number=2)], "total changed"),
            ([page(agent(), total=0)], "incomplete"),
            ([page(agent(), number=2)], "page number"),
            ([Response({"items": [], "total": True})], "items and total"),
            ([Response({"items": [], "total": -1})], "items and total"),
            ([Response({"items": {}, "total": 0})], "items and total"),
            ([page(agent(), perPage=0)], "page size"),
            ([page(agent(), perPage=True)], "page size"),
        ]
        for responses, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(IncompleteResponse, message):
                FleetClient(connection(), session=Session(*responses)).agent_policies()

    def test_invalid_policy_items_fail_without_echoing_secret_content(self):
        bad_agents = [None, "test-secret-key", {"id": ""}, {"id": "a", "name": "  "}]
        bad_packages = [package(package=None), package(package={"name": "system"}),
                        package(inputs={}), package(enabled=1), package(policy_ids=[]),
                        package(policy_ids=["a", "a"]), package(policy_ids="a"),
                        package(policy_ids=None, policy_id=None)]
        for kind, item in [("agent", value) for value in bad_agents] + [("package", value) for value in bad_packages]:
            with self.subTest(kind=kind, item=item), self.assertRaises(IncompleteResponse) as raised:
                getattr(FleetClient(connection(), session=Session(page(item))), kind + "_policies")()
            self.assertNotIn("test-secret-key", str(raised.exception))

    def test_legacy_single_policy_membership_is_accepted(self):
        item = package()
        del item["policy_ids"]
        item["policy_id"] = "a"
        self.assertEqual(FleetClient(connection(), session=Session(page(item))).package_policies(), {"p": item})

    def test_shared_resource_endpoints_read_complete_snapshots(self):
        session = Session(page({"id": "output"}), page({"id": "host"}), page({"id": "source"}))
        client = FleetClient(connection(), session=session)
        self.assertEqual(set(client.outputs()), {"output"})
        self.assertEqual(set(client.fleet_server_hosts()), {"host"})
        self.assertEqual(set(client.download_sources()), {"source"})
        self.assertEqual([url.rsplit("/", 1)[-1] for _, url, _ in session.calls],
                         ["outputs", "fleet_server_hosts", "agent_download_sources"])
        self.assertTrue(all("params" not in options for _, _, options in session.calls))

    def test_shared_resources_reject_truncation_duplicates_and_missing_identity(self):
        for response in (page({"id": "a"}, total=2), page({"id": "a"}, {"id": "a"}),
                         page({"name": "no-id"})):
            with self.subTest(response=response.body), self.assertRaises(IncompleteResponse):
                FleetClient(connection(), session=Session(response)).outputs()

    def test_installed_package_cursor_pagination_never_reads_the_registry(self):
        one = {"name": "system", "version": "2.0.0", "install_status": "installed", "extra": {"data": True}}
        two = {"name": "windows", "version": "3.0.0"}
        session = Session(Response({"items": [one], "total": 2, "searchAfter": ["system", 3]}),
                          Response({"items": [two], "total": 2}))
        with patch.object(module, "PAGE_SIZE", 1):
            packages = FleetClient(connection(), session=session).installed_packages()
        self.assertEqual(packages, {"system": one, "windows": two})
        self.assertEqual(session.calls[1][2]["params"]["searchAfter"], '["system",3]')
        self.assertTrue(all(method == "GET" and url.endswith("/epm/packages/installed")
                            for method, url, _ in session.calls))
        packages["system"]["extra"]["data"] = False
        self.assertTrue(one["extra"]["data"])

    def test_single_value_cursor_is_encoded_as_a_json_array_query_value(self):
        session = Session(Response({"items": [{"name": "auditd", "version": "1"}],
                                    "total": 2, "searchAfter": ["auditd"]}),
                          Response({"items": [{"name": "system", "version": "2"}], "total": 2}))
        FleetClient(connection(), session=session).installed_packages()
        self.assertEqual(session.calls[1][2]["params"]["searchAfter"], '["auditd"]')

    def test_package_install_is_one_unforced_space_scoped_post_with_a_long_timeout(self):
        session = Session(Response({"items": [], "_meta": {"install_source": "registry"}}))
        FleetClient(connection(kibana_space="blue team"), session=session).install_package("linux", "1.1.0")
        [(method, url, options)] = session.calls
        self.assertEqual((method, url), ("POST", "https://kibana.test/base/s/blue%20team/api/fleet/epm/packages/linux/1.1.0"))
        self.assertEqual(options["json"], {"force": False})
        self.assertEqual(options["timeout"], module.INSTALL_TIMEOUT)

        denied = Session(Response({}, status=403))
        with self.assertRaisesRegex(PermissionDenied, "Integrations write access"):
            FleetClient(connection(), session=denied).install_package("linux", "1.1.0")

    def test_package_status_reads_the_install_state_of_that_version(self):
        cases = (({"item": {"version": "1.1.0", "status": "installing"}}, "installing"),
                 ({"item": {"version": "1.1.0", "status": "installed",
                            "installationInfo": {"version": "1.1.0", "install_status": "installed"}}}, "installed"),
                 ({"item": {"version": "1.2.0", "status": "installed",
                            "installationInfo": {"version": "1.2.0", "install_status": "installed"}}}, "not_installed"))
        for body, expected in cases:
            session = Session(Response(body))
            self.assertEqual(FleetClient(connection(), session=session).package_status("linux", "1.1.0"), expected)
            self.assertEqual(session.calls[0][:2], ("GET", "https://kibana.test/base/s/default/api/fleet/epm/packages/linux/1.1.0"))

    def test_installed_packages_reject_partial_or_ambiguous_lists(self):
        one = {"name": "system", "version": "2.0.0"}
        two = {"name": "windows", "version": "3.0.0"}
        cases = [
            [Response({"items": [one], "total": 2})],
            [Response({"items": [one], "total": 2, "searchAfter": []})],
            [Response({"items": [one], "total": 2, "searchAfter": [{}]})],
            [Response({"items": [one], "total": 3, "searchAfter": ["a"]}),
             Response({"items": [two], "total": 3, "searchAfter": ["a"]})],
            [Response({"items": [one, one], "total": 2})],
            [Response({"items": [{"name": "system"}], "total": 1})],
            [Response({"items": [one], "total": 2, "searchAfter": ["a"]}),
             Response({"items": [two], "total": 3})],
            [Response({"items": [], "total": 1})],
        ]
        for responses in cases:
            with self.subTest(responses=[response.body for response in responses]), self.assertRaises(IncompleteResponse):
                FleetClient(connection(), session=Session(*responses)).installed_packages()

    def test_missing_api_key_and_http_failures_use_shared_safe_error_handling(self):
        session = Session()
        with self.assertRaises(AuthenticationFailed):
            FleetClient(ElasticConnection(kibana_url="https://kb"), session=session).agent_policies()
        self.assertEqual(session.calls, [])
        cases = [(Response({"message": "test-secret-key"}, 401), AuthenticationFailed),
                 (Response({"message": "test-secret-key"}, 403), PermissionDenied),
                 (Response({"message": "test-secret-key"}, 400), ConnectionFailed),
                 (Response({}, 302), ConnectionFailed),
                 (Response(ValueError("test-secret-key")), IncompleteResponse),
                 (requests.exceptions.SSLError("test-secret-key"), TLSFailure),
                 (requests.exceptions.ConnectionError("test-secret-key"), ConnectionFailed)]
        for response, error in cases:
            with self.subTest(error=error), self.assertRaises(error) as raised:
                FleetClient(connection(), session=Session(response)).agent_policies()
            self.assertNotIn("test-secret-key", str(raised.exception))


class FleetWriteTests(unittest.TestCase):
    def test_get_encodes_id_and_validates_identity(self):
        item = agent("a/b")
        session = Session(Response({"item": item}), Response({"item": package("p/q")}))
        client = FleetClient(connection(), session=session)
        self.assertEqual(client.get_agent_policy("a/b"), item)
        client.get_package_policy("p/q")
        self.assertTrue(session.calls[0][1].endswith("/agent_policies/a%2Fb"))
        self.assertTrue(session.calls[1][1].endswith("/package_policies/p%2Fq"))
        with self.assertRaisesRegex(IncompleteResponse, "identity"):
            FleetClient(connection(), session=Session(Response({"item": agent("different")}))).get_agent_policy("a")

    def test_only_explicit_create_update_calls_write_and_disable_implicit_system_integration(self):
        response_agent, response_package = agent(), package()
        session = Session(*(Response({"item": item}) for item in
                            (response_agent, response_agent, response_package, response_package)))
        client = FleetClient(connection(), session=session)
        body = {"id": "a", "name": "Agent a", "namespace": "default", "overrides": {"logging": "debug"}}
        original = copy.deepcopy(body)
        self.assertEqual(client.create_agent_policy(body), response_agent)
        client.update_agent_policy("a", body)
        client.create_package_policy(response_package)
        client.update_package_policy("p", response_package)
        self.assertEqual(body, original)
        self.assertEqual([method for method, _, _ in session.calls], ["POST", "PUT", "POST", "PUT"])
        self.assertEqual(session.calls[0][2]["params"], {"sys_monitoring": "false"})
        self.assertTrue(all(options["params"] == {"format": "legacy"}
                            for _, _, options in session.calls[1:]))
        self.assertTrue(session.calls[1][1].endswith("/agent_policies/a"))
        self.assertTrue(session.calls[3][1].endswith("/package_policies/p"))
        self.assertTrue(all("force" not in options["json"] for _, _, options in session.calls))

    def test_write_rejects_missing_or_unexpected_resource_identity_and_name(self):
        for body in ({}, {"item": {}}, {"item": agent("other")}, {"item": agent(name="other")}):
            with self.subTest(body=body), self.assertRaises(IncompleteResponse):
                FleetClient(connection(), session=Session(Response(body))).update_agent_policy("a", {"name": "Agent a"})

    def test_bad_id_or_body_fails_before_request(self):
        session = Session()
        client = FleetClient(connection(), session=session)
        for policy_id in ("", "  ", None, 1):
            with self.subTest(policy_id=policy_id), self.assertRaises(ValueError):
                client.get_agent_policy(policy_id)
        with self.assertRaises(ValueError):
            client.create_agent_policy([])
        self.assertEqual(session.calls, [])


class FleetFactoryTests(unittest.TestCase):
    def test_factory_uses_effective_config_and_is_quiet_without_network_or_writes(self):
        with patch.dict(os.environ, {"ELASTIC_API_KEY": "test-secret-key"}, clear=True):
            config = Config(kibana_url="https://kb", kibana_space="blue", ignore_ssl_errors=True)
            output = io.StringIO()
            with contextlib.redirect_stdout(output), patch("requests.request") as request:
                client = fleet_client(config)
        self.assertEqual(output.getvalue(), "")
        request.assert_not_called()
        self.assertEqual(client.connection.kibana_space, "blue")
        self.assertFalse(client.connection.verify_tls)
        self.assertNotIn("test-secret-key", repr(client.connection))

    def test_factory_selects_browser_without_key_and_converts_invalid_connection(self):
        with patch.dict(os.environ, {}, clear=True):
            client = fleet_client(Config(kibana_url="https://kb"))
        self.assertIsNone(client.connection.api_key)
        self.assertIsNotNone(client.connection.browser_auth)
        with patch.dict(os.environ, {"ELASTIC_API_KEY": "key"}, clear=True), self.assertRaisesRegex(ToolError, "HTTP or HTTPS"):
            fleet_client(Config(kibana_url="ftp://invalid"))


if __name__ == "__main__":
    unittest.main()
