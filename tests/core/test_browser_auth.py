"""Authentication selection, scoped cookies and safe expiry behavior."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import ModuleType
from unittest.mock import MagicMock, Mock, patch

import requests

from detection_tooling import ToolError
from detection_tooling.browser_auth import (
    BrowserOptions, BrowserSession, ProxyAwareSession, browser_session,
    chromium_executable, close_browser_sessions, kibana_session,
)
from detection_tooling.cli import run
from detection_tooling.client import ElasticsearchClient, KibanaClient
from detection_tooling.config import Config, load_config
from detection_tooling.connection import AuthenticationFailed, ElasticConnection, PermissionDenied
from detection_tooling.fleet_client import fleet_client
from detection_tooling.workspace import Workspace


def response(status=200, body=None, headers=None, text=None):
    result = requests.Response()
    result.status_code = status
    result.headers.update({"Content-Type": "application/json", **(headers or {})})
    result._content = (text if text is not None else json.dumps(body if body is not None else {"data": [], "total": 0})).encode()
    result._content_consumed = True
    return result


class BrowserAuthenticationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.options = BrowserOptions(self.root / ".cache/browser-auth", timeout=1)
        self.connection = ElasticConnection(kibana_url="https://kb.example/base", kibana_space="blue",
                                            browser_auth=self.options)
        self.url = self.connection.kibana_url + "/s/blue/api/detection_engine/rules/_find"
        self.addCleanup(close_browser_sessions)

    def session(self):
        result = BrowserSession(self.connection, self.options)
        self.addCleanup(result.close)
        return result

    def test_config_selects_browser_without_key_and_retains_key_for_proxy_fallback(self):
        config = Config(workspace=Workspace(self.root), kibana_url="https://kb.example")
        with patch.dict(os.environ, {}, clear=True):
            connection = ElasticConnection.from_config(config)
        self.assertIsNone(connection.api_key)
        self.assertEqual(connection.browser_auth.directory, self.root / ".cache/browser-auth")
        with patch.dict(os.environ, {"ELASTIC_API_KEY": "secret-key"}, clear=True):
            connection = ElasticConnection.from_config(config)
        self.assertEqual(connection.api_key, "secret-key")
        self.assertIsInstance(kibana_session(connection), ProxyAwareSession)
        self.assertNotIn("secret-key", repr(connection))

    def test_browser_config_paths_and_timeout_are_validated(self):
        config = self.root / "config.yml"
        config.write_text("browser:\n  executable: ./chrome\n  timeout: 45\n")
        parsed = load_config(str(config))
        self.assertEqual(parsed.browser.executable, self.root / "chrome")
        self.assertEqual(parsed.browser.timeout, 45)
        for text in ("browser: nope", "browser: {timeout: true}", "browser: {timeout: 0}",
                     "browser: {executable: 3}"):
            config.write_text(text)
            with self.subTest(text=text), self.assertRaises(ToolError):
                load_config(str(config))

    def test_no_key_reads_probe_then_requests_without_authorization(self):
        session = self.session()
        with patch.object(requests.Session, "request", side_effect=[response(), response()]) as raw, \
                patch.object(session, "_login") as login:
            session.request("GET", self.url)
        login.assert_not_called()
        self.assertEqual(raw.call_count, 2)
        self.assertNotIn("Authorization", session.headers)
        for call in raw.call_args_list:
            self.assertFalse(call.kwargs["allow_redirects"])
            self.assertNotIn("Authorization", call.kwargs.get("headers", {}))

    def test_no_key_login_happens_before_first_request(self):
        session = self.session()
        with patch.object(requests.Session, "request", side_effect=[response(302), response()]) as raw, \
                patch.object(session, "_login") as login:
            session.request("GET", self.url)
        login.assert_called_once_with("rules")
        self.assertEqual(raw.call_count, 2)

    def test_cli_prints_browser_probe_exception(self):
        detail = "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate"
        error = requests.exceptions.SSLError(detail)
        stderr = io.StringIO()
        with (
            patch.object(requests.Session, "request", side_effect=error),
            contextlib.redirect_stderr(stderr),
            self.assertRaises(SystemExit) as exit_status,
        ):
            run(lambda _: KibanaClient(self.connection).fetch_rules(), ["--workspace", str(self.root)])

        self.assertEqual(exit_status.exception.code, 1)
        self.assertEqual(
            stderr.getvalue(), f"ERROR: could not reach Kibana to verify the browser session: SSLError: {detail}\n",
        )

    def test_fleet_login_probes_fleet_instead_of_security_rules(self):
        session = self.session()
        fleet_url = self.connection.kibana_url + "/s/blue/api/fleet/agent_policies"
        with patch.object(requests.Session, "request", side_effect=[response(body={"items": [], "total": 0}), response()]) as raw:
            session.request("GET", fleet_url)
        self.assertTrue(raw.call_args_list[0].args[1].endswith("/s/blue/api/fleet/agent_policies"))
        self.assertEqual(raw.call_args_list[0].kwargs["params"], {"page": 1, "perPage": 1})

    def test_read_session_expiry_logs_in_and_retries_once(self):
        session = self.session()
        with patch.object(requests.Session, "request", side_effect=[response(), response(302), response()]) as raw, \
                patch.object(session, "_login") as login:
            session.request("GET", self.url)
        login.assert_called_once_with("rules")
        self.assertEqual(raw.call_count, 3)

    def test_read_only_export_can_retry_after_login(self):
        session = self.session()
        url = self.url.replace("_find", "_bulk_action")
        with patch.object(requests.Session, "request", side_effect=[response(), response(302), response()]) as raw, \
                patch.object(session, "_login") as login:
            session.request("POST", url, data=json.dumps({"action": "export"}))
        login.assert_called_once()
        self.assertEqual(sum(call.args[0] == "POST" for call in raw.call_args_list), 2)

    def test_write_session_expiry_stops_without_relogin_or_replay(self):
        session = self.session()
        with patch.object(requests.Session, "request", side_effect=[response(), response(401)]) as raw, \
                patch.object(session, "_login") as login, self.assertRaisesRegex(AuthenticationFailed, "write"):
            session.request("POST", self.url.replace("_find", "_bulk_action"), data='{"action":"enable"}')
        login.assert_not_called()
        self.assertEqual(sum(call.args[0] == "POST" for call in raw.call_args_list), 1)

    def test_caught_write_failure_cannot_resume_writes_in_a_later_batch(self):
        session = self.session()
        url = self.url.replace("_find", "_bulk_action")
        with patch.object(requests.Session, "request", side_effect=[response(), response(401)]) as raw, \
                patch.object(session, "_login") as login:
            for _ in range(2):
                with self.assertRaises(AuthenticationFailed):
                    session.request("POST", url, json={"action": "enable"})
        login.assert_not_called()
        self.assertEqual(sum(call.args[0] == "POST" for call in raw.call_args_list), 1)

    def test_key_write_denial_is_not_replayed_or_followed_by_another_batch(self):
        for status, error in ((401, AuthenticationFailed), (403, PermissionDenied)):
            session = ProxyAwareSession(replace(self.connection, api_key="secret-key"))
            with self.subTest(status=status), patch.object(requests.Session, "request", return_value=response(status)) as raw:
                with self.assertRaises(error):
                    session.request("PUT", self.url, json={"name": "first"})
                with self.assertRaises(AuthenticationFailed):
                    session.request("PUT", self.url, json={"name": "second"})
            raw.assert_called_once()

    def test_probe_permission_failure_is_not_an_infinite_login_loop(self):
        session = self.session()
        with patch.object(requests.Session, "request", return_value=response(403)), \
                patch.object(session, "_login") as login, self.assertRaises(PermissionDenied):
            session.request("GET", self.url)
        login.assert_not_called()

    def test_cross_origin_or_base_path_requests_are_rejected_before_network(self):
        session = self.session()
        for url in ("https://evil.example/api", "http://kb.example/base/api", "https://kb.example/other/api"):
            with self.subTest(url=url), patch.object(requests.Session, "request") as raw, self.assertRaises(AuthenticationFailed):
                session.request("GET", url)
            raw.assert_not_called()

    def test_browser_mode_does_not_send_any_authorization_header(self):
        session = self.session()
        with patch.object(requests.Session, "request") as raw, self.assertRaises(AuthenticationFailed):
            session.request("GET", self.url, headers={"authorization": "ApiKey secret-key"})
        raw.assert_not_called()

    def test_cookie_cache_is_private_scoped_and_reusable(self):
        session = self.session()
        session.cookies.set("sid", "private-cookie", domain="kb.example", path="/base", secure=True)
        session._save_cookies()
        self.assertEqual(session.cookie_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(session.directory.stat().st_mode & 0o777, 0o700)
        resumed = self.session()
        self.assertEqual(resumed.cookies.get("sid"), "private-cookie")
        other = BrowserSession(replace(self.connection, kibana_url="https://other.example/base"), self.options)
        self.addCleanup(other.close)
        self.assertEqual(list(other.cookies), [])
        cookie = list(resumed.cookies)[0]
        self.assertEqual((cookie.domain, cookie.path, cookie.secure), ("kb.example", "/base", True))

    def test_key_requests_stay_noninteractive_until_proxy_login_is_detected(self):
        session = ProxyAwareSession(replace(self.connection, api_key="secret-key"))
        self.addCleanup(session.close)
        for status in (200, 401, 403):
            with self.subTest(status=status), patch.object(requests.Session, "request", return_value=response(status)) as raw, \
                    patch("detection_tooling.browser_auth.browser_session") as browser:
                self.assertEqual(session.request("GET", self.url).status_code, status)
            browser.assert_not_called()
            raw.assert_called_once()

    def test_keycloak_redirect_switches_to_cookie_session_without_key(self):
        session = ProxyAwareSession(replace(self.connection, api_key="secret-key"))
        self.addCleanup(session.close)
        browser = Mock()
        browser.request.return_value = response()
        with patch.object(requests.Session, "request", return_value=response(302, headers={
                "Location": "https://sso.example/realms/acme/protocol/openid-connect/auth"})), \
                patch("detection_tooling.browser_auth.browser_session", return_value=browser), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            session.request("GET", self.url, headers={"Authorization": "ApiKey secret-key", "kbn-xsrf": "test"})
        headers = browser.request.call_args.kwargs["headers"]
        self.assertNotIn("Authorization", headers)
        self.assertEqual(headers["kbn-xsrf"], "test")
        self.assertNotIn("secret-key", output.getvalue())
        self.assertNotIn("Authorization", browser.request.call_args.kwargs["headers"])

    def test_html_login_with_key_also_switches_to_browser(self):
        session = ProxyAwareSession(replace(self.connection, api_key="secret-key"))
        browser = Mock()
        with patch.object(requests.Session, "request", return_value=response(200, text="<html>login</html>",
                headers={"Content-Type": "text/html"})), \
                patch("detection_tooling.browser_auth.browser_session", return_value=browser), \
                contextlib.redirect_stdout(io.StringIO()):
            session.request("GET", self.url)
        browser.request.assert_called_once()

    def test_first_write_proxy_challenge_logs_in_but_never_replays_write(self):
        session = ProxyAwareSession(replace(self.connection, api_key="secret-key"))
        browser = Mock()
        with patch.object(requests.Session, "request", return_value=response(302, headers={"Location": "/oauth2/start"})) as raw, \
                patch("detection_tooling.browser_auth.browser_session", return_value=browser), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(AuthenticationFailed, "not repeated"):
            session.request("PUT", self.url, json={"enabled": True})
        raw.assert_called_once()
        browser.ensure_authenticated.assert_called_once_with("rules")
        browser.request.assert_not_called()

    def test_non_login_redirect_does_not_start_browser(self):
        session = ProxyAwareSession(replace(self.connection, api_key="secret-key"))
        with patch.object(requests.Session, "request", return_value=response(301, headers={"Location": "/new-base"})), \
                patch("detection_tooling.browser_auth.browser_session") as browser:
            self.assertEqual(session.request("GET", self.url).status_code, 301)
        browser.assert_not_called()

    def test_lightweight_and_fleet_clients_select_the_same_browser_session(self):
        session = Mock()
        session.request.side_effect = [response(body={"data": [], "total": 0}), response(body={"items": [], "total": 0})]
        config = Config(workspace=Workspace(self.root), kibana_url=self.connection.kibana_url, kibana_space="blue")
        with patch.dict(os.environ, {}, clear=True), \
                patch("detection_tooling.browser_auth.kibana_session", return_value=session) as factory:
            conn = ElasticConnection.from_config(config)
            self.assertEqual(KibanaClient(conn).fetch_rules(), {})
            self.assertEqual(fleet_client(config).agent_policies(), {})
        self.assertEqual(factory.call_count, 2)
        for call in session.request.call_args_list:
            self.assertNotIn("Authorization", call.kwargs["headers"])

    def test_direct_elasticsearch_does_not_receive_kibana_cookies_or_open_browser(self):
        conn = replace(self.connection, elasticsearch_url="https://es.example")
        with patch("detection_tooling.browser_auth.kibana_session") as browser, \
                self.assertRaisesRegex(AuthenticationFailed, "direct Elasticsearch"):
            ElasticsearchClient(conn).info()
        browser.assert_not_called()

    def test_bundled_chromium_is_preferred_over_system_browser(self):
        executable = self.root / "vendor/browsers/chromium-123/chrome-linux64/chrome"
        executable.parent.mkdir(parents=True)
        executable.touch()
        with patch("shutil.which", return_value="/usr/bin/chromium"):
            self.assertEqual(chromium_executable(self.root), str(executable))
        self.assertEqual(chromium_executable(self.root, executable), str(executable))

    def test_actual_login_waits_for_api_confirmation_and_only_copies_kibana_cookies(self):
        session = self.session()
        playwright = MagicMock()
        context, page = MagicMock(), MagicMock()
        playwright.chromium.launch_persistent_context.return_value = context
        context.pages = [page]
        page.is_closed.return_value = False
        context.cookies.return_value = [{"name": "sid", "value": "private-cookie", "domain": "kb.example",
                                         "path": "/base", "secure": True, "httpOnly": True, "expires": -1}]
        manager = MagicMock()
        manager.__enter__.return_value = playwright
        module = ModuleType("playwright.sync_api")
        module.sync_playwright = Mock(return_value=manager)
        with patch.dict("sys.modules", {"playwright.sync_api": module}), \
                patch.dict(os.environ, {"DISPLAY": ":test"}), patch.object(session, "_probe", return_value=True), \
                patch("detection_tooling.browser_auth.chromium_executable", return_value="/fixture/chromium"), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            session._login("rules")
        self.assertEqual(session.cookies.get("sid"), "private-cookie")
        self.assertNotIn("private-cookie", output.getvalue())
        self.assertTrue(all(url.startswith(self.connection.kibana_url) for url in context.cookies.call_args.args[0]))
        page.goto.assert_called_once()
        context.close.assert_called_once()

    def test_netrc_cannot_replace_cookie_or_api_key_authentication(self):
        sessions = [self.session(), ProxyAwareSession(replace(self.connection, api_key="secret-key"))]
        with patch("requests.sessions.get_netrc_auth") as netrc:
            for session in sessions:
                self.addCleanup(session.close)
                prepared = session.prepare_request(requests.Request("GET", self.url))
                if isinstance(session, BrowserSession):
                    self.assertNotIn("Authorization", prepared.headers)
                else:
                    self.assertEqual(prepared.headers["Authorization"], "ApiKey secret-key")
        netrc.assert_not_called()


if __name__ == "__main__":
    unittest.main()
