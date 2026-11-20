"""Interactive Kibana authentication using the user's normal browser login.

Browser state belongs to this application, never the user's regular browser
profile. Only cookies applicable to the configured Kibana are copied into the
HTTP session. Requests cannot leave that endpoint or follow login redirects.
"""

from __future__ import annotations

import atexit
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlsplit

import requests

from .connection import AuthenticationFailed, ConnectionFailed, PermissionDenied

if TYPE_CHECKING:
    from .connection import ElasticConnection


@dataclass(frozen=True)
class BrowserOptions:
    directory: Path
    executable: Path | None = None
    timeout: float = 300


def chromium_executable(root: Path, configured: Path | None = None) -> str | None:
    if configured is not None:
        if not configured.is_file():
            raise AuthenticationFailed(f"browser.executable does not exist: {configured}")
        return str(configured)
    for pattern in ("chromium-*/chrome-linux*/chrome", "chromium-*/chrome-win*/chrome.exe",
                    "chromium-*/chrome-mac*/Chromium.app/Contents/MacOS/Chromium"):
        matches = sorted((root / "vendor" / "browsers").glob(pattern), reverse=True)
        if matches:
            return str(matches[0])
    for name in ("chromium", "google-chrome", "google-chrome-stable", "chromium-browser"):
        if executable := shutil.which(name):
            return executable
    return None


def _origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    return parts.scheme, parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80)


def _within_endpoint(url: str, endpoint: str) -> bool:
    base, target = urlsplit(endpoint), urlsplit(url)
    return (_origin(url) == _origin(endpoint)
            and (target.path == base.path or target.path.startswith(base.path.rstrip("/") + "/")))


class _ExplicitAuthentication(requests.auth.AuthBase):
    """Do not replace the selected authentication with credentials from netrc."""

    def __call__(self, request):
        return request


def _login_response(response: requests.Response) -> bool:
    return (response.status_code in (301, 302, 303, 307, 308, 401)
            or (response.status_code == 200 and "text/html" in response.headers.get("Content-Type", "").lower())
            or (response.status_code == 403 and response.content.lstrip().startswith(b"<")))


def _proxy_login(response: requests.Response) -> bool:
    """A login challenge is distinct from a rejected API key or role."""
    if response.status_code in (301, 302, 303, 307, 308):
        location = response.headers.get("Location", "").lower()
        return any(marker in location for marker in ("login", "oauth", "openid", "/realms/", "saml", "keycloak", "/auth", "/authorize"))
    html = "html" in response.headers.get("Content-Type", "").lower()
    if response.status_code == 200 and html:
        return True
    return response.status_code in (401, 403) and html and any(
        marker in response.text[:8192].lower() for marker in ("keycloak", "login", "sign in", "oauth", "openid")
    )


def _read_only(method: str, url: str, options: dict[str, Any]) -> bool:
    if method.upper() in ("GET", "HEAD", "OPTIONS"):
        return True
    path = urlsplit(url).path
    if method.upper() != "POST":
        return False
    if path.endswith("/api/detection_engine/rules/_export"):
        return True
    if path.endswith("/api/detection_engine/rules/_bulk_action"):
        body = options.get("json", options.get("data"))
        if isinstance(body, (str, bytes)):
            try:
                body = json.loads(body)
            except ValueError:
                return False
        return isinstance(body, dict) and body.get("action") == "export"
    return False


class BrowserSession(requests.Session):
    """A cookie session with login before first use and no replay of writes."""

    def __init__(self, connection: ElasticConnection, options: BrowserOptions) -> None:
        super().__init__()
        self.auth = _ExplicitAuthentication()
        self.endpoint = connection.kibana_url or ""
        self.space = connection.kibana_space
        self.options = options
        self._ca_file: Path | None = None
        if isinstance(connection.ca_certs, str) and "-----BEGIN CERTIFICATE-----" in connection.ca_certs:
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as stream:
                stream.write(connection.ca_certs)
                self._ca_file = Path(stream.name)
            self.verify = str(self._ca_file)
        else:
            self.verify = str(connection.ca_certs) if connection.ca_certs is not None else connection.verify_tls
        self._ready = False
        self._write_blocked = False
        self._lock = threading.RLock()
        digest = hashlib.sha256(self.endpoint.encode()).hexdigest()[:24]
        self.directory = options.directory / digest
        self.cookie_file = self.directory / "cookies.json"
        self._load_cookies()

    @property
    def space_url(self) -> str:
        return self.endpoint + ("/s/" + quote(self.space, safe="") if self.space != "default" else "")

    def _load_cookies(self) -> None:
        try:
            data = json.loads(self.cookie_file.read_text(encoding="utf-8"))
            if data.get("endpoint") != self.endpoint or data.get("schema_version") != 1:
                return
            for cookie in data["cookies"]:
                self.cookies.set_cookie(requests.cookies.create_cookie(**cookie))
            self.cookies.clear_expired_cookies()
        except FileNotFoundError:
            pass
        except (ValueError, TypeError, KeyError, AttributeError):
            self.cookies.clear()
        except OSError:
            raise AuthenticationFailed("could not read the browser session cache") from None

    def _save_cookies(self) -> None:
        data = {"schema_version": 1, "endpoint": self.endpoint, "cookies": [
            {"name": c.name, "value": c.value, "domain": c.domain, "path": c.path,
             "secure": c.secure, "expires": c.expires, "rest": c._rest}
            for c in self.cookies
        ]}
        temporary = None
        try:
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(self.directory, 0o700)
            with tempfile.NamedTemporaryFile("w", dir=self.directory, encoding="utf-8", delete=False) as stream:
                temporary = Path(stream.name)
                json.dump(data, stream)
            os.replace(temporary, self.cookie_file)
        except OSError:
            raise AuthenticationFailed("could not save the private browser session cache") from None
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def _probe(self, family: str) -> bool:
        path = "/api/fleet/agent_policies" if family == "fleet" else "/api/detection_engine/rules/_find"
        params = {"page": 1, "perPage" if family == "fleet" else "per_page": 1}
        try:
            response = super().request("GET", self.space_url + path, params=params,
                                       headers={"kbn-xsrf": "detection-tooling"},
                                       timeout=10, allow_redirects=False)
        except requests.RequestException as exc:
            raise ConnectionFailed(
                f"could not reach Kibana to verify the browser session: {type(exc).__name__}: {exc}"
            ) from None
        try:
            if _login_response(response):
                return False
            if response.status_code == 403:
                raise PermissionDenied("the browser user needs read access to " +
                                       ("Fleet agent policies" if family == "fleet" else "Security rules") +
                                       f" in Kibana space {self.space!r} (HTTP 403)")
            if response.status_code != 200:
                raise ConnectionFailed(f"Kibana browser login probe returned HTTP {response.status_code}; check kibana.url and space")
            try:
                body = response.json()
            except ValueError:
                return False
            key = "items" if family == "fleet" else "data"
            return isinstance(body, dict) and type(body.get("total")) is int and isinstance(body.get(key), list)
        finally:
            response.close()

    def _login(self, family: str) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            raise AuthenticationFailed("browser login needs Playwright; install detection-tooling[cli] or use a new airgap.py bundle") from None
        if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            raise AuthenticationFailed("interactive login needs a graphical desktop; run this command there or set an Elastic API key")
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.directory, 0o700)
        # The cache is inside <workspace>/.cache/browser-auth/<endpoint hash>.
        root = self.options.directory.parent.parent
        executable = chromium_executable(root, self.options.executable)
        print("Sign in to Kibana in the browser window, including any Keycloak login or MFA.", flush=True)
        try:
            with sync_playwright() as playwright:
                if executable is None and not Path(playwright.chromium.executable_path).is_file():
                    raise AuthenticationFailed("no Chromium/Chrome browser was found; install one, set browser.executable, or use an airgap.py prep bundle with Chromium")
                context = playwright.chromium.launch_persistent_context(
                    str(self.directory / "profile"), executable_path=executable,
                    headless=False, ignore_https_errors=self.verify is False,
                )
                try:
                    page = context.pages[0] if context.pages else context.new_page()
                    login_url = self.space_url + "/app/home"
                    try:
                        page.goto(login_url, wait_until="domcontentloaded", timeout=30000)
                    except Exception:
                        if page.is_closed():
                            raise AuthenticationFailed("browser login was cancelled") from None
                    deadline = time.monotonic() + self.options.timeout
                    while time.monotonic() < deadline:
                        if page.is_closed():
                            raise AuthenticationFailed("browser login was cancelled")
                        self.cookies.clear()
                        probe_path = "/api/fleet/agent_policies" if family == "fleet" else "/api/detection_engine/rules/_find"
                        for cookie in context.cookies([self.space_url + probe_path, login_url]):
                            self.cookies.set_cookie(requests.cookies.create_cookie(
                                name=cookie["name"], value=cookie["value"], domain=cookie["domain"],
                                path=cookie["path"], secure=cookie["secure"],
                                expires=int(cookie["expires"]) if cookie.get("expires", -1) > 0 else None,
                                rest={"HttpOnly": cookie.get("httpOnly", False)},
                            ))
                        if self._probe(family):
                            self._save_cookies()
                            print("Browser login complete. Continuing with your Kibana session.", flush=True)
                            return
                        page.wait_for_timeout(500)
                    raise AuthenticationFailed("browser login timed out; rerun and complete the Kibana login")
                finally:
                    context.close()
        except (AuthenticationFailed, ConnectionFailed):
            raise
        except Exception:
            raise AuthenticationFailed("could not complete browser login; check Chromium/Chrome, browser.executable and desktop access") from None

    def ensure_authenticated(self, family: str) -> None:
        with self._lock:
            if not self._ready:
                if not self._probe(family):
                    self._login(family)
                self._ready = True

    def close(self) -> None:
        super().close()
        if self._ca_file is not None:
            self._ca_file.unlink(missing_ok=True)

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        target = urlsplit(url)
        if not _within_endpoint(url, self.endpoint):
            raise AuthenticationFailed("browser session requests must stay within the configured Kibana endpoint")
        if ("Authorization" in self.headers or any(key.lower() == "authorization" for key in kwargs.get("headers", {}))
                or kwargs.get("auth") is not None):
            raise AuthenticationFailed("browser session authentication cannot be combined with an Authorization header")
        kwargs["allow_redirects"] = False
        kwargs.setdefault("timeout", 30)
        family = "fleet" if "/api/fleet/" in target.path else "rules"
        with self._lock:
            read_only = _read_only(method, url, kwargs)
            if self._write_blocked and not read_only:
                raise AuthenticationFailed("writes remain stopped after an authentication failure; rerun push to log in and review the remaining changes")
            self.ensure_authenticated(family)
            response = super().request(method, url, **kwargs)
            if response.status_code == 403 and not _login_response(response) and not read_only:
                self._write_blocked = True
                response.close()
                raise PermissionDenied("Kibana denied the write (HTTP 403); writes stopped, rerun after checking permissions")
            if _login_response(response):
                self._ready = False
                response.close()
                if not read_only:
                    self._write_blocked = True
                    raise AuthenticationFailed("browser session expired during a write; push stopped. Rerun to log in and review the remaining changes")
                self._login(family)
                self._ready = True
                response = super().request(method, url, **kwargs)
                if _login_response(response):
                    self._ready = False
                    response.close()
                    raise AuthenticationFailed("Kibana still requests login after browser authentication")
            self._save_cookies()
            return response


class ProxyAwareSession(requests.Session):
    """Use the API key unless a proxy requires a browser login."""

    def __init__(self, connection: ElasticConnection) -> None:
        super().__init__()
        self.auth = _ExplicitAuthentication()
        self.connection = connection
        self.verify = str(connection.ca_certs) if connection.ca_certs is not None else connection.verify_tls
        self.headers["Authorization"] = f"ApiKey {connection.api_key}"
        self.browser: BrowserSession | None = None
        self._write_blocked = False

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        if not _within_endpoint(url, self.connection.kibana_url or ""):
            raise AuthenticationFailed("Kibana authentication requests must stay on the configured origin")
        kwargs["allow_redirects"] = False
        kwargs.setdefault("timeout", self.connection.timeout)
        read_only = _read_only(method, url, kwargs)
        if self._write_blocked and not read_only:
            raise AuthenticationFailed("writes remain stopped after an authentication failure; rerun push to review the changes")
        if self.browser is None:
            response = super().request(method, url, **kwargs)
            if not _proxy_login(response):
                if response.status_code in (401, 403) and not read_only:
                    self._write_blocked = True
                    status = response.status_code
                    response.close()
                    error = AuthenticationFailed if status == 401 else PermissionDenied
                    raise error(f"Kibana rejected the write (HTTP {status}); writes stopped, the request was not repeated")
                return response
            response.close()
            print("Kibana's login proxy requires a browser session. Switching to interactive authentication.", flush=True)
            self.browser = browser_session(self.connection)
            if not read_only:
                self._write_blocked = True
                family = "fleet" if "/api/fleet/" in urlsplit(url).path else "rules"
                self.browser.ensure_authenticated(family)
                self.browser._write_blocked = True
                raise AuthenticationFailed("browser login complete; the original write was not repeated. Rerun push to review the changes")
        # The authenticated user session replaces the Kibana API key on this
        # route. Elasticsearch connections retain their original credentials.
        headers = {key: value for key, value in self.headers.items() if key.lower() != "authorization"}
        headers.update({key: value for key, value in kwargs.pop("headers", {}).items() if key.lower() != "authorization"})
        return self.browser.request(method, url, headers=headers, **kwargs)


_sessions: dict[tuple[Any, ...], requests.Session] = {}


def browser_session(connection: ElasticConnection) -> BrowserSession:
    if connection.browser_auth is None:
        raise AuthenticationFailed("no browser authentication settings were supplied")
    options = connection.browser_auth
    key = ("browser", connection.kibana_url, connection.kibana_space, options, connection.verify_tls, str(connection.ca_certs))
    if key not in _sessions:
        _sessions[key] = BrowserSession(connection, options)
    return _sessions[key]


def kibana_session(connection: ElasticConnection) -> requests.Session:
    if not connection.api_key:
        return browser_session(connection)
    key = ("api_key", connection.kibana_url, connection.kibana_space, connection.browser_auth,
           connection.verify_tls, str(connection.ca_certs), hashlib.sha256(connection.api_key.encode()).hexdigest())
    if key not in _sessions:
        _sessions[key] = ProxyAwareSession(connection)
    return _sessions[key]


def close_browser_sessions() -> None:
    for session in _sessions.values():
        session.close()
    _sessions.clear()


atexit.register(close_browser_sessions)
