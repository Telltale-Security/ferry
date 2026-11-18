"""Connection settings and failures shared by the lightweight Elastic clients.

Constructing settings performs no I/O. API keys come from the caller or the
process environment; this module never reads a .env file.
"""

from __future__ import annotations

import base64
import binascii
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from . import ToolError

if TYPE_CHECKING:
    from .config import Config
    from .browser_auth import BrowserOptions


class ConnectionFailed(ToolError):
    """An Elastic endpoint could not be reached or returned an HTTP failure."""


class AuthenticationFailed(ConnectionFailed):
    """The endpoint rejected the supplied credentials (HTTP 401)."""


class PermissionDenied(ConnectionFailed):
    """The caller lacks the privilege required by an operation (HTTP 403)."""


class IncompleteResponse(ConnectionFailed):
    """An endpoint returned a malformed, partial or ambiguous response."""


class TLSFailure(ConnectionFailed):
    """TLS negotiation or certificate verification failed."""


def _url(value: str | None, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty HTTP or HTTPS URL")
    value = value.strip().rstrip("/")
    try:
        parsed = urlsplit(value)
        parsed.port
    except ValueError:
        raise ValueError(f"{name} must use a valid host and port") from None
    if (parsed.scheme not in ("http", "https") or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment):
        raise ValueError(f"{name} must be an HTTP or HTTPS URL without credentials, query or fragment")
    return value


def decode_cloud_id(cloud_id: str) -> tuple[str | None, str | None]:
    """Return Elasticsearch and Kibana URLs from Elastic's encoded Cloud ID.

    The optional label precedes a colon. The encoded payload is
    ``host[:port]$elasticsearch-id[$kibana-id]``; its default HTTPS port is 443.
    An empty service ID means that endpoint was not included.
    """
    try:
        if not isinstance(cloud_id, str) or not cloud_id.strip():
            raise ValueError
        encoded = cloud_id.strip().split(":", 1)[-1]
        payload = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True).decode("utf-8")
        parts = payload.split("$")
        if len(parts) not in (2, 3):
            raise ValueError
        host, elastic_id = parts[:2]
        kibana_id = parts[2] if len(parts) == 3 else ""
        if not host or any(char.isspace() for char in payload):
            raise ValueError
        host_url = _url(f"https://{host}", "Cloud ID host")
        parsed = urlsplit(host_url)
        if parsed.path:
            raise ValueError
        for service in (elastic_id, kibana_id):
            if service and any(char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-." for char in service):
                raise ValueError
        elastic = _url(f"https://{elastic_id}.{host}", "Cloud ID Elasticsearch URL") if elastic_id else None
        kibana = _url(f"https://{kibana_id}.{host}", "Cloud ID Kibana URL") if kibana_id else None
        if elastic is None and kibana is None:
            raise ValueError
        return elastic, kibana
    except (ValueError, UnicodeError, binascii.Error):
        raise ValueError("invalid Elastic Cloud ID") from None


@dataclass(frozen=True)
class ElasticConnection:
    """Explicit connection details, independent of the CLI and Elastic SDKs."""

    kibana_url: str | None = None
    kibana_space: str = "default"
    elasticsearch_url: str | None = None
    cloud_id: str | None = None
    api_key: str | None = field(default=None, repr=False)
    verify_tls: bool = True
    ca_certs: str | Path | None = None
    timeout: float = 30.0
    browser_auth: BrowserOptions | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        elastic, kibana = self.elasticsearch_url, self.kibana_url
        if self.cloud_id and (elastic is None or kibana is None):
            cloud_elastic, cloud_kibana = decode_cloud_id(self.cloud_id)
            elastic, kibana = elastic or cloud_elastic, kibana or cloud_kibana
        object.__setattr__(self, "elasticsearch_url", _url(elastic, "elasticsearch_url"))
        object.__setattr__(self, "kibana_url", _url(kibana, "kibana_url"))
        space = self.kibana_space or "default"
        if not isinstance(space, str) or not space.strip():
            raise ValueError("kibana_space must be a non-empty string")
        object.__setattr__(self, "kibana_space", space.strip())
        if type(self.verify_tls) is not bool:
            raise ValueError("verify_tls must be true or false")
        if (type(self.timeout) not in (int, float) or not math.isfinite(self.timeout)
                or self.timeout <= 0):
            raise ValueError("timeout must be a positive number of seconds")
        if self.api_key is not None:
            if not isinstance(self.api_key, str) or any(
                    char.isspace() or ord(char) < 32 or ord(char) == 127 for char in self.api_key):
                raise ValueError("api_key must be a token without whitespace or control characters")
            object.__setattr__(self, "api_key", self.api_key or None)
        if self.ca_certs is not None and not isinstance(self.ca_certs, (str, Path)):
            raise ValueError("ca_certs must be a certificate path or PEM text")

    @classmethod
    def from_config(cls, config: Config) -> ElasticConnection:
        """Use the CLI's already-loaded configuration without reading files."""
        browser_auth = None
        if getattr(config, "workspace", None) is not None:
            from .browser_auth import BrowserOptions

            settings = getattr(config, "browser", None)
            browser_auth = BrowserOptions(
                directory=config.workspace.root / ".cache" / "browser-auth",
                executable=getattr(settings, "executable", None),
                timeout=getattr(settings, "timeout", 300),
            )
        return cls(
            kibana_url=config.kibana_url, kibana_space=config.kibana_space or "default",
            elasticsearch_url=config.elasticsearch_url, cloud_id=config.cloud_id,
            api_key=config.api_key, verify_tls=not config.ignore_ssl_errors,
            ca_certs=getattr(config, "ca_certs", None),
            browser_auth=browser_auth,
        )

    @classmethod
    def from_env(cls, prefix: str = "") -> ElasticConnection:
        """Read connection variables from the current process environment.

        ``prefix="ACME_"`` selects ``ACME_KIBANA_URL``,
        ``ACME_ELASTICSEARCH_URL``, ``ACME_ELASTIC_CLOUD_ID``,
        ``ACME_ELASTIC_API_KEY``, ``ACME_KIBANA_SPACE``,
        ``ACME_IGNORE_SSL_ERRORS``, ``ACME_ELASTIC_CA_CERTS`` and
        ``ACME_ELASTIC_TIMEOUT``. Unprefixed variables are never fallbacks.
        """
        def value(name: str) -> str | None:
            return os.environ.get(prefix + name, "").strip() or None

        ignored = value("IGNORE_SSL_ERRORS")
        if ignored is not None and ignored.lower() not in ("1", "true", "yes", "0", "false", "no"):
            raise ValueError(f"{prefix}IGNORE_SSL_ERRORS must be true or false")
        timeout = value("ELASTIC_TIMEOUT")
        try:
            seconds = float(timeout) if timeout else 30.0
        except ValueError:
            raise ValueError(f"{prefix}ELASTIC_TIMEOUT must be a positive number of seconds") from None
        return cls(
            kibana_url=value("KIBANA_URL"), kibana_space=value("KIBANA_SPACE") or "default",
            elasticsearch_url=value("ELASTICSEARCH_URL"), cloud_id=value("ELASTIC_CLOUD_ID"),
            api_key=value("ELASTIC_API_KEY"), verify_tls=(ignored or "").lower() not in ("1", "true", "yes"),
            ca_certs=value("ELASTIC_CA_CERTS"), timeout=seconds,
        )
