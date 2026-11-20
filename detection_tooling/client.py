"""Read Kibana and Elasticsearch over HTTP without the Elastic SDKs.

Clients return ordinary mappings. They do not load detection-rules, modify
process import paths, print messages, or read configuration files.
"""

from __future__ import annotations

import json
import tempfile
from collections.abc import Mapping, Sequence
from contextlib import contextmanager
from dataclasses import replace
from typing import Any, Iterator
from urllib.parse import quote

import requests

from .connection import (
    AuthenticationFailed, ConnectionFailed, ElasticConnection, IncompleteResponse,
    PermissionDenied, TLSFailure,
)

FIND_PAGE_SIZE = 1000


class _ReadClient:
    service = "Elastic"
    endpoint_attribute = ""

    def __init__(self, connection: ElasticConnection, *, session: Any = None) -> None:
        self.connection = connection
        self.endpoint = getattr(connection, self.endpoint_attribute)
        if not self.endpoint:
            raise ConnectionFailed(f"no {self.service} URL was supplied")
        # With no injected session requests owns and closes a session per call.
        # No shared mutable Session state is needed by concurrent field-cap calls.
        self._session = session

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self) -> None:
        """No persistent HTTP session is owned by the client."""

    def _safe(self, text: str) -> str:
        """Keep echoed keys out of endpoint, privilege and malformed-rule errors."""
        key = self.connection.api_key
        return text.replace(key, "***") if key else text

    @contextmanager
    def _verification(self) -> Iterator[bool | str]:
        if not self.connection.verify_tls:
            yield False
        elif isinstance(self.connection.ca_certs, str) and "-----BEGIN CERTIFICATE-----" in self.connection.ca_certs:
            # requests accepts a CA file, not PEM text. Keep the private temporary
            # file for this request only; construction/import never writes files.
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".pem") as stream:
                stream.write(self.connection.ca_certs)
                stream.flush()
                yield stream.name
        else:
            yield str(self.connection.ca_certs) if self.connection.ca_certs is not None else True

    def _request(self, method: str, path: str, *, privilege: str, list_body: bool = False,
                 **kwargs: Any) -> dict[str, Any]:
        """One request; ``list_body`` also accepts a JSON list, which a few Kibana APIs return."""
        session = self._session
        if self.service == "Kibana" and self.connection.browser_auth is not None and session is None:
            from .browser_auth import kibana_session

            session = kibana_session(self.connection)
        if not self.connection.api_key and not (self.service == "Kibana" and self.connection.browser_auth is not None):
            message = ("direct Elasticsearch requests need an Elastic API key; "
                       "the Kibana browser session cannot authenticate them" if self.service == "Elasticsearch"
                       else f"no API key or browser login was supplied for {self.service}")
            raise AuthenticationFailed(message)
        headers = {"Accept": "application/json"}
        if self.connection.api_key:
            headers["Authorization"] = f"ApiKey {self.connection.api_key}"
        if self.service == "Kibana":
            headers["kbn-xsrf"] = "detection-tooling"
        headers.update(kwargs.pop("headers", {}))
        request = session.request if session is not None else requests.request
        response = None
        try:
            with self._verification() as verify:
                response = request(
                    method, self.endpoint + path, headers=headers,
                    timeout=kwargs.pop("timeout", self.connection.timeout), verify=verify,
                    allow_redirects=False, **kwargs,
                )
            status = response.status_code
            if status == 401:
                raise AuthenticationFailed(f"{self.service} rejected the API key (HTTP 401)")
            if status == 403:
                raise PermissionDenied(self._safe(f"{self.service} permission denied: requires {privilege} (HTTP 403)"))
            if 300 <= status < 400:
                raise ConnectionFailed(f"{self.service} redirected the request; use its final endpoint URL")
            if not 200 <= status < 300:
                raise ConnectionFailed(f"{self.service} request failed (HTTP {status})")
            try:
                body = response.json()
            except (ValueError, requests.exceptions.JSONDecodeError):
                raise IncompleteResponse(f"{self.service} returned invalid JSON") from None
            if not isinstance(body, dict) and not (list_body and isinstance(body, list)):
                raise IncompleteResponse(f"{self.service} returned a response without an object body")
            return body
        except requests.exceptions.SSLError:
            raise TLSFailure(self._safe(f"TLS verification failed for {self.service} at {self.endpoint}")) from None
        except requests.exceptions.RequestException as exc:
            # Exception text can contain headers and server-controlled content.
            # Report its type and endpoint, never the API key or response body.
            raise ConnectionFailed(self._safe(
                f"could not connect to {self.service} at {self.endpoint} ({type(exc).__name__})")) from None
        except OSError:
            raise TLSFailure(f"could not read the TLS CA certificates for {self.service}") from None
        finally:
            if response is not None:
                response.close()


class KibanaClient(_ReadClient):
    """Read detection rules and status in one Kibana space."""

    service = "Kibana"
    endpoint_attribute = "kibana_url"

    @property
    def space_path(self) -> str:
        return f"/s/{quote(self.connection.kibana_space, safe='')}"

    @property
    def rules_read_privilege(self) -> str:
        return f"Security rules read access in space {self.connection.kibana_space!r}"

    def _find_page(self, page: int, per_page: int, *, enabled_only: bool = False) -> dict[str, Any]:
        # Without a sort, running rules reorder the listing between pages as
        # Kibana records each execution, so pages overlap and skip rules.
        # Names are unique among Elastic's rules; Elastic's library sorts the
        # same way, as rule IDs are no valid sort field.
        params: dict[str, Any] = {"page": page, "per_page": per_page, "sort_field": "name", "sort_order": "asc"}
        if enabled_only:
            params["filter"] = "alert.attributes.enabled:true"
        body = self._request(
            "GET", self.space_path + "/api/detection_engine/rules/_find",
            params=params, privilege=self.rules_read_privilege,
        )
        if type(body.get("total")) is not int or body["total"] < 0 or not isinstance(body.get("data"), list):
            raise IncompleteResponse("Kibana returned a rule page without a valid total and data list")
        if "page" in body and (type(body["page"]) is not int or body["page"] != page):
            raise IncompleteResponse("Kibana returned an unexpected rule page number")
        return body

    def fetch_rules(self, *, enabled_only: bool = False) -> dict[str, dict[str, Any]]:
        """Read every rule, rejecting partial or ambiguous snapshots."""
        rules: dict[str, dict[str, Any]] = {}
        page, total = 1, None
        while True:
            body = self._find_page(page, FIND_PAGE_SIZE, enabled_only=enabled_only)
            if total is None:
                total = body["total"]
            elif total != body["total"]:
                raise IncompleteResponse("Kibana rule total changed during pagination")
            for resource in body["data"]:
                if not isinstance(resource, dict):
                    raise IncompleteResponse("Kibana returned a non-object rule")
                rule_id = resource.get("rule_id")
                if not isinstance(rule_id, str) or not rule_id.strip():
                    raise IncompleteResponse("Kibana returned a rule without a valid rule_id")
                if rule_id in rules:
                    raise IncompleteResponse(self._safe(f"Kibana returned duplicate rule_id: {rule_id}"))
                if type(resource.get("enabled")) is not bool:
                    raise IncompleteResponse(self._safe(f"Kibana rule {rule_id} has no boolean enabled state"))
                rules[rule_id] = dict(resource)
            if len(rules) > total or (len(rules) < total and not body["data"]):
                raise IncompleteResponse(f"incomplete Kibana rule list: expected {total} rules, received {len(rules)}")
            if len(rules) == total:
                return rules
            page += 1

    def fetch_enabled_rules(self) -> list[dict[str, Any]]:
        return [rule for rule in self.fetch_rules(enabled_only=True).values() if rule["enabled"]]

    def status(self) -> str:
        body = self._request("GET", "/api/status", privilege="Kibana status access")
        version = body.get("version")
        number = version.get("number") if isinstance(version, dict) else None
        if not isinstance(number, str) or not number.strip():
            raise IncompleteResponse("Kibana status omitted its version number")
        return number

    def space(self) -> dict[str, Any]:
        """Read the selected space and refuse mismatched or malformed identities."""
        space_id = self.connection.kibana_space
        body = self._request(
            "GET", "/api/spaces/space/" + quote(space_id, safe=""),
            privilege=self._safe(f"read access to Kibana space {space_id!r}"),
        )
        if body.get("id") != space_id:
            raise IncompleteResponse("Kibana returned a missing or different space identity")
        return body

    def check_rules_read_privileges(self) -> bool:
        """Probe the rules-read endpoint in this space without requiring writes.

        The detection-engine privileges endpoint checks alert-index creation,
        which is a different privilege and is unsuitable for read-only keys.
        """
        body = self._find_page(1, 1)
        if (body["total"] > 0 and not body["data"]) or len(body["data"]) > body["total"]:
            raise IncompleteResponse("Kibana returned an incomplete rule-read privilege probe")
        return True


def _index_path(index: str | Sequence[str] | None) -> str:
    if index is None:
        return ""
    value = index if isinstance(index, str) else ",".join(index)
    if not value:
        raise ValueError("index must contain at least one index pattern")
    return "/" + quote(value, safe=",*:-_")


def _complete(body: dict[str, Any], service: str = "Elasticsearch") -> None:
    if body.get("timed_out") or body.get("terminated_early") or body.get("is_partial"):
        raise IncompleteResponse(f"{service} returned an incomplete or timed-out response")
    shards, clusters = body.get("_shards", {}), body.get("_clusters", {})
    if not isinstance(shards, dict) or not isinstance(clusters, dict):
        raise IncompleteResponse(f"{service} returned malformed shard or cluster results")
    if "total" in shards and (
            type(shards["total"]) is not int or type(shards.get("successful")) is not int
            or shards["successful"] != shards["total"]):
        raise IncompleteResponse(f"{service} returned incomplete search shard results")
    if (body.get("failures") or body.get("failed_indices")
            or shards.get("failed") or shards.get("failures")
            or any(clusters.get(status, 0) for status in ("skipped", "partial", "failed", "running"))):
        raise IncompleteResponse(f"{service} returned incomplete shard or index results")


class ElasticsearchClient(_ReadClient):
    """The read operations used by telemetry validation and collection probes."""

    service = "Elasticsearch"
    endpoint_attribute = "elasticsearch_url"

    def info(self) -> dict[str, Any]:
        """Read server information with a valid Elasticsearch version number."""
        body = self._request("GET", "/", privilege="Elasticsearch server information")
        version = body.get("version")
        number = version.get("number") if isinstance(version, dict) else None
        if not isinstance(number, str) or not number.strip():
            raise IncompleteResponse("Elasticsearch server information omitted its version number")
        return body

    def field_caps(self, *, index: str | Sequence[str], fields: str | Sequence[str],
                   allow_no_indices: bool = True, ignore_unavailable: bool = True,
                   include_unmapped: bool = True) -> dict[str, Any]:
        body = self._request(
            "POST", _index_path(index) + "/_field_caps",
            privilege=f"view_index_metadata on {index!r}",
            params={"allow_no_indices": str(allow_no_indices).lower(),
                    "ignore_unavailable": str(ignore_unavailable).lower(),
                    "include_unmapped": str(include_unmapped).lower()},
            json={"fields": fields.split(",") if isinstance(fields, str) else list(fields)},
        )
        _complete(body)
        if not isinstance(body.get("fields"), dict):
            raise IncompleteResponse("Elasticsearch omitted field capabilities")
        if any(not isinstance(types, dict) for types in body["fields"].values()):
            raise IncompleteResponse("Elasticsearch returned malformed field capabilities")
        return body

    def msearch(self, *, searches: Sequence[Mapping[str, Any]], max_concurrent_searches: int = 4,
                max_concurrent_shard_requests: int = 1) -> dict[str, Any]:
        if len(searches) % 2:
            raise ValueError("msearch requires alternating header and query objects")
        data = "".join(json.dumps(item, separators=(",", ":")) + "\n" for item in searches)
        body = self._request(
            "POST", "/_msearch", privilege="read on the queried indices",
            params={"max_concurrent_searches": max_concurrent_searches,
                    "max_concurrent_shard_requests": max_concurrent_shard_requests},
            data=data, headers={"Content-Type": "application/x-ndjson"},
        )
        responses = body.get("responses")
        if not isinstance(responses, list) or len(responses) != len(searches) // 2 or any(
                not isinstance(response, dict) for response in responses):
            raise IncompleteResponse("Elasticsearch returned an incomplete multi-search response")
        return body

    def esql(self, query: str, **options: Any) -> dict[str, Any]:
        body = self._request("POST", "/_query", privilege="read on the queried indices",
                             json={"query": query, **options})
        _complete(body)
        if not isinstance(body.get("columns"), list) or not isinstance(body.get("values"), list):
            raise IncompleteResponse("Elasticsearch omitted ES|QL columns or values")
        return body

    def search(self, index: str | Sequence[str], body: Mapping[str, Any]) -> dict[str, Any]:
        result = self._request(
            "POST", _index_path(index) + "/_search", privilege=f"read on {index!r}",
            params={"allow_partial_search_results": "false"}, json=dict(body),
        )
        _complete(result)
        if not isinstance(result.get("hits"), dict) or not isinstance(result["hits"].get("hits"), list):
            raise IncompleteResponse("Elasticsearch omitted search hits")
        return result

    def authenticate(self) -> dict[str, Any]:
        body = self._request("GET", "/_security/_authenticate", privilege="authentication")
        if not isinstance(body.get("username"), str) or not body["username"].strip():
            raise IncompleteResponse("Elasticsearch omitted the authenticated username")
        return body

    def has_privileges(self, indices: str | Sequence[str], *,
                       privileges: Sequence[str] = ("read", "view_index_metadata")) -> dict[str, Any]:
        names = [indices] if isinstance(indices, str) else list(indices)
        body = self._request(
            "POST", "/_security/user/_has_privileges", privilege="checking the caller's own privileges",
            json={"index": [{"names": names, "privileges": list(privileges)}]},
        )
        if type(body.get("has_all_requested")) is not bool:
            raise IncompleteResponse("Elasticsearch omitted the privilege-check result")
        return body


def kibana_client(connection: ElasticConnection, *, session: Any = None) -> KibanaClient:
    return KibanaClient(connection, session=session)


def elasticsearch_client(connection: ElasticConnection, *, timeout: float | None = None,
                         session: Any = None) -> ElasticsearchClient:
    if timeout is not None:
        connection = replace(connection, timeout=timeout)
    return ElasticsearchClient(connection, session=session)


def _kibana(connection: ElasticConnection | KibanaClient) -> KibanaClient:
    return connection if isinstance(connection, KibanaClient) else KibanaClient(connection)


def fetch_rules(connection: ElasticConnection | KibanaClient) -> dict[str, dict[str, Any]]:
    return _kibana(connection).fetch_rules()


def fetch_enabled_rules(connection: ElasticConnection | KibanaClient) -> list[dict[str, Any]]:
    return _kibana(connection).fetch_enabled_rules()


def kibana_status(connection: ElasticConnection | KibanaClient) -> str:
    return _kibana(connection).status()


def check_rules_read_privileges(connection: ElasticConnection | KibanaClient) -> bool:
    return _kibana(connection).check_rules_read_privileges()
