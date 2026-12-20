"""Small, space-aware Fleet policy API client.

Only explicit policy creates and updates, and package installs, write to
Kibana. Listing installed packages reads Fleet's local installation records and
never queries the package registry; installing one has Kibana download it from
its registry. Response validation rejects incomplete snapshots before callers
plan policy changes.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from typing import Any, TYPE_CHECKING
from urllib.parse import quote

from . import ToolError
from .client import KibanaClient
from .connection import ElasticConnection, IncompleteResponse

if TYPE_CHECKING:
    from .config import Config

PAGE_SIZE = 1000
# Installing a package also installs its index templates, pipelines,
# dashboards and documentation, which can take Kibana minutes.
INSTALL_TIMEOUT = 300.0


class FleetClient(KibanaClient):
    """Fleet agent/integration policy operations in one configured space."""

    @property
    def fleet_path(self) -> str:
        return self.space_path + "/api/fleet"

    def _privilege(self, write: bool = False) -> str:
        access = "write" if write else "read"
        return f"Fleet and Integrations {access} access in space {self.connection.kibana_space!r}"

    @staticmethod
    def _text(value: Any) -> bool:
        return isinstance(value, str) and bool(value.strip())

    def _resource(self, item: Any, *, policy: str | None = None,
                  expected_id: str | None = None, expected_name: str | None = None) -> dict[str, Any]:
        if not isinstance(item, dict) or not self._text(item.get("id")):
            raise IncompleteResponse("Fleet returned a resource without a valid id")
        if policy and not self._text(item.get("name")):
            raise IncompleteResponse("Fleet returned a policy without a valid name")
        if expected_id is not None and item["id"] != expected_id:
            raise IncompleteResponse("Fleet returned a different policy identity")
        if expected_name is not None and item.get("name") != expected_name:
            raise IncompleteResponse("Fleet returned a different policy name")
        if policy == "package":
            package = item.get("package")
            if not isinstance(package, dict) or not all(self._text(package.get(key)) for key in ("name", "version")):
                raise IncompleteResponse("Fleet returned an integration policy without a valid package")
            if type(item.get("enabled")) is not bool or not isinstance(item.get("inputs"), list):
                raise IncompleteResponse("Fleet returned an integration policy without enabled state or inputs")
            ids = item.get("policy_ids")
            if ids is not None:
                if not isinstance(ids, list) or not ids or not all(self._text(value) for value in ids):
                    raise IncompleteResponse("Fleet returned invalid integration policy memberships")
                if len(set(ids)) != len(ids):
                    raise IncompleteResponse("Fleet returned duplicate integration policy memberships")
            elif not self._text(item.get("policy_id")):
                raise IncompleteResponse("Fleet returned an integration policy without agent policy membership")
        return copy.deepcopy(item)

    def _items(self, body: dict[str, Any], label: str, *, page: int | None = None) -> tuple[list[Any], int]:
        items, total = body.get("items"), body.get("total")
        if not isinstance(items, list) or type(total) is not int or total < 0:
            raise IncompleteResponse(f"Fleet returned {label} without valid items and total")
        if page is not None and "page" in body and (type(body["page"]) is not int or body["page"] != page):
            raise IncompleteResponse(f"Fleet returned an unexpected {label} page number")
        if "perPage" in body and (type(body["perPage"]) is not int or body["perPage"] <= 0
                                  or len(items) > body["perPage"]):
            raise IncompleteResponse(f"Fleet returned an invalid {label} page size")
        return items, total

    def _paged_policies(self, kind: str) -> dict[str, dict[str, Any]]:
        policies: dict[str, dict[str, Any]] = {}
        total: int | None = None
        page = 1
        while True:
            body = self._request(
                "GET", self.fleet_path + f"/{kind}_policies", privilege=self._privilege(),
                params={"page": page, "perPage": PAGE_SIZE, "sortField": "name",
                        "sortOrder": "asc", "format": "legacy"},
            )
            items, count = self._items(body, f"{kind} policies", page=page)
            if total is not None and total != count:
                raise IncompleteResponse(f"Fleet {kind} policy total changed during pagination")
            total = count
            for raw in items:
                item = self._resource(raw, policy=kind)
                if item["id"] in policies:
                    raise IncompleteResponse(f"Fleet returned duplicate {kind} policy ids")
                policies[item["id"]] = item
            if len(policies) > total or (len(policies) < total and not items):
                raise IncompleteResponse(f"Fleet returned an incomplete {kind} policy list")
            if len(policies) == total:
                return policies
            page += 1

    def agent_policies(self) -> dict[str, dict[str, Any]]:
        return self._paged_policies("agent")

    def package_policies(self) -> dict[str, dict[str, Any]]:
        return self._paged_policies("package")

    def _all_resources(self, endpoint: str) -> dict[str, dict[str, Any]]:
        body = self._request("GET", self.fleet_path + "/" + endpoint, privilege=self._privilege())
        items, total = self._items(body, endpoint, page=1)
        resources: dict[str, dict[str, Any]] = {}
        for raw in items:
            item = self._resource(raw)
            if item["id"] in resources:
                raise IncompleteResponse(f"Fleet returned duplicate {endpoint} ids")
            resources[item["id"]] = item
        # These endpoints expose no page query parameter. A truncated response
        # must not silently turn a valid destination reference into a missing one.
        if len(resources) != total:
            raise IncompleteResponse(f"Fleet returned an incomplete {endpoint} list")
        return resources

    def outputs(self) -> dict[str, dict[str, Any]]:
        return self._all_resources("outputs")

    def fleet_server_hosts(self) -> dict[str, dict[str, Any]]:
        return self._all_resources("fleet_server_hosts")

    def download_sources(self) -> dict[str, dict[str, Any]]:
        return self._all_resources("agent_download_sources")

    def installed_packages(self) -> dict[str, dict[str, Any]]:
        """Read installed packages without asking Kibana to contact its registry."""
        packages: dict[str, dict[str, Any]] = {}
        total: int | None = None
        cursor: list[Any] | None = None
        seen_cursors: set[tuple[Any, ...]] = set()
        while True:
            params: dict[str, Any] = {"perPage": PAGE_SIZE, "sortOrder": "asc"}
            if cursor is not None:
                # Kibana's query schema parses this array from one JSON value,
                # including the single-element cursors returned by Fleet.
                params["searchAfter"] = json.dumps(cursor, separators=(",", ":"))
            body = self._request("GET", self.fleet_path + "/epm/packages/installed",
                                 privilege=self._privilege(), params=params)
            items, count = self._items(body, "installed packages")
            if total is not None and total != count:
                raise IncompleteResponse("Fleet installed package total changed during pagination")
            total = count
            for raw in items:
                if not isinstance(raw, dict) or not all(self._text(raw.get(key)) for key in ("name", "version")):
                    raise IncompleteResponse("Fleet returned an installed package without name or version")
                if raw["name"] in packages:
                    raise IncompleteResponse("Fleet returned duplicate installed package names")
                packages[raw["name"]] = copy.deepcopy(raw)
            if len(packages) > total or (len(packages) < total and not items):
                raise IncompleteResponse("Fleet returned an incomplete installed package list")
            if len(packages) == total:
                return packages
            cursor = body.get("searchAfter")
            if (not isinstance(cursor, list) or not cursor
                    or any(type(value) not in (str, int, float, bool) for value in cursor)):
                raise IncompleteResponse("Fleet omitted the installed package pagination cursor")
            key = tuple(cursor)
            if key in seen_cursors:
                raise IncompleteResponse("Fleet repeated the installed package pagination cursor")
            seen_cursors.add(key)

    def install_package(self, name: str, version: str) -> None:
        """Install one exact package version from Kibana's package registry.

        Never forced: Fleet refuses to reinstall or downgrade a package this way.
        """
        path = self.fleet_path + "/epm/packages/" + self._identity(name) + "/" + self._identity(version)
        self._request("POST", path, privilege=self._privilege(write=True), json={"force": False},
                      timeout=max(self.connection.timeout, INSTALL_TIMEOUT))

    def package_status(self, name: str, version: str) -> str | None:
        """Fleet's install status of one package version, such as installing or installed."""
        path = self.fleet_path + "/epm/packages/" + self._identity(name) + "/" + self._identity(version)
        body = self._request("GET", path, privilege=self._privilege())
        item = body.get("item")
        if not isinstance(item, dict):
            raise IncompleteResponse("Fleet returned a package without its details")
        info = item.get("installationInfo") if isinstance(item.get("installationInfo"), dict) else {}
        if item.get("version") not in (None, version) and info.get("version") not in (None, version):
            return "not_installed"  # another version
        status = info.get("install_status") or item.get("status")
        return status if isinstance(status, str) else None

    @staticmethod
    def _identity(value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("policy id must be a non-empty string")
        return quote(value, safe="")

    def _get_policy(self, kind: str, policy_id: str) -> dict[str, Any]:
        path = self.fleet_path + f"/{kind}_policies/" + self._identity(policy_id)
        body = self._request("GET", path, privilege=self._privilege(), params={"format": "legacy"})
        return self._resource(body.get("item"), policy=kind, expected_id=policy_id)

    def get_agent_policy(self, policy_id: str) -> dict[str, Any]:
        return self._get_policy("agent", policy_id)

    def get_package_policy(self, policy_id: str) -> dict[str, Any]:
        return self._get_policy("package", policy_id)

    def _write_policy(self, kind: str, payload: Mapping[str, Any], policy_id: str | None = None) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ValueError("policy body must be a mapping")
        path = self.fleet_path + f"/{kind}_policies"
        method = "POST" if policy_id is None else "PUT"
        if policy_id is not None:
            path += "/" + self._identity(policy_id)
        params = {"format": "legacy"}
        if kind == "agent" and policy_id is None:
            # The profile, not create-time defaults, selects integrations.
            params = {"sys_monitoring": "false"}
        body = self._request(method, path, privilege=self._privilege(write=True),
                             params=params, json=copy.deepcopy(dict(payload)))
        return self._resource(body.get("item"), policy=kind,
                              expected_id=policy_id or payload.get("id"), expected_name=payload.get("name"))

    def create_agent_policy(self, body: Mapping[str, Any]) -> dict[str, Any]:
        return self._write_policy("agent", body)

    def update_agent_policy(self, policy_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        return self._write_policy("agent", body, policy_id)

    def create_package_policy(self, body: Mapping[str, Any]) -> dict[str, Any]:
        return self._write_policy("package", body)

    def update_package_policy(self, policy_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        return self._write_policy("package", body, policy_id)


def fleet_client(config: Config, *, session: Any = None) -> FleetClient:
    """Adapt already-loaded CLI config without loading the detection-rules SDK."""
    try:
        return FleetClient(ElasticConnection.from_config(config), session=session)
    except ValueError as exc:
        raise ToolError(str(exc)) from None
