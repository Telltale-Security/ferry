"""Kibana's machine learning job APIs, for the jobs of machine learning rules.

Kibana documents no public API to set up its ML modules or start jobs, so
this uses the internal ones Kibana's Security app calls (checked with Kibana
9.5); they may change between versions. Every call stays in the configured
space, so jobs are set up and found where its rules run.
"""

from __future__ import annotations

import copy
from typing import Any, TYPE_CHECKING
from urllib.parse import quote

from . import ToolError
from .connection import ElasticConnection, IncompleteResponse
from .fleet_client import FleetClient

if TYPE_CHECKING:
    from .config import Config

INTERNAL_HEADERS = {"elastic-api-version": "1", "x-elastic-internal-origin": "Kibana"}
# Setting up a module creates all of its jobs and datafeeds.
SETUP_TIMEOUT = 300.0


class MlClient(FleetClient):
    """ML module, job and datafeed operations in one space, plus Fleet's package installs."""

    @property
    def ml_path(self) -> str:
        return self.space_path + "/internal/ml"

    def _ml_privilege(self, write: bool = False) -> str:
        access = "All" if write else "Read"
        return (f"Machine Learning {access} access in space {self.connection.kibana_space!r} "
                "and an Elastic license that includes machine learning")

    def _ml(self, method: str, path: str, *, write: bool = False, **kwargs: Any) -> Any:
        return self._request(method, self.ml_path + path, privilege=self._ml_privilege(write),
                             headers=dict(INTERNAL_HEADERS), **kwargs)

    def ml_modules(self) -> dict[str, dict[str, Any]]:
        """Every ML module Kibana knows, by id: its own and those installed integrations add."""
        body = self._ml("GET", "/modules/get_module", list_body=True)
        if not isinstance(body, list):
            raise IncompleteResponse("Kibana returned its ML modules without a list")
        modules: dict[str, dict[str, Any]] = {}
        for module in body:
            if not isinstance(module, dict) or not self._text(module.get("id")) \
                    or not isinstance(module.get("jobs"), list):
                raise IncompleteResponse("Kibana returned an ML module without an id or jobs")
            modules[module["id"]] = copy.deepcopy(module)
        return modules

    def job_summaries(self, job_ids: list[str]) -> dict[str, dict[str, Any]]:
        """The state of each of these jobs that exists, by id."""
        if not job_ids:
            return {}
        body = self._ml("POST", "/jobs/jobs_summary", json={"jobIds": list(job_ids)}, list_body=True)
        if not isinstance(body, list):
            raise IncompleteResponse("Kibana returned ML job summaries without a list")
        summaries = {}
        for summary in body:
            if not isinstance(summary, dict) or not self._text(summary.get("id")):
                raise IncompleteResponse("Kibana returned an ML job summary without an id")
            summaries[summary["id"]] = copy.deepcopy(summary)
        return {job_id: summary for job_id, summary in summaries.items() if job_id in job_ids}

    def setup_module(self, module_id: str, index_pattern: str) -> dict[str, Any]:
        """Create a module's jobs and datafeeds, closed and stopped, in this space."""
        body = self._ml(
            "POST", "/modules/setup/" + quote(module_id, safe=""), write=True,
            json={"prefix": "", "indexPatternName": index_pattern, "useDedicatedIndex": False,
                  "startDatafeed": False, "estimateModelMemory": True, "applyToAllSpaces": False},
            timeout=max(self.connection.timeout, SETUP_TIMEOUT),
        )
        if not isinstance(body, dict) or not isinstance(body.get("jobs"), list):
            raise IncompleteResponse(f"Kibana returned no job results for ML module {module_id}")
        return body

    def start_datafeeds(self, datafeed_ids: list[str], start_ms: int) -> dict[str, dict[str, Any]]:
        """Open the datafeeds' jobs and start the datafeeds from ``start_ms``; results by datafeed id."""
        body = self._ml("POST", "/jobs/force_start_datafeeds", write=True,
                        json={"datafeedIds": list(datafeed_ids), "start": start_ms},
                        timeout=max(self.connection.timeout, SETUP_TIMEOUT))
        if not isinstance(body, dict):
            raise IncompleteResponse("Kibana returned no datafeed results")
        return {key: value for key, value in body.items() if isinstance(value, dict)}

    def package_info(self, name: str) -> dict[str, Any]:
        """Fleet's details of a package's latest version, including its assets."""
        body = self._request("GET", self.fleet_path + "/epm/packages/" + quote(name, safe=""),
                             privilege=self._privilege())
        item = body.get("item")
        if not isinstance(item, dict) or not self._text(item.get("version")):
            raise IncompleteResponse(f"Fleet returned package {name} without a version")
        return copy.deepcopy(item)


def ml_client(config: Config, *, session: Any = None) -> MlClient:
    try:
        return MlClient(ElasticConnection.from_config(config), session=session)
    except ValueError as exc:
        raise ToolError(str(exc)) from None
