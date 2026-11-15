"""Kibana and Elasticsearch access."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Iterator, Sequence

from . import ToolError
from .config import Config

# Kibana's bulk actions accept at most 100 ids, and smaller import batches
# stay well under its request size limit.
BATCH_SIZE = 100
# Larger pages make reading every rule faster (5.8s -> 3.5s for 2,165 rules).
FIND_PAGE_SIZE = 1000
logger = logging.getLogger("detection_tooling")


def _chunks(items: Sequence[Any], size: int = BATCH_SIZE) -> Iterator[Sequence[Any]]:
    for start in range(0, len(items), size):
        yield items[start:start + size]


def kibana_target(config: Config) -> str:
    """Describe the configured Kibana and space for messages."""
    where = config.kibana_url or "Elastic Cloud"
    return f"{where} (space: {config.kibana_space or 'default'})"


def kibana_client(config: Config) -> Any:
    if not (config.kibana_url or config.cloud_id):
        raise ToolError("no Kibana URL; set kibana.url in the config file or KIBANA_URL")
    api_key = config.require_api_key()
    from detection_rules.misc import get_kibana_client

    return get_kibana_client(
        api_key=api_key,
        # Kibana rejects a cloud ID that does not match an explicit URL.
        cloud_id=None if config.kibana_url else config.cloud_id,
        kibana_url=config.kibana_url,
        space=config.kibana_space,
        ignore_ssl_errors=config.ignore_ssl_errors,
    )


def elasticsearch_client(config: Config, *, timeout: int) -> Any:
    if not (config.elasticsearch_url or config.cloud_id):
        raise ToolError("no Elasticsearch URL; set elasticsearch.url in the config file or ELASTICSEARCH_URL")
    api_key = config.require_api_key()
    from detection_rules.misc import get_elasticsearch_client

    return get_elasticsearch_client(
        api_key=api_key,
        cloud_id=config.cloud_id,
        elasticsearch_url=config.elasticsearch_url,
        ignore_ssl_errors=config.ignore_ssl_errors,
        timeout=timeout,
    )


# ---------------------------------------------------------------------------
# Reading rules
# ---------------------------------------------------------------------------
def fetch_rules(kibana: Any) -> dict[str, dict[str, Any]]:
    """Read every detection rule (custom and prebuilt) keyed by rule_id.

    Fails rather than returning a partial or ambiguous list, because callers
    write profiles or change rules based on it.
    """
    from kibana import RuleResource

    rules: dict[str, dict[str, Any]] = {}
    try:
        with kibana:
            resources = RuleResource.find(per_page=FIND_PAGE_SIZE)
            for resource in resources:
                rule_id = resource.get("rule_id")
                if not isinstance(rule_id, str) or not rule_id.strip():
                    raise ToolError("Kibana returned a rule without a valid rule_id")
                if rule_id in rules:
                    raise ToolError(f"Kibana returned duplicate rule_id: {rule_id}")
                if not isinstance(resource.get("enabled"), bool):
                    raise ToolError(f"Kibana rule {rule_id} has no boolean enabled state")
                rules[rule_id] = dict(resource)
            total = getattr(resources, "total", None)
            if isinstance(total, int) and len(rules) != total:
                raise ToolError(
                    f"incomplete Kibana rule list: expected {total} rules, received {len(rules)}"
                )
    except ToolError:
        raise
    except Exception as exc:
        raise ToolError(f"could not read rules from Kibana: {exc}") from exc
    return rules


def fetch_enabled_rules(kibana: Any) -> list[dict[str, Any]]:
    """Read the currently enabled detection rules."""
    from kibana import RuleResource

    try:
        with kibana:
            resources = list(RuleResource.find(per_page=FIND_PAGE_SIZE, filter="alert.attributes.enabled:true"))
    except Exception as exc:
        raise ToolError(f"could not read rules from Kibana: {exc}") from exc
    return [dict(resource) for resource in resources if resource.get("enabled") is True]


def export_custom_rules(kibana: Any) -> list[dict[str, Any]]:
    """Export custom (non-prebuilt) rules in import format."""
    from detection_rules.utils import CUSTOM_RULES_KQL
    from kibana import RuleResource

    try:
        with kibana:
            results = RuleResource.bulk_export(query=CUSTOM_RULES_KQL)
    except Exception as exc:
        raise ToolError(f"could not export custom rules from Kibana: {exc}") from exc
    if not results:
        return []
    # The export ends with a summary record.
    summary = results[-1]
    if isinstance(summary, dict) and "exported_rules_count" in summary:
        results = results[: summary["exported_rules_count"]]
    return [dict(result) for result in results]


EXCEPTION_ITEMS_PAGE_SIZE = 1000


def fetch_exception_list(kibana: Any, list_id: str, namespace_type: str) -> dict[str, Any] | None:
    """Read one exception list and all of its items; None if the list does not exist.

    Lists are read one at a time: Kibana's items search across several lists
    returned no items for a mix of endpoint and rule lists.
    """
    params = {"list_id": list_id, "namespace_type": namespace_type}
    try:
        with kibana:
            # error=False returns the error body, which tells a missing list
            # apart from other failures (the client turns 404 into
            # NotImplementedError otherwise).
            container = kibana.get("/api/exception_lists", params=params, error=False) or {}
            if "list_id" not in container:
                if container.get("status_code") == 404 or container.get("statusCode") == 404:
                    return None
                raise ToolError(f"could not read exception list {list_id}: {container.get('message') or container}")
            items: list[dict[str, Any]] = []
            page = 1
            while True:
                response = kibana.get("/api/exception_lists/items/_find", params={
                    **params, "page": page, "per_page": EXCEPTION_ITEMS_PAGE_SIZE,
                    "sort_field": "created_at", "sort_order": "asc",
                })
                data = response.get("data") or []
                items.extend(data)
                if not data or len(items) >= int(response.get("total") or 0):
                    break
                page += 1
    except ToolError:
        raise
    except Exception as exc:
        raise ToolError(f"could not read exception list {list_id}: {exc}") from exc
    return {"list": dict(container), "items": [dict(item) for item in items]}


def _send(kibana: Any, method: str, uri: str, body: dict[str, Any]) -> dict[str, Any]:
    """Send one write request; raise ToolError with Kibana's message on failure."""
    try:
        with kibana:
            response = kibana.request(method, uri, data=body, error=False, raw=True)
    except Exception as exc:
        raise ToolError(str(exc)) from exc
    try:
        data = response.json() if response.content else {}
    except ValueError:
        data = {}
    if response.status_code != 200:
        message = data.get("message") if isinstance(data, dict) else None
        raise ToolError(f"{response.status_code} {message or response.text.strip() or 'request failed'}")
    return data


def create_exception_list(kibana: Any, body: dict[str, Any]) -> dict[str, Any]:
    return _send(kibana, "POST", "/api/exception_lists", body)


def update_exception_list(kibana: Any, body: dict[str, Any]) -> dict[str, Any]:
    return _send(kibana, "PUT", "/api/exception_lists", body)


def create_exception_item(kibana: Any, body: dict[str, Any]) -> dict[str, Any]:
    return _send(kibana, "POST", "/api/exception_lists/items", body)


def update_exception_item(kibana: Any, body: dict[str, Any]) -> dict[str, Any]:
    return _send(kibana, "PUT", "/api/exception_lists/items", body)


def set_rule_exceptions(kibana: Any, rule_id: str, references: list[dict[str, Any]]) -> dict[str, Any]:
    """Replace a rule's exception list references (also allowed for prebuilt rules)."""
    return _send(kibana, "PATCH", "/api/detection_engine/rules", {"rule_id": rule_id, "exceptions_list": references})


# ---------------------------------------------------------------------------
# Changing rules
# ---------------------------------------------------------------------------
@dataclass
class ImportResult:
    imported: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def import_rules(kibana: Any, payloads: list[dict[str, Any]], *,
                 progress: Callable[..., None] | None = None) -> ImportResult:
    """Create or overwrite rules by rule_id. Import never deletes rules."""
    from kibana import Kibana, RuleResource

    def report(message: str, **options: Any) -> None:
        if progress is not None:
            progress(message, **options)
        else:
            logger.info(message)

    result = ImportResult()
    batches = list(_chunks(payloads))
    for number, batch in enumerate(batches, start=1):
        report(f"  Import batch {number}/{len(batches)} ({len(batch)} rules) ...", end=" ", flush=True)
        headers, raw_data = Kibana.ndjson_file_data_prep(list(batch), "import.ndjson")
        try:
            with kibana:
                response = kibana.post(
                    f"{RuleResource.BASE_URI}/_import",
                    headers=headers,
                    params={"overwrite": "true", "overwrite_exceptions": "false"},
                    raw_data=raw_data,
                ) or {}
        except Exception as exc:
            report("failed")
            result.errors.extend(f"[{rule['rule_id']}] import request failed: {exc}" for rule in batch)
            continue
        failed: set[str] = set()
        for error in response.get("errors") or []:
            rule_id = error.get("rule_id") or error.get("id") or "<unknown>"
            details = error.get("error") or {}
            failed.add(rule_id)
            result.errors.append(f"[{rule_id}] ({details.get('status_code', '?')}) {details.get('message', error)}")
        imported = [rule["rule_id"] for rule in batch if rule["rule_id"] not in failed]
        result.imported.extend(imported)
        report(f"{len(imported)} ok, {len(batch) - len(imported)} failed")
    return result


@dataclass
class BulkResult:
    succeeded: int = 0
    failed: int = 0
    errors: list[str] = field(default_factory=list)


def set_enabled(kibana: Any, ids: list[str], enabled: bool) -> BulkResult:
    """Enable or disable rules by Kibana object id, in batches."""
    from kibana import RuleResource

    action = "enable" if enabled else "disable"
    result = BulkResult()
    for batch in _chunks(ids):
        try:
            with kibana:
                # error=False keeps the per-rule summary of a partial failure.
                response = RuleResource.bulk_action(action, rule_ids=list(batch), error=False) or {}
        except Exception as exc:
            result.failed += len(batch)
            result.errors.append(f"{action} request failed: {exc}")
            continue
        attributes = response.get("attributes") or {}
        summary = attributes.get("summary") or {}
        if not summary:
            result.failed += len(batch)
            result.errors.append(f"{action} failed: {response.get('message') or response}")
            continue
        result.succeeded += summary.get("succeeded", 0) + summary.get("skipped", 0)
        result.failed += summary.get("failed", 0)
        for error in attributes.get("errors") or []:
            names = ", ".join(rule.get("name") or rule.get("id", "?") for rule in error.get("rules") or [])
            result.errors.append(f"{error.get('message', error)}: {names}")
    return result
