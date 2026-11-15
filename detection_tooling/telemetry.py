"""Validate rule-required fields against recent Elasticsearch telemetry."""

from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import time
from typing import Any, Iterable

from .telemetry_cache import MappingCache


@dataclass
class TelemetryStats:
    """Wall-clock phase timings and actual request counts for one run."""

    scopes: int = 0
    mapping_requests: int = 0
    mapping_cache_hits: int = 0
    search_requests: int = 0
    mapping_seconds: float = 0.0
    search_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FieldTelemetryCheck:
    """Availability result for one required field."""

    name: str
    expected_type: str
    actual_types: tuple[str, ...]
    document_count: int | None
    status: str

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "actual_types": list(self.actual_types)}


@dataclass(frozen=True)
class RuleTelemetryCheck:
    """Telemetry readiness result for one effective rule."""

    rule_id: str
    rule_name: str
    index_patterns: tuple[str, ...]
    status: str
    fields: tuple[FieldTelemetryCheck, ...] = ()
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "index_patterns": list(self.index_patterns),
                "fields": [field.to_dict() for field in self.fields]}


def _response_body(response: Any) -> dict[str, Any]:
    """Return a plain response mapping from an Elasticsearch client response."""
    body = getattr(response, "body", response)
    if not isinstance(body, dict):
        raise RuntimeError("Elasticsearch returned an unexpected response")
    return body


def _index_patterns(value: Any) -> tuple[str, ...]:
    """Normalize a rule's index value without guessing ES|QL query sources."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return ()
    patterns = tuple(
        pattern.strip() for pattern in value
        if isinstance(pattern, str) and pattern.strip()
    )
    # ES exclusions affect preceding expressions only. Keep their entire scope
    # ordered, including remote index exclusions and comma-separated targets.
    # Date math can itself contain commas; keep complex expressions untouched.
    if any(
        "<" in pattern or any(
            part.strip().startswith("-") or ":-" in part
            for part in pattern.split(",")
        )
        for pattern in patterns
    ):
        return patterns
    return tuple(sorted(set(patterns)))


def _requirements(
    rule: dict[str, Any],
) -> tuple[tuple[tuple[str, str], ...], str | None]:
    """Extract and validate required_fields metadata from an API-format rule."""
    raw = rule.get("required_fields")
    if not raw:
        return (), "required_fields metadata is empty"
    if not isinstance(raw, list):
        return (), "required_fields metadata is not a list"

    requirements: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for entry in raw:
        if not isinstance(entry, dict):
            return (), "required_fields contains a non-object entry"
        name = entry.get("name")
        expected_type = entry.get("type")
        if not isinstance(name, str) or not name.strip():
            return (), "required_fields contains an entry without a field name"
        if not isinstance(expected_type, str) or not expected_type.strip():
            return (), f"required field {name!r} has no declared type"
        requirement = (name.strip(), expected_type.strip())
        if requirement not in seen:
            requirements.append(requirement)
            seen.add(requirement)
    return tuple(requirements), None


def _mapped_types(
    client: Any,
    patterns: tuple[str, ...],
    fields: Iterable[str],
) -> dict[str, tuple[str, ...]]:
    """Read the concrete mapped types for required fields in an index scope."""
    requested_fields = sorted(set(fields))
    response = client.field_caps(
        index=list(patterns),
        fields=requested_fields,
        allow_no_indices=True,
        ignore_unavailable=True,
        include_unmapped=True,
    )
    body = _response_body(response)
    _ensure_complete(body)
    field_caps = body.get("fields")
    if not isinstance(field_caps, dict) or any(not isinstance(value, dict) for value in field_caps.values()):
        raise RuntimeError("Elasticsearch response omitted field capabilities")
    return {
        field: tuple(
            sorted(
                field_type
                for field_type in (field_caps.get(field) or {})
                if field_type != "unmapped"
            )
        )
        for field in requested_fields
    }


def _ensure_complete(body: dict[str, Any], *, search: bool = False) -> None:
    """Incomplete observations must never be reported as missing telemetry."""
    status = body.get("status", 200)
    if type(status) is not int or not 100 <= status <= 599:
        raise RuntimeError("Elasticsearch returned a malformed response status")
    if body.get("error") or status >= 400:
        # Multi-search can return HTTP 200 with a failed item. Its error body
        # is server-controlled and may echo credentials or query content.
        suffix = f" (HTTP {status})" if status >= 400 else ""
        raise RuntimeError("Elasticsearch request failed" + suffix)
    if body.get("failures") or body.get("failed_indices"):
        raise RuntimeError("Elasticsearch returned incomplete field capabilities")
    if body.get("timed_out") or body.get("terminated_early"):
        raise RuntimeError("Elasticsearch returned an incomplete or timed-out response")
    shards = body.get("_shards")
    if search and (
        body.get("timed_out") is not False or not isinstance(shards, dict)
        or type(shards.get("total")) is not int
        or type(shards.get("successful")) is not int
        or shards["successful"] != shards["total"]
    ):
        raise RuntimeError("Elasticsearch returned incomplete search shard results")
    if isinstance(shards, dict) and (shards.get("failed") or shards.get("failures")):
        raise RuntimeError("Elasticsearch returned failed shards")
    clusters = body.get("_clusters") or {}
    if any(clusters.get(status, 0) for status in ("skipped", "partial", "failed", "running")):
        raise RuntimeError("Elasticsearch returned incomplete remote-cluster results")


def _search_body(fields: tuple[str, ...], lookback: str, timestamp_field: str, observed_at: str) -> dict[str, Any]:
    return {
        "size": 0,
        "track_total_hits": False,
        "query": {"range": {timestamp_field: {"gte": f"{observed_at}||-{lookback}", "lte": observed_at}}},
        "aggs": {
            "required_fields": {
                "filters": {
                    "filters": {
                        f"field_{index}": {"exists": {"field": field}}
                        for index, field in enumerate(fields)
                    }
                }
            }
        },
    }


def _document_counts(body: dict[str, Any], fields: tuple[str, ...]) -> dict[str, int]:
    _ensure_complete(body, search=True)
    buckets = (
        body.get("aggregations", {})
        .get("required_fields", {})
        .get("buckets")
    )
    if not isinstance(buckets, dict):
        raise RuntimeError("Elasticsearch response omitted telemetry aggregation buckets")
    counts = {}
    for index, field in enumerate(fields):
        bucket = buckets.get(f"field_{index}")
        count = bucket.get("doc_count") if isinstance(bucket, dict) else None
        if type(count) is not int or count < 0:
            raise RuntimeError(f"Elasticsearch response omitted a valid count for {field}")
        counts[field] = count
    return counts


def validate_telemetry(
    rules: list[dict[str, Any]],
    client: Any,
    *,
    fallback_index_patterns: Iterable[str] = (),
    lookback: str = "24h",
    timestamp_field: str = "@timestamp",
    workers: int = 4,
    msearch_batch_size: int = 20,
    mapping_cache: MappingCache | None = None,
    stats: TelemetryStats | None = None,
    observed_at: str | None = None,
) -> list[RuleTelemetryCheck]:
    """Validate mappings concurrently, then batch fresh field-presence searches.

    Search batches are submitted sequentially and each permits at most workers
    simultaneous sub-searches, so batching does not multiply cluster load.
    """
    if type(workers) is not int or workers < 1 or type(msearch_batch_size) is not int or msearch_batch_size < 1:
        raise ValueError("workers and msearch_batch_size must be positive integers")
    stats = stats if stats is not None else TelemetryStats()
    stats.mapping_cache_hits = 0
    stats.search_requests = 0
    observed_at = observed_at or datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    fallback = _index_patterns(tuple(fallback_index_patterns))
    results: list[RuleTelemetryCheck | None] = [None] * len(rules)
    scopes: dict[
        tuple[str, ...], list[tuple[int, tuple[tuple[str, str], ...]]]
    ] = defaultdict(list)

    for index, rule in enumerate(rules):
        rule_id = str(rule.get("rule_id") or "<missing rule_id>")
        rule_name = str(rule.get("name") or "<unnamed rule>")
        requirements, reason = _requirements(rule)
        patterns = _index_patterns(rule.get("index")) or fallback
        if reason:
            results[index] = RuleTelemetryCheck(
                rule_id=rule_id,
                rule_name=rule_name,
                index_patterns=patterns,
                status="unknown",
                reason=reason,
            )
        elif not patterns:
            results[index] = RuleTelemetryCheck(
                rule_id=rule_id,
                rule_name=rule_name,
                index_patterns=(),
                status="unknown",
                reason=(
                    "rule has no index metadata and the config has no telemetry."
                    "fallback_index_patterns"
                ),
            )
        else:
            scopes[patterns].append((index, requirements))

    stats.scopes = len(scopes)
    expected: dict[tuple[str, ...], dict[str, set[str]]] = {}
    mapped: dict[tuple[str, ...], dict[str, tuple[str, ...]]] = {}
    failures: dict[tuple[str, ...], str] = {}
    pending = []
    started = time.perf_counter()
    for patterns, members in scopes.items():
        expected_by_field: dict[str, set[str]] = defaultdict(set)
        for _index, requirements in members:
            for field, expected_type in requirements:
                expected_by_field[field].add(expected_type)
        expected[patterns] = expected_by_field
        cached = mapping_cache.get(patterns, expected_by_field) if mapping_cache else None
        if cached is not None:
            mapped[patterns] = cached
            stats.mapping_cache_hits += 1
        else:
            pending.append(patterns)

    def read_mapping(patterns: tuple[str, ...]):
        try:
            return patterns, _mapped_types(client, patterns, expected[patterns]), None
        except Exception as exc:
            return patterns, None, f"mapping check failed: {exc}"

    stats.mapping_requests = len(pending)
    if pending:
        with ThreadPoolExecutor(max_workers=min(workers, len(pending))) as pool:
            for patterns, types, reason in pool.map(read_mapping, pending):
                if reason:
                    failures[patterns] = reason
                    if mapping_cache:
                        mapping_cache.discard(patterns, expected[patterns])
                else:
                    mapped[patterns] = types
                    if mapping_cache:
                        mapping_cache.put(patterns, types)
    if mapping_cache:
        mapping_cache.save()
    stats.mapping_seconds = time.perf_counter() - started

    searches = []
    counts_by_scope: dict[tuple[str, ...], dict[str, int]] = {}
    for patterns, actual_types in mapped.items():
        fields = tuple(sorted(
            field for field, expected_types in expected[patterns].items()
            if len(actual_types[field]) == 1 and actual_types[field][0] in expected_types
        ))
        if fields:
            searches.append((patterns, fields))
        else:
            counts_by_scope[patterns] = {}

    started = time.perf_counter()
    for start in range(0, len(searches), msearch_batch_size):
        batch = searches[start:start + msearch_batch_size]
        request = []
        for patterns, fields in batch:
            request.extend([
                {"index": list(patterns), "allow_no_indices": True,
                 "ignore_unavailable": True, "allow_partial_search_results": False},
                _search_body(fields, lookback, timestamp_field, observed_at),
            ])
        stats.search_requests += 1
        try:
            response = _response_body(client.msearch(
                searches=request, max_concurrent_searches=workers, max_concurrent_shard_requests=1,
            ))
            _ensure_complete(response)
            responses = response.get("responses")
            if not isinstance(responses, list) or len(responses) != len(batch):
                raise RuntimeError("Elasticsearch returned an incomplete multi-search response")
        except Exception as exc:
            for patterns, _fields in batch:
                failures[patterns] = f"document search failed: {exc}"
            continue
        for (patterns, fields), response in zip(batch, responses, strict=True):
            try:
                counts_by_scope[patterns] = _document_counts(_response_body(response), fields)
            except Exception as exc:
                failures[patterns] = f"document search failed: {exc}"
    stats.search_seconds = time.perf_counter() - started

    for patterns, members in scopes.items():
        for index, requirements in members:
            rule = rules[index]
            if patterns in failures:
                results[index] = RuleTelemetryCheck(
                    rule_id=str(rule.get("rule_id") or "<missing rule_id>"),
                    rule_name=str(rule.get("name") or "<unnamed rule>"),
                    index_patterns=patterns, status="unknown", reason=failures[patterns],
                )
                continue
            actual_types = mapped[patterns]
            document_counts = counts_by_scope[patterns]
            field_checks: list[FieldTelemetryCheck] = []
            for field, expected_type in requirements:
                mapped_types = actual_types[field]
                if not mapped_types:
                    status = "missing"
                    document_count = None
                elif set(mapped_types) != {expected_type}:
                    status = "type_mismatch"
                    document_count = None
                else:
                    document_count = document_counts.get(field, 0)
                    status = "available" if document_count > 0 else "not_observed"
                field_checks.append(
                    FieldTelemetryCheck(
                        name=field,
                        expected_type=expected_type,
                        actual_types=mapped_types,
                        document_count=document_count,
                        status=status,
                    )
                )

            results[index] = RuleTelemetryCheck(
                rule_id=str(rule.get("rule_id") or "<missing rule_id>"),
                rule_name=str(rule.get("name") or "<unnamed rule>"),
                index_patterns=patterns,
                status=(
                    "available"
                    if all(field.status == "available" for field in field_checks)
                    else "unavailable"
                ),
                fields=tuple(field_checks),
            )

    return [result for result in results if result is not None]


@dataclass(frozen=True)
class TelemetrySettings:
    lookback: str = "24h"
    timestamp_field: str = "@timestamp"
    fallback_index_patterns: tuple[str, ...] = ()
    workers: int = 4
    msearch_batch_size: int = 20
    enabled_only: bool = False

    def validation_options(self) -> dict[str, Any]:
        return {"lookback": self.lookback, "timestamp_field": self.timestamp_field,
                "fallback_index_patterns": self.fallback_index_patterns,
                "workers": self.workers, "msearch_batch_size": self.msearch_batch_size}


@dataclass(frozen=True)
class TelemetrySummary:
    verdict: str
    available: int
    unavailable: int
    unknown: int
    total: int
    disabled_ready: tuple[RuleTelemetryCheck, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "disabled_ready": [check.to_dict() for check in self.disabled_ready]}


def summarize(checks: Iterable[RuleTelemetryCheck], *, rules: Iterable[dict[str, Any]] | None = None) -> TelemetrySummary:
    """Summarize enabled-rule readiness and optionally report disabled-but-ready rules."""
    checks = list(checks)
    ready = ()
    if rules is not None:
        pairs = list(zip(rules, checks, strict=True))
        ready = tuple(check for rule, check in pairs if rule.get("enabled") is False and check.status == "available")
        checks = [check for rule, check in pairs if rule.get("enabled") is not False]
    available = sum(check.status == "available" for check in checks)
    unavailable = sum(check.status == "unavailable" for check in checks)
    unknown = len(checks) - available - unavailable
    verdict = "No" if unavailable else "Unknown" if unknown or not checks else "Yes"
    return TelemetrySummary(verdict, available, unavailable, unknown, len(checks), ready)
