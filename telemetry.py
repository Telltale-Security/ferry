"""Validate rule-required fields against recent Elasticsearch telemetry."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Iterable


@dataclass(frozen=True)
class FieldTelemetryCheck:
    """Availability result for one required field."""

    name: str
    expected_type: str
    actual_types: tuple[str, ...]
    document_count: int | None
    status: str


@dataclass(frozen=True)
class RuleTelemetryCheck:
    """Telemetry readiness result for one effective rule."""

    rule_id: str
    rule_name: str
    index_patterns: tuple[str, ...]
    status: str
    fields: tuple[FieldTelemetryCheck, ...] = ()
    reason: str | None = None


def _response_body(response: Any) -> dict[str, Any]:
    """Return a plain response mapping from an Elasticsearch client response."""
    body = getattr(response, "body", response)
    if not isinstance(body, dict):
        raise RuntimeError("Elasticsearch returned an unexpected response")
    return body


def _index_patterns(value: Any) -> tuple[str, ...]:
    """Normalize a rule's index value without guessing ES|QL query sources."""
    if isinstance(value, str) and value.strip():
        return (value.strip(),)
    if isinstance(value, list):
        return tuple(
            pattern.strip()
            for pattern in value
            if isinstance(pattern, str) and pattern.strip()
        )
    return ()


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
    field_caps = _response_body(response).get("fields") or {}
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


def _recent_document_counts(
    client: Any,
    patterns: tuple[str, ...],
    fields: Iterable[str],
    lookback: str,
    timestamp_field: str,
) -> dict[str, int]:
    """Count recent documents containing each mapped required field."""
    requested_fields = sorted(set(fields))
    if not requested_fields:
        return {}

    keys = {f"field_{index}": field for index, field in enumerate(requested_fields)}
    response = client.search(
        index=list(patterns),
        size=0,
        track_total_hits=False,
        allow_no_indices=True,
        ignore_unavailable=True,
        query={"range": {timestamp_field: {"gte": f"now-{lookback}"}}},
        aggs={
            "required_fields": {
                "filters": {
                    "filters": {
                        key: {"exists": {"field": field}}
                        for key, field in keys.items()
                    }
                }
            }
        },
    )
    buckets = (
        _response_body(response)
        .get("aggregations", {})
        .get("required_fields", {})
        .get("buckets")
    )
    if not isinstance(buckets, dict):
        raise RuntimeError("Elasticsearch response omitted telemetry aggregation buckets")
    return {
        field: int((buckets.get(key) or {}).get("doc_count", 0))
        for key, field in keys.items()
    }


def validate_telemetry(
    rules: list[dict[str, Any]],
    client: Any,
    *,
    fallback_index_patterns: Iterable[str] = (),
    lookback: str = "24h",
    timestamp_field: str = "@timestamp",
) -> list[RuleTelemetryCheck]:
    """Validate recent required-field availability for effective enabled rules."""
    fallback = tuple(
        pattern.strip()
        for pattern in fallback_index_patterns
        if isinstance(pattern, str) and pattern.strip()
    )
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
                    "rule has no index metadata and the profile has no telemetry "
                    "fallback_index_patterns"
                ),
            )
        else:
            scopes[patterns].append((index, requirements))

    for patterns, members in scopes.items():
        expected_by_field: dict[str, set[str]] = defaultdict(set)
        for _index, requirements in members:
            for field, expected_type in requirements:
                expected_by_field[field].add(expected_type)

        actual_types = _mapped_types(client, patterns, expected_by_field)
        fields_to_observe = {
            field
            for field, expected_types in expected_by_field.items()
            if actual_types[field] and set(actual_types[field]) == expected_types
        }
        document_counts = _recent_document_counts(
            client,
            patterns,
            fields_to_observe,
            lookback,
            timestamp_field,
        )

        for index, requirements in members:
            field_checks: list[FieldTelemetryCheck] = []
            for field, expected_type in requirements:
                mapped = actual_types[field]
                if not mapped:
                    status = "missing"
                    document_count = None
                elif set(mapped) != {expected_type}:
                    status = "type_mismatch"
                    document_count = None
                else:
                    document_count = document_counts.get(field, 0)
                    status = "available" if document_count > 0 else "not_observed"
                field_checks.append(
                    FieldTelemetryCheck(
                        name=field,
                        expected_type=expected_type,
                        actual_types=mapped,
                        document_count=document_count,
                        status=status,
                    )
                )

            rule = rules[index]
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


def print_report(
    checks: list[RuleTelemetryCheck],
    *,
    lookback: str,
    timestamp_field: str,
) -> bool:
    """Print a human-readable report and return whether every rule passed."""
    available = [check for check in checks if check.status == "available"]
    unavailable = [check for check in checks if check.status == "unavailable"]
    unknown = [check for check in checks if check.status == "unknown"]

    print(
        f"Telemetry results: {len(available)} available, {len(unavailable)} unavailable, "
        f"{len(unknown)} unknown out of {len(checks)} enabled rules"
    )
    print(f"Observation window: {lookback} using {timestamp_field}\n")

    if unavailable:
        print("Unavailable:")
        for check in sorted(unavailable, key=lambda item: item.rule_name.lower()):
            print(f"  [{check.rule_id}] {check.rule_name}")
            print(f"    Indices: {', '.join(check.index_patterns)}")
            for field in check.fields:
                if field.status == "available":
                    continue
                if field.status == "missing":
                    detail = "not mapped"
                elif field.status == "type_mismatch":
                    actual = ", ".join(field.actual_types)
                    detail = f"expected {field.expected_type}, mapped as {actual}"
                else:
                    detail = f"mapped as {field.expected_type}, not observed recently"
                print(f"    - {field.name}: {detail}")
        print()

    if unknown:
        print("Unknown:")
        for check in sorted(unknown, key=lambda item: item.rule_name.lower()):
            print(f"  [{check.rule_id}] {check.rule_name}: {check.reason}")
        print()

    if unavailable:
        print("Result: NO - required telemetry is unavailable for one or more rules.")
    elif unknown:
        print("Result: UNKNOWN - rule metadata or index scope is incomplete.")
    else:
        print("Result: YES - required telemetry is available for every enabled rule.")
    return not unavailable and not unknown


def print_disabled_rule_warnings(
    rules: list[dict[str, Any]],
    checks: list[RuleTelemetryCheck],
) -> int:
    """Warn about effective disabled rules whose required telemetry is available."""
    ready = [
        check
        for rule, check in zip(rules, checks, strict=True)
        if rule.get("enabled") is False and check.status == "available"
    ]
    if not ready:
        return 0

    print(
        "WARNING: the effective profile disables rules whose required telemetry "
        "is available:"
    )
    for check in sorted(ready, key=lambda item: item.rule_name.lower()):
        print(f"  [{check.rule_id}] {check.rule_name}")
    print()
    return len(ready)
