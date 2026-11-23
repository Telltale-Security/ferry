# Library API

Install the base package to reuse profile building, grouping and telemetry in
an application without an Elastic SDK or detection-rules checkout:

```bash
python -m pip install "detection-tooling @ git+ssh://git@github.com/Telltale-Security/ferry.git@v1.0.0"
```

The tag example applies once that release is published. A local checkout can be
installed with `python -m pip install .`. Add `.[cli]` for the command-line
tools. See [releases](releases.md) for wheels and versioning.

Only the symbols and behavior listed on this page are the stable public API.
Changes to these interfaces or to the version 1 profile format
(`schema_version: 1`, also called `detection-rules-v1`) require a major version.
Other modules and CLI presentation details are implementation details.

## Connections and reads

`detection_tooling.connection.ElasticConnection` is a frozen dataclass:

```python
from detection_tooling.connection import ElasticConnection
from detection_tooling.client import fetch_rules, ElasticsearchClient

connection = ElasticConnection(
    kibana_url="https://kibana.example",
    kibana_space="production",
    elasticsearch_url="https://elasticsearch.example:9200",
    api_key=api_key,
    timeout=60,
)
snapshot = fetch_rules(connection)  # dict keyed by rule_id, including disabled rules
with ElasticsearchClient(connection) as elastic:
    identity = elastic.authenticate()
    privileges = elastic.has_privileges(["logs-*"])
```

The API key itself is passed by the caller and is omitted from `repr`.
`verify_tls=True` is the default. `ca_certs` accepts a certificate file path or
PEM text. `cloud_id` decodes the Elastic Cloud service endpoints; explicit
service URLs take precedence. `ElasticConnection.from_env(prefix="ACME_")`
reads only the prefixed process variables. It never loads `.env`.
`ElasticConnection.from_config(config)` adapts an already loaded CLI config.

The following functions in `detection_tooling.client` accept a connection or
`KibanaClient`:

- `fetch_rules(connection)` returns the complete rule snapshot, with valid,
  unique IDs and boolean states. Malformed or partial snapshots fail.
- `fetch_enabled_rules(connection)` returns a list of enabled rules.
- `kibana_status(connection)` returns the version string.
- `check_rules_read_privileges(connection)` checks rules-read access in the
  selected space. It needs no rule-write permission.

`KibanaClient.space()` reads `/api/spaces/space/<selected-space>` and returns
the space object only when its `id` matches `ElasticConnection.kibana_space`.
`ElasticsearchClient.info()` reads the server root and returns its information
object only when `version.number` is a non-empty string. Both reject malformed
or mismatched successful responses with `IncompleteResponse`.

`ElasticsearchClient` also exposes `field_caps`, `msearch`, `esql(query)`,
`search(index, body)`, `authenticate()` and `has_privileges(indices)`. The last
returns the normal privilege response, including `has_all_requested` and
individual index privileges. Both clients support context managers and accept
an optional `session=` object providing `request(method, url, **kwargs)`, so
applications can apply their own host allowlist and response-size limits.

Failures derive from `ToolError`: `ConnectionFailed`, `AuthenticationFailed`
(401), `PermissionDenied` (403, identifying the required privilege),
`IncompleteResponse` and `TLSFailure`. They give no CLI configuration advice
and exclude API keys and server-controlled error text.

## Building profiles

```python
from detection_tooling.build import build_profile_from_states

result = build_profile_from_states(
    {rule_id: rule["enabled"] for rule_id, rule in snapshot.items()},
    catalog=snapshot,
    name="Production",
    local_ids=local_rules_by_id,
    group=True,
)
profile_data = result.data
```

`build_profile_from_states(states, *, catalog, base=None, name,
local_ids=(), disable_missing=True, group=True)` performs no I/O, prints
nothing and leaves all inputs unchanged. `base` is profile data or a `Profile`;
existing tuning is retained. Catalog values are rule payloads keyed by ID.
Merge authoritative local definitions into the catalog after the remote
snapshot if they differ. Local-only rules, the local IDs absent from `states`,
receive explicit disabled states, as the remote side doesn't run them. With
`disable_missing=False` they keep the state their payload and `base` give
them; a payload without `enabled` counts as enabled. Without grouping,
captured states remain explicit.

`BuildResult` holds `data`, the generated `default`, `matches`,
`exception_count`, `captured_count`, `enabled_count`, `disabled_count`,
`matched_ids`, `remote_only_ids` and `missing_ids`. The counts describe the
captured remote states; the ID collections are frozensets. `missing_ids`
reports local IDs absent remotely regardless of `disable_missing`.

`build_profile_from_kibana(connection, **options)` fetches a complete snapshot
and delegates to the same builder. Its optional `catalog` contains local
metadata that takes precedence over the fetched metadata. It returns a
`BuildResult` and writes no profile file.

## Profiles and grouping

The stable profile functions in `detection_tooling.profiles` are
`validate_profile`, `apply_profile`, `profile_enabled_states`,
`profile_tracked_states`, `canonical_hash`, `apply_profile_with_trace`,
`apply_profile_set`, `profile_application_diagnostics`, `dump_profile` and
`dump_profile_yaml`. `ProfileError` identifies malformed profiles.
`apply_profile` mutates the supplied rule payloads and returns
`(disabled_count, modified_count)`. The state, hash and diagnostics helpers
are pure. `dump_profile` returns YAML text; `dump_profile_yaml` adds the
optional standard header.

`detection_tooling.grouping.group_profile(data, catalog, captured_states)`
keeps the established tuple result `(data, default, matches, exception_count)`.
`group_rule_states` accepts optional allowed `defaults`, `use_tags` and
`deny_by_default` controls in addition to its existing options.
`group_profile_result` returns a `GroupedProfile` with `payload`, `default`,
`policies` and `exceptions`, and defaults to denying future rules. Setting
`use_tags=False` removes previous enablement policy before writing explicit
states, while preserving unrelated tuning.

See [profile compatibility](profile-compatibility.md) for precise defaults,
evaluation order and bounds.

## Telemetry

```python
from detection_tooling.telemetry import TelemetrySettings, validate_telemetry, summarize

settings = TelemetrySettings(lookback="7d", workers=2)
with ElasticsearchClient(connection) as elastic:
    checks = validate_telemetry(
        list(snapshot.values()), elastic, **settings.validation_options()
    )
summary = summarize(checks, rules=list(snapshot.values()))
payload = {"summary": summary.to_dict(), "rules": [check.to_dict() for check in checks]}
```

`validate_telemetry` returns a `RuleTelemetryCheck` for each supplied rule in
the same order. The caller selects the rules; it can inspect disabled rules as
well as enabled ones. The client is duck typed and only needs `field_caps` and
`msearch`. Validation performs those reads without printing or writing files.
Its existing keyword options include fallback patterns, lookback, timestamp
field, workers, search batch size, mapping cache, stats and observation time.

`TelemetrySettings` holds `lookback`, `timestamp_field`,
`fallback_index_patterns`, `workers`, `msearch_batch_size` and `enabled_only`.
`validation_options()` returns the validator's keyword arguments;
`enabled_only` is a rule-selection preference for the caller.

`RuleTelemetryCheck`, `FieldTelemetryCheck`, `TelemetryStats` and
`TelemetrySummary` expose JSON-compatible `to_dict()` results.
`summarize(checks, *, rules=None)` returns the `Yes`, `No` or `Unknown`
verdict, available/unavailable/unknown/total counts, and `disabled_ready`
checks. Supplying `rules` excludes disabled rules from the verdict and finds
disabled rules that are ready. Empty enabled sets yield `Unknown`.

`detection_tooling.telemetry_cache.MappingCache` takes an explicit
`directory=Path(...)`, endpoint, Cloud ID, API key, TTL and refresh preference.
`directory=None` disables disk caching. It stores successful field mappings,
never document observations or credentials. `validate_telemetry` also accepts
any cache object implementing `get`, `put`, `discard` and `save`, or `None`.
Library diagnostics use the `detection_tooling` logger. Configure handlers in
the host application; optional progress callbacks on rule loading and imports
allow the CLI to retain its terminal progress output.

## Runtime paths

`Workspace(root)` describes explicit runtime paths and creates no files.
Applications pass connection details, paths or cache objects to library APIs;
they do not invoke CLI workspace discovery. The CLI selects `--workspace`,
then `DETECTION_TOOLING_HOME`, then the source checkout, then the current
directory. Pins, checkouts, caches, reports and secrets belong to that
workspace, never to an installed package's `site-packages` directory.
