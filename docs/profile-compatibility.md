# Shared profile semantics

The profile schema is `schema_version: 1`, also named `detection-rules-v1`
by applications that share it. Defaults apply first, followed by
ordered match entries, then per-rule overrides. Conditions see the fields
changed by earlier entries. Only an explicit `enabled: false` disables a rule.

The grouping, tracked-state, YAML and profile-evaluation test cases run in
`tests/core` without an Elastic checkout or network access.

## Grouping

`group_profile(data, catalog, captured_states)` keeps its original four-value
return: profile, generated default, generated match entries and exception
count. Its defaults preserve the existing CLI output, including support for
protecting uncaptured rules' source states. Additive keyword options are
`use_tags`, `default_choices` and `deny_by_default`.

`group_profile_result(profile, payloads, desired)` returns a `GroupedProfile`
with `payload`, `default`, `policies` and `exceptions`. This API takes a complete
state snapshot and defaults to `deny_by_default=True`: new rules start disabled
unless an explicit profile policy enables them. An existing explicit default
is preserved. To reproduce the original unrestricted search, pass
`default_choices=(None, False, True), deny_by_default=False`.

Both APIs use the same category search. `MAX_TAGS` (600) and `MAX_CATEGORIES`
(10,000) bound unusually large searches. Bounds can change how compact a policy
is; verification still proves every known rule's final state. With
`use_tags=False`, earlier default and match enablement settings are removed,
non-enablement tuning is retained, and the selected default plus per-rule
exceptions express the snapshot. A leading deny-all match in the result API
is normalized to a disabled default.

`group_rule_states` retains `allow_default` and accepts `defaults`, `use_tags`
and `deny_by_default` as keyword options. An allowed-default tuple cannot be
empty and only contains `None`, `False` and `True`.

## Evaluation and diagnostics

The existing `apply_profile(rules, data)` still modifies the supplied rule list
and returns `(disabled_count, modified_count)` for CLI callers.

Applications can use `apply_profile_with_trace(payload, profile)` instead. It
returns a `ProfileApplication` containing an independent effective payload,
base/profile/effective SHA-256 hashes, the enabled state, changed fields and an
ordered application trace. `apply_profile_set` applies it to a set, rejects
duplicate IDs and reports unresolved per-rule override IDs.

`profile_tracked_states` evaluates only the fields used for matching and final
enablement. `per_rule=False` stops before per-rule overrides, so grouping sees
the same tags as an appended match entry. `profile_enabled_states` returns only
the final booleans. Neither function modifies inputs or prints output.

`profile_application_diagnostics` reports valid match entries that matched no
rule as structured warnings. These warnings do not invalidate the profile.
`canonical_hash` uses sorted strict JSON with UTF-8 text, compact separators
and SHA-256. Cycles, excessive nesting, non-finite numbers, non-string mapping
keys and unsupported value types are refused. Profile validation applies the
same JSON checks; these no longer need to remain web-only checks.

Explicit null overrides retain the CLI's existing behavior: assigning a missing
field to `null` creates that field. The trace records that addition, so a
missing field and an explicit null are never reported as equivalent.

## YAML

`dump_profile` keeps its existing header-free output. `dump_profile_yaml`
provides the shared profile header by default and accepts `header=False`.
Both annotate per-rule IDs with optional display names. Control characters and
Unicode line separators in titles are replaced with spaces so comments cannot
change the YAML document or inject terminal controls.

Application concerns remain outside this package: storage IDs and
permissions, upload size limits, editor state and profile ownership. The
shared engine handles schema
validation, ordered application, hashes, grouping and application diagnostics.
