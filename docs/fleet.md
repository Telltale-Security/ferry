# Fleet policy sync

Fleet sync saves agent policies and integration package policies in a separate
YAML profile. It includes policy settings, variables, enabled integrations,
inputs and streams. Detection rule profiles continue to live in `profiles/`.

Enable it explicitly in the environment's `config.yml`:

```yaml
sync_fleet: true
fleet_profile: fleet-profiles/acme.yml
```

`sync_fleet` defaults to `false`. A profile path alone does not enable it. The
path is relative to the config file. Without `fleet_profile`, the workspace
uses `fleet-profiles/<Kibana host>/<space>.yml`. Generated profiles and their
sync state are ignored by Git, like local rule profiles; the tracked
[example](../fleet-profiles/example.yml) illustrates the format.

```bash
python sync.py pull --config config.yml
# Edit fleet-profiles/acme.yml, then review and apply:
python sync.py push --config config.yml --dry-run
python sync.py push --config config.yml
```

Pull and push also process rules and exceptions when rule directories are
configured. For a Fleet-only environment, set `rule_dirs: []` and omit `profile`.
Fleet-only sync uses the lightweight HTTP client and does not download or load
the Elastic detection-rules library.

Use `--fleet-profile PATH` to select another Fleet profile for one run; this
CLI path is relative to the working directory. `--no-fleet` skips Fleet for one
run even when enabled in config. `--profile` always selects the detection rule
profile.

## Pull and local edits

Pull reads every agent and integration policy in the selected Kibana space and
writes their editable settings. Runtime counts, revisions and other server
bookkeeping are excluded. A sidecar baseline records the last remote snapshot
so later pulls can refresh settings that have not been edited locally. Local
edits win when both sides changed the same setting. Local-only policies and
settings are retained.

The baseline is named `<profile>.remote.yml`, such as
`acme.yml.remote.yml`. Keep the profile together with its sidecar when moving an existing workspace.
Without the baseline, existing local values take precedence during pull.

## Complementary push

Push creates missing policies and updates matching ones. IDs are matched
first; names are used only when they identify one destination resource.
Integration policy names are matched within their agent policies, so multiple
instances of the same integration remain separate. Ambiguous identities fail
before writing.

Settings are merged recursively. A local value replaces the remote value for
the same setting. Inputs are matched by type and policy template, and streams
by data stream identity. If an API omits a template or stream type, a match is
accepted only when the remaining identity is unambiguous. Unmatched remote
inputs, streams, integrations and agent policies remain. An explicit
`enabled: false` can disable a represented integration,
input or stream. Omitting a remote resource from the local profile never
deletes it. Agent enrollment and assignments are not changed.

Fleet changes share the rules push review, confirmation, `--dry-run`, `--force`
and timestamped changelog. A redirected push remains a dry run unless
`--force` is supplied. Fleet plan summaries list changed field paths rather
than configuration values, keeping secret values out of the review and log.
Errors return a nonzero status; some changes may already have been applied,
so inspect the log and rerun after correcting the failure.

## Dependencies and shared settings

The destination must already have the integration versions used by the profile
installed. Push checks packages and policy references before applying changes.
It does not install or upgrade integrations. In an air-gapped stack, populate
the package registry or install the packages before pushing a Fleet profile;
the tooling's Python wheel bundle does not contain Elastic integration assets.

Referenced outputs, Fleet Server hosts and agent download sources must already
exist in the destination. Fleet policy sync does not change those shared
settings, their defaults or credentials. Profiles containing source-specific
IDs need their references adjusted before pushing to another environment.
Managed and preconfigured resources cannot be silently overridden.

Use the existing Kibana URL, space and TLS configuration. An API key is
optional: without one, use the interactive browser login described in
[Authentication](authentication.md). A proxy login redirect also activates
browser authentication when a key is configured. Pull needs
Fleet read privileges in that space; push needs Fleet policy write privileges
and permission to read referenced settings and installed integrations. An
authentication or permission failure is reported directly.

Integration variables may contain plaintext credentials. Treat local profiles
and their baseline as sensitive files. Pull replaces opaque stored secret
references and masked values with `__FLEET_SECRET_REDACTED__`. Updating an
existing policy preserves the destination secret for those markers; creating a
policy with an unresolved marker fails until a valid local value is supplied.

The implementation uses Elastic's documented [agent policy APIs](https://www.elastic.co/docs/api/doc/kibana/operation/operation-get-fleet-agent-policies)
and [integration policy APIs](https://www.elastic.co/docs/api/doc/kibana/operation/operation-put-fleet-package-policies-packagepolicyid).
