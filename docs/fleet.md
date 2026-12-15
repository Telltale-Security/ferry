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
python build_profile.py --config config.yml   # capture Fleet's policies in the Fleet profile
# Edit fleet-profiles/acme.yml, then review and apply:
python sync.py push --config config.yml --dry-run
python sync.py push --config config.yml
```

With `sync_fleet: true`, `build_profile.py` without output options builds the
Fleet profile at the configured path, next to the rule profile at the config's
`profile`. `--fleet-output PATH` builds only the Fleet profile, at that path.

Push also processes rules and exceptions when rule directories are configured.
For a Fleet-only environment, set `rule_dirs: []` and omit `profile`. Fleet-only
builds and pushes use the lightweight HTTP client and do not download or load
the Elastic detection-rules library. `sync.py pull` doesn't read Fleet.

Use `--fleet-profile PATH` to push another Fleet profile for one run; this CLI
path is relative to the working directory. `--no-fleet` skips Fleet for one
push even when enabled in config. `--profile` always selects the detection rule
profile. `--no-install-integrations` and `--install-integrations` override
[`install_integrations`](#integration-packages) for one push.

## Building and refreshing the profile

`build_profile.py` reads every agent and integration policy in the Kibana space
and writes their editable settings. Runtime counts, revisions and other server
bookkeeping are excluded. The profile records the Kibana and space it was built
from under `source`, and Fleet's snapshot is saved next to it as
`<profile>.remote.yml`, such as `acme.yml.remote.yml`. Keep the two together
when moving a workspace.

An existing profile is only replaced with `--overwrite`, which builds it anew.
To refresh it instead, keeping your edits:

```bash
python build_profile.py --fleet-base fleet-profiles/acme.yml --overwrite
```

The refreshed profile goes to the configured path, or to `--fleet-output`.
Settings you edited since the snapshot keep your values; the others follow
Fleet. Policies are matched to Fleet's the way push matches them: by ID, then
by name, and integration policies also by package and agent policy. A policy
Fleet recreated under a new ID therefore keeps your edits. A policy Fleet no
longer has is dropped if you haven't edited it, and kept if you have, or if it
was never in Fleet because you haven't pushed it yet. The build lists what it
matched, dropped and kept, and warns about kept policies whose name Fleet uses
for another policy, because push stops on those.

A refresh refuses a profile built from another Kibana or space: build a
separate profile for each environment. If it is the same environment under a
new address, edit `source` in the profile. Without the snapshot, the profile's
values win wherever they are set.

## Complementary push

Push creates missing policies and updates matching ones. IDs are matched
first; names are used only when they identify one destination resource.
Integration policy names are matched within their agent policies, so multiple
instances of the same integration remain separate. Ambiguous identities fail
before writing.

How IDs match depends on whether you push to the Kibana and space the profile
was built from, as recorded under `source`:

- **The profile's own stack:** a policy with the profile's ID is the same
  policy, even under another name, so renaming it in the profile renames it
  in Fleet. New policies get the profile's IDs.
- **Another stack, or a profile without `source`:** a policy with the
  profile's ID counts as the same policy only under the same name, and an
  integration policy only for the same package too. Stacks set up from the
  same `kibana.yml` reuse fixed IDs for unrelated policies, so a policy that
  merely shares an ID is left as it is, and the review notes it under the
  policy push creates instead. New policies get an ID derived from the
  profile's, the same on every push, so later pushes find them again even
  after you rename them in the profile.

Policies that pushes from version 1.0.0 created in another stack carry the
profile's IDs. They keep matching while their names agree. After renaming one
in the profile, push stops and says so; rename it in Kibana too, then push
again. Push also stops when such an earlier push took over a policy that only
shared an ID, and you have renamed that policy back: remove the integration
policy it added there, as the message says.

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
`--force` is supplied. Errors return a nonzero status; some changes may
already have been applied, so inspect the log and rerun after correcting the
failure.

### Reviewing Fleet changes

The push overview counts the policies push creates and updates, and the
integrations it installs, in a `Fleet` row. After the rule and exception
changes, the review lists the integrations to install, then each policy with
every setting push changes, Fleet's value first and then the value push
writes:

```text
Fleet integrations to install (1): Kibana downloads them from its package registry before push writes any Fleet policy.
  Install integration linux 1.1.0  (for 'Linux metrics')

Fleet policies (1): push merges the Fleet profile into Fleet; local profile values win conflicts.
  Per setting: Fleet's value -> the value push writes. Unrelated policies, inputs and streams stay as they are.

  Update integration policy 'Linux system' [pkg-1]
      inputs[logfile/system].enabled                    true -> false
      inputs[logfile/system].streams[system.auth/logs].vars.paths
                                                        +/var/log/secure
      vars.api_key                                      (secret value changed; not shown)
```

Inputs are labelled by type and policy template, and streams by dataset and
type, the identities push matches them on. A new policy lists the settings it
is created with. Printed previews show the first 15 settings per policy;
`--diff`, the viewer and the changelog show every setting.

Settings that may hold credentials only say that they change, never their
values: `password` variables, Fleet secret references, masked values,
settings whose names suggest a credential (such as `password`, `token`,
`api_key`, `key` or `ssl`), URLs with embedded credentials, and text or YAML
values that contain a credential-like key such as `password:`, an
`Authorization` or `Bearer` header, or a private key. Fleet's
generated `compiled_input` and `compiled_stream` configuration is never shown.
Other values, such as hosts and paths, do appear in the review and in
changelogs, so treat `changelogs/` like your Fleet profiles.

When an agent policy in the profile already exists in Fleet with integration
policies the profile doesn't list, the review names them after the policy
changes. Push leaves them on that agent policy, next to the profile's
integrations:

```text
Fleet integration policies not in the profile (1): the profile's agent policies keep them next to the profile's integrations.
  Push never removes or detaches an integration. Remove one in Kibana if its agent policy should have only the profile's integrations, or add it to the Fleet profile to manage it there.
  linux integration policy 'linux-1' [pkg-7] on agent policy 'Linux'
```

The overview counts them in the `Fleet` row. They are listed on every push,
even when nothing else changes, until you remove them in Kibana or add them
to the profile. Managed agent policies are left out, as push doesn't change
them.

## Dependencies and shared settings

### Integration packages

Each integration policy push creates or updates needs the profile's version of
its package installed in the destination. When Fleet doesn't have the package
at all, push installs that exact version, which suits a new environment.
Installs are part of the plan like any other change: the review and the
changelog list them, and push makes them only after you confirm, or with
`--force`. They happen before any Fleet policy is written. When an install
fails, or Fleet hasn't finished it, push stops before writing policies.

Installing a large package can outlast Kibana's request timeout (two minutes
by default) while Fleet goes on installing. Push then asks Fleet how the
install went for up to five more minutes, and only continues once Fleet
reports the package installed twice in a row, as Fleet rolls back an install
whose last steps fail. Kibana's log has the reason for a failed install.
Fleet in Kibana 9.5 also writes a package's documentation to the AI
knowledge base, which needs the ELSER model; on a stack whose machine
learning nodes can't run it, that step times out and Fleet rolls the install
back.

Kibana downloads each package from its package registry, which must offer that
version for the Kibana version. In an air-gapped stack, point Kibana at a
local package registry or install the packages yourself first; the tooling's
Python wheel bundle does not contain Elastic integration assets.

Push never upgrades, downgrades or repairs a package that is installed: Fleet
installs one version of a package, and changing it affects every policy that
uses it. When another version is installed, or a previous install didn't
finish, push stops and lists the packages; change them in Kibana's
Integrations page, or rebuild the Fleet profile from policies on the installed
version. A profile whose policies need two versions of one package can't be
pushed either. Policies push leaves unchanged need nothing installed.

To have push stop instead of installing, set `install_integrations: false` in
the config, or use `--no-install-integrations` for one push:

```yaml
install_integrations: false  # default: true
```

Push then lists the packages that are missing.

### Shared settings

Referenced outputs, Fleet Server hosts and agent download sources must already
exist in the destination. Fleet policy sync does not change those shared
settings, their defaults or credentials. Profiles containing source-specific
IDs need their references adjusted before pushing to another environment.
Push never changes a managed (hosted) policy, such as the Elastic Cloud agent
policy or a kibana.yml policy marked `is_managed`, and never adds an
integration policy to a managed agent policy: Fleet refuses those changes, and
Kibana resets a managed kibana.yml policy when it restarts. The review lists
such changes as skipped, after the changes push makes, with what the profile
asks for; push applies the rest. Change a managed policy where it is defined.
To stop it being listed, remove it from the profile (that never deletes it in
Fleet) or give it Fleet's values there. A preconfigured policy that isn't
managed is reviewed and pushed like any other, and Kibana keeps the change.

Use the existing Kibana URL, space and TLS configuration. An API key is
optional: without one, use the interactive browser login described in
[Authentication](authentication.md). A proxy login redirect also activates
browser authentication when a key is configured. Building the profile needs
Fleet read privileges in that space; push needs Fleet policy write privileges
and permission to read referenced settings and installed integrations.
Installing an integration also needs Integrations write privileges (`All`). An
authentication or permission failure is reported directly.

Integration variables may contain plaintext credentials. Treat local profiles
and their snapshot as sensitive files. The build replaces opaque stored secret
references and masked values with `__FLEET_SECRET_REDACTED__`. Updating an
existing policy preserves the destination secret for those markers; creating a
policy with an unresolved marker fails until a valid local value is supplied.

The implementation uses Elastic's documented [agent policy APIs](https://www.elastic.co/docs/api/doc/kibana/operation/operation-get-fleet-agent-policies)
and [integration policy APIs](https://www.elastic.co/docs/api/doc/kibana/operation/operation-put-fleet-package-policies-packagepolicyid).
