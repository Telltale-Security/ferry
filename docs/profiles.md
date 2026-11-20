# Profiles

A profile says which rules to enable and how to tune them in one environment.
It's applied in memory to each rule's API form after loading and before
pushing, so rule files never change, and updates to Elastic's rules keep your
tuning.

- [Example](#example)
- [How a profile is applied](#how-a-profile-is-applied)
- [Selecting rules](#selecting-rules)
- [Overriding fields](#overriding-fields)
- [Using a profile](#using-a-profile)
- [Building a profile from Kibana](#building-a-profile-from-kibana)
- [Merging profiles](#merging-profiles)

See [`profiles/example.yml`](../profiles/example.yml) for an annotated
template.

## Example

```yaml
schema_version: 1
name: Acme production
defaults:
  enabled: false                  # every rule starts disabled
match:                            # evaluated in order; later entries win
  - where:
      tags_contain_any: ["OS: Linux", "OS: Windows"]
    set:
      enabled: true
  - where:
      tags_contain_all: ["OS: Windows", "Tactic: Discovery"]
    set:
      enabled: false
  - where:
      type: threshold
      risk_score_above: 70
    set:
      severity: medium
      tags_append: ["Customer: Acme"]
rules:                            # per-rule overrides, applied last
  d9af2479-ad13-4471-a312-f586517f1243:  # Rule name
    enabled: true
    severity: low
```

## How a profile is applied

Three sections apply in this order:

1. **`defaults`:** overrides applied to every rule.
2. **`match`:** overrides for rules that match conditions, in order. Later entries win.
3. **`rules`:** overrides per `rule_id`, applied last. These always win.

## Selecting rules

Each `match` entry needs a non-empty `where` and a `set`. An entry matches
when all of its conditions hold:

| Condition | Value | Matches when |
|---|---|---|
| `tags_contain_any` | `["OS: Linux"]` | At least one tag is present |
| `tags_contain_all` | `["OS: Linux", "Domain: Endpoint"]` | Every tag is present (`[]` matches every rule) |
| `tags_not_contain` | `["OS: macOS"]` | None of the tags are present |
| `type` | `"eql"` or `["eql", "query"]` | Rule type matches |
| `severity` | `"high"` or `["high", "critical"]` | Severity matches |
| `risk_score_above` | `70` | Risk score is greater than the value |
| `risk_score_below` | `30` | Risk score is less than the value |

## Overriding fields

`set`, `defaults` and per-rule overrides may set any top-level field of the
Kibana detection rules API, for example:

| Field | Value |
|---|---|
| `enabled` | `true` or `false` |
| `severity` | `low`, `medium`, `high` or `critical` |
| `risk_score` | `0` to `100` |
| `tags` | A list that replaces the rule's tags |
| `tags_append` | A list added to the rule's tags |

A per-rule override can also keep a setting of a prebuilt rule, for example
the rule name override of External Alerts:

```yaml
rules:
  eb079c62-4481-4d6e-9643-3ca499df7aaa:  # External Alerts
    rule_name_override: rule.name
```

`sync.py pull` and `build_profile.py` write these overrides themselves for
settings analysts changed in Kibana; see
[Settings changed in Kibana](#settings-changed-in-kibana).

Profiles are validated strictly. Unknown keys or conditions, empty `where`
clauses and wrongly typed values are errors rather than being skipped, so a
typo can't silently change what gets pushed. Other applications can read and write the same files.

## Using a profile

The config's `profile` setting selects the profile, and `--profile PATH`
overrides it for one run. It's used by:

| Command | Uses the profile to |
|---|---|
| `sync.py push` | Decide which rules are pushed and enabled, and apply the overrides |
| `validate.py rules` | Report how many rules the profile modifies or disables, and per-rule overrides that match no local rule |
| `validate.py telemetry` | Check the rules the profile enables, and point out disabled rules whose data is available |

Without a profile, every rule counts as enabled unless its own definition
disables it.

Your profiles live in `profiles/`. Everything there except `example.yml` is
gitignored.

### Settings changed in Kibana

When an analyst changes a prebuilt rule in Kibana, such as its rule name
override, severity or schedule, Kibana marks the rule as customized and names
the fields that changed. `sync.py pull` turns each such field whose Kibana
value differs from what the rule file and profile give into a per-rule
override in the profile, so the next push keeps it instead of reverting it,
and every installation the profile is pushed to gets it:

```text
Rule settings changed in Kibana (rule file and profile value -> Kibana's):
  [eb079c62-4481-4d6e-9643-3ca499df7aaa] External Alerts: rule_name_override  message -> rule.name
  Kept 1 setting(s) as per-rule overrides in profiles/acme.yml
```

`build_profile.py` adds the same overrides to the profiles it builds. Some
things are left out:

- **Exception lists and enabled states** are synced in their own ways.
- **Custom rules** aren't covered: pull reports their changes, and their rule
  files stay as they are.
- **Fields removed in Kibana** can't be expressed by a profile; pull reports
  them, and push sets them again.
- **Kibana before 9.1** doesn't say which fields changed; pull reports the
  customized rules instead.

Pull rewrites the profile from its data and keeps its leading comments and
the rule-name comments it writes itself. When rewriting would drop other
comments, pull leaves the file alone and prints the overrides to add.

After a push, Kibana's revision of each rule that matches the local rule is
recorded in `state/rules/<Kibana host>/<space>.yml`. Pull leaves rules that
are still at that revision alone, so a profile change you haven't pushed yet
isn't replaced by Kibana's older value.

## Building a profile from Kibana

`build_profile.py` reads the enabled and disabled state of every detection
rule in the Kibana space (custom and installed prebuilt rules) and writes a
profile that reproduces it. Use it to adopt an existing Kibana setup, or to
refresh a profile after people changed rules in Kibana. With `sync_fleet: true`
it also builds the Fleet profile; see [Fleet policies](fleet.md#building-and-refreshing-the-profile).

Without output options it writes to the paths in the config: the rule profile
to `profile`, and with `sync_fleet: true` the Fleet profile to its configured
path. A file that already exists is only replaced with `--overwrite`, which
builds it anew; add `--base` to refresh it instead, keeping your edits.
`--output` or `--base` builds only the rule profile, and `--fleet-output` or
`--fleet-base` only the Fleet profile.

```text
$ python build_profile.py --output profiles/acme.yml
Loading detection rule states from https://acme-kibana:5601 (space: default) ...
Enablement policy: 2 category match(es), 4 individual override(s)
  default  disabled
  enable   OS: Linux or OS: Windows
  disable  OS: Windows and Tactic: Discovery
Captured 1384 Kibana rule(s): 912 enabled, 472 disabled
Matched 1384 rule(s) to local rules
Rule profile written to profiles/acme.yml
```

### How rules are grouped

Instead of one override per rule, the state is summarized as an ordered
policy, using the rules' tags as categories:

1. **Default (optional):** a `defaults` state that applies to every rule.
2. **Category entries:** broad categories first, then narrower refinements. A category is a single tag, or two tags from different families such as `OS: Windows` with `Tactic: Discovery`.
3. **Individual overrides:** for rules no category explains cheaply. Each one is commented with the rule's name.

The builder prefers uniform categories over broad, mixed ones, and tag
families in this order: `OS`, `Platform`, `Domain`, `Data Source`, `Use Case`,
`Rule Type`, `Tactic`, `Profile`, `Service`, `Promotion`, then custom tags.
Descriptive families (`Threat`, `Noise`, `Performance`, `Vuln`, `Mitre Atlas`)
only form categories for larger groups. `Resources` tags and internal `__` tags
are never used.

Before writing, the builder applies the result and checks that the effective
state of every captured rule, and every local rule, is unchanged. Grouped
profiles also govern future rules: a new rule follows the categories its tags
match, and the default otherwise.

When rule directories are configured, the local rules' tags are used for
grouping. Local rules that are missing from Kibana, such as rules newer than
the ones installed there, are disabled in the profile, because Kibana doesn't
run them. Pass `--keep-missing` to let them keep the state their rule file and
the base profile give them instead. Elastic's rule files don't set `enabled`,
so that usually means enabled, and push would then create and enable them.

### Options

| Option | Effect |
|---|---|
| `--output PATH` | Rule profile to write (default: the config's `profile`) |
| `--base PATH` | Start from an existing profile. Its matches, defaults and tuning are kept; captured states replace its per-rule `enabled` values. |
| `--name NAME` | Profile name (default: the base profile's name, or the output file name) |
| `--no-group` | Write one explicit enabled/disabled override per captured rule |
| `--keep-missing` | Let local rules that are absent from Kibana keep the state their rule file and the base profile give them, instead of disabling them. Requires rule directories. |
| `--fleet-output PATH` | Fleet profile to write (default, with `sync_fleet: true`: the config's Fleet profile path) |
| `--fleet-base PATH` | Refresh an existing Fleet profile: its edits are kept, Fleet's current policies fill in the rest. See [Fleet policies](fleet.md#building-and-refreshing-the-profile). |
| `--overwrite` | Replace existing output files, including refreshing a profile in place with `--base` or `--fleet-base` |

It also accepts `--config`, `--rules-dir` and `--no-cache`; see
[Common options](commands.md#common-options).

To refresh an existing profile in place:

```bash
python build_profile.py --base profiles/acme.yml --overwrite   # profiles/acme.yml is the config's profile
```

The command only reads Kibana. It captures enablement only: query edits,
exceptions and actions made in Kibana aren't imported. Use
[`sync.py pull`](commands.md#syncpy-pull) for custom rule content and
exceptions.

## Merging profiles

```bash
python build_profile.py --merge profiles/windows.yml profiles/linux.yml \
  --output profiles/combined.yml
```

With the installed CLI, run `detection-tooling build-profile` with the same
arguments. The merge combines two or more detection rule profiles without
connecting to Kibana. Profiles with only defaults and per-rule overrides can
be merged using just the input files and the output path.

For profiles with `match` entries, the command evaluates each input's ordered
matches against the local rule definitions from the config or `--rules-dir`.
The combined file records those results as per-rule overrides. For rules
outside those directories, including rules added later, the merged defaults
and any explicit per-rule assignments apply.

### Resolving conflicts

The merge keeps assignments supplied by one profile and combines additions
from `tags_append`. If profiles assign different values to the same default
or rule field, the prompt lists the values and their source files.

- Press **Enter** to choose `enabled: true` in an enablement conflict.
- Type a number to choose the corresponding value. Use this for other
  fields or to choose `enabled: false`.
- Type `a` to choose `enabled: true` for this conflict and the remaining
  enablement conflicts. Other field conflicts still prompt.
- Type `q` to cancel. The command writes the output after all conflicts
  are resolved.

### Merge options

| Option | Effect |
|---|---|
| `--merge PROFILE PROFILE [PROFILE ...]` | Two or more input profile paths |
| `--output PATH` | Required path for the combined YAML file |
| `--name NAME` | Name in the combined profile. Defaults to the output filename stem. |
| `--overwrite` | Replace an existing output file after the merge succeeds |
| `--config PATH` | Environment config for evaluating `match` entries. Defaults to `config.yml` in the workspace. |
| `--rules-dir PATH` | Use this local rule directory for evaluating `match` entries. Repeat to use several directories in place of the configured directories. |
| `--no-cache` | Parse and validate local rules again when evaluating `match` entries |

Input paths and `--output` are relative to the current directory. To use the
combined profile, set `profile` in the environment config or pass
`--profile profiles/combined.yml` to a command that applies profiles. See
[using a profile](#using-a-profile).
