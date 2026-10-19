# detection-tooling

Repository-agnostic tooling for validating, comparing, pulling, and deploying
Elastic detection rules and capturing Kibana rule states as profiles.
Rule content stays in separate repositories, while
this repository owns operational profiles and the deployment workflow.

The CLI builds on the official
[`elastic/detection-rules`](https://github.com/elastic/detection-rules) library,
included as a pinned git submodule.

## Repository structure

```text
detection-tooling/
├── main.py                        # rule management and profile CLI
├── profile_grouping.py            # category and exception inference
├── telemetry.py                   # live required-field inspection
├── requirements.txt               # Python dependencies
├── profiles/
│   └── example.yml                # multi-repository profile example
└── external/elastic/
    └── detection-rules/           # official Elastic library submodule
```

## Setup

Python 3.12 and a recursive clone are recommended. The pinned Elastic toolchain
only advertises and builds with Python 3.12; newer interpreters may not be
supported by all of its dependencies:

```bash
git submodule update --init --recursive
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The requirements install the KQL and Kibana libraries from the pinned submodule
checkout. The `detection_rules` source is loaded directly from that same
checkout, avoiding its unpinned Git dependencies and keeping the EQL version
consistent with the bundled KQL parser.

If an existing virtual environment contains an older standalone
`detection-rules` installation, remove that installed distribution before
upgrading this tooling's dependencies:

```bash
python -m pip uninstall detection-rules
python -m pip install --upgrade -r requirements.txt
python -m pip check
```

For example, an installed `detection-rules 1.6.31` still declares
`eql==0.9.19`, which conflicts with a newer submodule's KQL parser. Removing
version pins from `requirements.txt` leaves that old distribution installed.
The tooling loads `detection_rules` directly from the submodule, so a separate
installation of the root package is unnecessary.

Unpinned requirements allow pip to select the newest versions compatible with
the dependencies declared by the bundled libraries. Use
[`--upgrade`](https://pip.pypa.io/en/stable/cli/pip_install/#cmdoption-U) to update
packages already installed in the environment.

For Kibana operations, use a Kibana API key with sufficient Elastic Security
rule privileges. Building a profile only requires permission to read rules.

## Quick start

Profiles are the recommended interface because they keep a deployment's rule
sources and overrides together:

```bash
python main.py test --profile profiles/example.yml
python main.py telemetry --profile profiles/example.yml
python main.py deploy --profile profiles/example.yml
python main.py pull --profile profiles/example.yml
```

For an ad hoc run, pass one or more rule directories directly. Repeating
`--rules-dir` combines content from multiple repositories:

```bash
python main.py test \
  --rules-dir ../detection-rules/rules \
  --rules-dir ../another-detection-rules/rules
```

CLI paths are resolved from the current working directory. Paths stored in a
profile are resolved from the directory containing that profile, which makes a
profile portable with the repository.

## Environment variables

Create `.env` in the `detection-tooling` root if desired; it is gitignored and
loaded automatically:

```env
KIBANA_URL=https://your-kibana:5601
ELASTIC_API_KEY=your_base64_encoded_api_key
# ELASTICSEARCH_URL=https://your-elasticsearch:9200
# ELASTIC_CLOUD_ID=deployment-name:base64-data
# KIBANA_SPACE=default
# IGNORE_SSL_ERRORS=1
# PROFILE=profiles/customer.yml
# RULE_DIRS=../rules-one/rules:../rules-two/rules
```

`RULE_DIRS` uses the operating system path separator (`:` on Linux/macOS and
`;` on Windows). Source precedence is `--rules-dir`, then `RULE_DIRS`, then the
selected profile's `rule_dirs`.

## Commands

### Build a profile from Kibana

`build-profile` reads the enabled and disabled detection rules in the selected
Kibana space and summarizes their states as category matches and individual
exceptions. It includes both custom and installed prebuilt rules, using stable
`rule_id` values from the
[list rules API](https://www.elastic.co/docs/api/doc/kibana/operation/operation-findrules).

```bash
python main.py build-profile \
  --output profiles/customer.yml
```

Connection settings use the same `KIBANA_URL`, `ELASTIC_API_KEY`, `KIBANA_SPACE`,
and `IGNORE_SSL_ERRORS` environment variables as deployment, or the corresponding
CLI flags. The command only reads Kibana and writes a local YAML file.

Grouping is automatic. The builder describes the captured states as an ordered
policy, using the rules' tags as categories:

1. Optionally, a default state for every rule, written as `defaults`.
2. Category entries, broad categories first and narrower refinements after
   them. A category is a single tag or two tags from different families, such
   as `OS: Windows` with `Tactic: Discovery`. Entries with the same state and
   tags from one family share a `tags_contain_any` list.
3. Individual overrides for rules that no category explains cheaply.

For example, a deployment that enables only Linux and Windows rules, plus one
other rule, becomes:

```yaml
defaults:
  enabled: false
match:
  - where:
      tags_contain_any: ["OS: Linux", "OS: Windows"]
    set:
      enabled: true
rules:
  specific-rule-id:  # Endpoint Security (Elastic Defend)
    enabled: true
```

Each per-rule override is followed by a comment with the rule's name, taken
from the local definition when available and otherwise from Kibana. Comments
are not part of the profile data; a later `--overwrite` regenerates them.

Refinements layer on top of broader entries. A later entry such as
`tags_contain_all: ["OS: Windows", "Tactic: Discovery"]` with
`enabled: false` disables the Windows Discovery rules again.

The builder prefers uniform categories over broad, mixed ones, and tag families
in this order: `OS`, `Platform`, `Domain`, `Data Source`, `Use Case`,
`Rule Type`, `Tactic`, `Profile`, `Service`, `Promotion`, then custom tags.
Descriptive families (`Threat`, `Noise`, `Performance`, `Vuln`, and
`Mitre Atlas`) only form categories for larger groups. `Resources` tags and
internal `__` tags are never used. The command prints the generated default and
entries in plain language.

Grouping is a deterministic heuristic; it does not guarantee the shortest
possible profile. Before writing, the builder applies the result and verifies
the effective state of every captured rule and every known local rule,
including local-only rules.

Add `--no-group` to retain one explicit enabled/disabled override per captured
rule. Grouped profiles also govern future rules: rules whose tags match a
generated category follow it, and a generated default applies to every other
rule, including rules from repositories added later. Individual snapshots only capture the known rule IDs.

The generated profile can be used immediately with `test`, `telemetry`, and
`deploy`. Repeat `--rules-dir` to include multiple repositories; saved paths are
relative to the output profile. Rule directories are optional for capturing
states, but local rule definitions are required to validate or deploy them.
When local sources are supplied, grouping uses the local tags for matching rule
IDs so the resulting categories work with the definitions that will be deployed.
With no local sources, grouping uses the tags returned by Kibana.
Rules present only in Kibana are included in the profile and reported when
local sources are supplied; their definitions can be added separately (`pull`
supports custom rules).

Use an existing profile as a base to retain its match entries, tuning overrides,
telemetry settings, and pull destination:

```bash
python main.py build-profile \
  --profile profiles/base.yml \
  --output profiles/customer.yml
```

For rules returned by Kibana, the captured `enabled` value replaces any existing
per-rule `enabled` override. The grouped result preserves the captured state
using existing category entries, additional category entries, or individual
exceptions. Other overrides, the existing match entries, and an existing
`defaults` state are preserved. A generated default is only added when the base
profile has none; it runs before the existing match entries, so their
assignments remain in effect.
`PROFILE` can also select the base profile. Relative source and pull paths are
rebased when the output is in another directory.

Local rules absent from Kibana are reported and keep their existing source or
profile behavior. Preserving that behavior can require extra category entries
or overrides when it differs from the captured policy. Add `--disable-missing`
to explicitly disable those local rules instead. This option requires local
sources. Future rules added to the
repositories follow the profile's category matches and any applicable per-rule
overrides, or their source defaults when no enablement override matches.

An existing output file requires `--overwrite`, including when refreshing the
base profile in place. Empty or malformed Kibana results fail without writing
a profile. The command captures enablement only; query edits, exceptions,
actions, and other Kibana tuning are not imported.

### Validate rules

`test` loads all configured rule directories and runs the Elastic schema and
query validators:

```bash
python main.py test --profile profiles/example.yml
```

When a profile is selected, the command also reports how many rules its
overrides would modify or disable. Validation still runs against the source
TOML; profiles never rewrite rule files.

### Validate telemetry

`telemetry` checks the `required_fields` metadata of every enabled rule against
live Elasticsearch. When neither a profile nor rule directories are supplied,
the command loads all currently enabled detection rules from Kibana:

```bash
python main.py telemetry \
  --kibana-url https://your-kibana:5601 \
  --elasticsearch-url https://your-elasticsearch:9200 \
  --api-key YOUR_API_KEY
```

The same API key is used for Kibana and Elasticsearch. `KIBANA_URL`,
`ELASTICSEARCH_URL`, `ELASTIC_API_KEY`, and optionally `KIBANA_SPACE` can be set
in `.env`, so the active-rule check can be run as simply as:

```bash
python main.py telemetry
```

Rule source precedence is `--rules-dir`, then `RULE_DIRS`, then a selected
profile's `rule_dirs`, then enabled Kibana rules. Supplying any local rule source
keeps the validation local and does not query Kibana for rule definitions.

When a profile is supplied, its overrides determine the effective enabled rule
set. Disabled rules do not affect the exit status, but the command also inspects
them and warns when a disabled rule's required telemetry is fully available.

A field is available only when it is mapped with exactly the declared type and
at least one document containing the field exists inside the observation
window. The default window is `24h`. Configure another duration and fallback
indices for rules without `index` metadata in the profile:

```yaml
telemetry:
  fallback_index_patterns:
    - logs-*
  lookback: 7d
  timestamp_field: "@timestamp"
```

Use `--fallback-index-pattern`, `--lookback`, and `--timestamp-field` for ad hoc
overrides. Empty or malformed `required_fields` metadata is reported as
`unknown`, not as successful telemetry coverage. The command exits non-zero for
both unavailable and unknown rules, making it safe to use as a deployment gate.

### Deploy rules

`deploy` applies the selected profile in memory and imports rules into Kibana in
batches of 100:

```bash
python main.py deploy --profile profiles/customer.yml
```

Existing custom rules are listed before import. In an interactive terminal the
CLI asks for confirmation; use `--overwrite` for a deliberate non-interactive
deployment:

```bash
python main.py deploy --profile profiles/customer.yml --overwrite
```

Connection settings can also be supplied explicitly:

```bash
python main.py deploy \
  --profile profiles/customer.yml \
  --kibana-url https://your-kibana:5601 \
  --api-key YOUR_API_KEY \
  --space default \
  --ignore-ssl-errors
```

### Compare and pull rules

`pull` exports Kibana custom rules and compares them to every configured local
source. It reports new, changed, unchanged, and local-only rules. Changed local
rules are never overwritten; selected Kibana-only rules are added as TOML:

```bash
python main.py pull --profile profiles/customer.yml
```

The output directory is selected in this order:

1. `--directory`
2. the profile's `pull_directory`
3. `<rules-dir>/pulled` when exactly one rule directory is configured

With multiple sources, an explicit `pull_directory` or `--directory` is
required. Use `--yes` to add every new rule without an interactive selection.

## Profiles

A profile owns the deployment context and can combine multiple rule
repositories:

```yaml
rule_dirs:
  - ../../detection-rules/rules
  - ../../another-detection-rules/rules

pull_directory: ../../detection-rules/rules/pulled

match:
  - where:
      tags_contain_any:
        - "OS: macOS"
    set:
      enabled: false

rules:
  "d9af2479-ad13-4471-a312-f586517f1243":
    severity: low
    risk_score: 21
```

`defaults` applies its overrides to every rule first. `match` entries are then
evaluated in order and all matching overrides are layered. Per-rule overrides
are applied last and therefore take precedence:

```yaml
defaults:
  enabled: false     # disable everything not enabled below

match:
  - where:
      tags_contain_any: ["OS: Linux", "OS: Windows"]
    set:
      enabled: true
```

Supported `where` conditions:

| Condition | Value | Matches when |
|---|---|---|
| `tags_contain_any` | `["OS: Linux"]` | At least one tag is present |
| `tags_contain_all` | `["OS: Linux", "Domain: Endpoint"]` | Every tag is present |
| `tags_not_contain` | `["OS: macOS"]` | None of the tags are present |
| `type` | `"eql"` or `["eql", "query"]` | Rule type matches |
| `severity` | `"high"` or `["high", "critical"]` | Severity matches |
| `risk_score_above` | `70` | Risk score is greater than the value |
| `risk_score_below` | `30` | Risk score is less than the value |

Overrides may set any top-level field accepted by the Kibana detection rules
API. `tags_append` is a tooling-only convenience that extends the current tag
list instead of replacing it. See [`profiles/example.yml`](profiles/example.yml)
for an annotated template.

## CLI reference

```text
python main.py build-profile --output PATH [--profile PATH] [--rules-dir PATH ...]
                             [--kibana-url URL] [--api-key KEY] [--space SPACE]
                             [--no-group] [--disable-missing] [--overwrite]
                             [--ignore-ssl-errors]
python main.py test   [--profile PATH] [--rules-dir PATH ...]
python main.py telemetry [--profile PATH] [--rules-dir PATH ...]
                         [--elasticsearch-url URL | --cloud-id ID]
                         [--kibana-url URL] [--space SPACE]
                         [--api-key KEY] [--fallback-index-pattern PATTERN ...]
                         [--lookback DURATION] [--timestamp-field FIELD]
                         [--timeout SECONDS] [--ignore-ssl-errors]
python main.py deploy [--profile PATH] [--rules-dir PATH ...]
                      [--kibana-url URL] [--api-key KEY] [--space SPACE]
                      [--overwrite] [--ignore-ssl-errors]
python main.py pull   [--profile PATH] [--rules-dir PATH ...]
                      [--directory PATH] [--yes]
                      [--kibana-url URL] [--api-key KEY] [--space SPACE]
                      [--ignore-ssl-errors]
```

## Updating the Elastic dependency

Run these commands from the `detection-tooling` root. Update the submodule to
the latest upstream revision:

```bash
git submodule update --init --remote --checkout external/elastic/detection-rules
```

`--remote` fetches upstream updates. Without it, `git submodule update` restores
the revision already pinned by this repository. See the
[Git submodule documentation](https://git-scm.com/docs/git-submodule#Documentation/git-submodule.txt---remote).

This updates both Elastic's rule content and its Python library. With your
virtual environment active, refresh dependencies and validate the rules:

```bash
python -m pip install --upgrade -r requirements.txt
python -m pip check
python main.py test --rules-dir external/elastic/detection-rules/rules
```

If upstream changes its dependencies, update `requirements.txt` to match the
requirements of the selected submodule revision before validating.

The rule files can be used directly from the submodule. For a profile saved
under `profiles/`, configure the source relative to that profile:

```yaml
rule_dirs:
  - ../external/elastic/detection-rules/rules
```

After validation, record the new submodule revision in this repository so
other checkouts use the same revision:

```bash
git add external/elastic/detection-rules
git commit -m "Update Elastic detection rules"
```

Existing profile overrides continue to apply by `rule_id`. Newly added rules
follow their source defaults unless the profile overrides them.

The CLI's `python main.py pull` command retrieves custom rules from Kibana.
Upstream submodule updates use Git.
