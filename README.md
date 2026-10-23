# detection-tooling

Tooling for managing Elastic detection rules across repositories and Kibana
spaces:
- **Build a profile** from Kibana: which rules are enabled or disabled, and how they are tuned.
- **Sync** local rules with Kibana: pull new custom rules, and push rules with a profile applied.
- **Validate** rules, both their schema and queries and the live telemetry they need.

Rule content stays in separate repositories. The
scripts build on the official
[`elastic/detection-rules`](https://github.com/elastic/detection-rules)
library, included as a pinned git submodule.

## Repository structure

```text
detection-tooling/
├── build_profile.py        # build a profile from Kibana's rule states
├── sync.py                 # sync.py pull | sync.py push
├── validate.py             # validate.py rules | validate.py telemetry
├── config.example.yml      # environment config template
├── profiles/
│   └── example.yml         # annotated profile template
├── detection_tooling/      # shared code used by the scripts
│   ├── config.py           # environment config loading
│   ├── profiles.py         # profile format, validation and application
│   ├── grouping.py         # turns rule states into category matches
│   ├── rules.py            # local rule loading (cached, parallel) and comparison
│   ├── diff.py             # readable field changes for push
│   ├── review.py           # changelog viewer and per-run logs
│   ├── elastic.py          # Kibana and Elasticsearch access
│   └── telemetry.py        # required-field checks
└── external/elastic/
    └── detection-rules/    # official Elastic library submodule
```

## Setup

Python 3.12 and a recursive clone are recommended. The pinned Elastic toolchain
only advertises and builds with Python 3.12:

```bash
git submodule update --init --recursive
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The requirements install the KQL and Kibana libraries from the pinned submodule
checkout, and the scripts load `detection_rules` straight from that checkout.
If an older standalone `detection-rules` distribution is installed in the
environment, remove it first (`python -m pip uninstall detection-rules`) so its
pinned EQL version does not conflict with the submodule's KQL parser.

Interactive push reviews use `less`; make sure it is installed.

Use a Kibana API key with Elastic Security rule privileges. Building a profile
and `sync.py push --dry-run` only need permission to read rules.

## Configuration

Two kinds of files drive the scripts:

| File | Holds | Example |
|---|---|---|
| Environment config | Rule directories, pull directory, default profile, Kibana/Elasticsearch connection, telemetry settings | `config.yml`, `environments/acme.yml` |
| Profile | Which rules to enable and how to tune them | `profiles/acme.yml` |

Start from the template:

```bash
cp config.example.yml config.yml
```

`config.yml` next to the scripts is used by default. For several
environments, keep one config per environment and pick it with `--config`:

```bash
python sync.py push --config environments/acme.yml
```

`config.yml`, `environments/` and everything in `profiles/` except the example
are gitignored.

```yaml
rule_dirs:                       # relative to the config file
  - external/elastic/detection-rules/rules
  - ../detection-rules/rules
pull_directory: ../detection-rules/rules/pulled
profile: profiles/acme.yml       # used when --profile is not given
kibana:
  url: https://acme-kibana:5601
  space: default
elasticsearch:
  url: https://acme-es:9200
api_key_env: ACME_ELASTIC_API_KEY  # default: ELASTIC_API_KEY
preserve_exceptions: true        # retain Kibana exception attachments on push
sync_exceptions: true            # pull and push rule exception lists
exceptions_directory: exceptions/acme  # default: exceptions/<Kibana host>/<space>
telemetry:
  fallback_index_patterns: [logs-*]
  lookback: 24h
  timestamp_field: "@timestamp"
  workers: 4
  msearch_batch_size: 20
  mapping_cache_ttl: 300
  enabled_only: false
```

API keys are never stored in the config. They come from the environment or
from `.env` next to the scripts (gitignored, loaded automatically):

```env
ELASTIC_API_KEY=your_base64_encoded_api_key
ACME_ELASTIC_API_KEY=another_key
# Used when the config file leaves them out:
KIBANA_URL=https://your-kibana:5601
# KIBANA_SPACE=default
# ELASTICSEARCH_URL=https://your-elasticsearch:9200
# ELASTIC_CLOUD_ID=deployment-name:base64-data
# IGNORE_SSL_ERRORS=1
```

Values in the config file win over environment variables, which only fill in
what the file leaves out. This way, switching `--config` can never reach
another environment's Kibana through a leftover variable. The same API key is
used for Kibana and Elasticsearch.

Every script also accepts `--profile PATH` and `--rules-dir PATH` (repeatable)
to override the config for one run. These paths are relative to the current
directory.

## Loading rules

Loading a rule parses and validates its query with Elastic's library, which is
slow, especially for ES|QL rules. Two things keep runs fast:

- **Cache:** loaded rules are stored in `.cache/rules/` (gitignored), keyed by
  each rule file's content. The next run only parses new or changed files, so
  loading 2,000 unchanged rules takes well under a second.
- **Parallel parsing:** uncached files are parsed by up to 8 worker processes,
  fewer when free memory is low (each needs about 1 GB). A full load of the
  Elastic rules takes about 30 seconds instead of almost two minutes.

A cache file belongs to one exact version of the Elastic library: the
submodule's files, the installed Python packages and any `DR_*` settings. When
any of these changes, the next run builds a fresh cache, and the cache files
of older versions are cleaned up automatically. Pass `--no-cache` to any
script to parse and validate every file again without the cache. Deleting
`.cache/` is always safe.

## Profiles

A profile only describes rule selection and overrides. It's applied in memory
to each rule's API form, so rule files are never changed:

```yaml
schema_version: 1
name: Acme production
defaults:
  enabled: false              # every rule starts disabled
match:                        # evaluated in order; later entries win
  - where:
      tags_contain_any: ["OS: Linux", "OS: Windows"]
    set:
      enabled: true
  - where:
      tags_contain_all: ["OS: Windows", "Tactic: Discovery"]
    set:
      enabled: false
rules:                        # per-rule overrides, applied last
  d9af2479-ad13-4471-a312-f586517f1243:  # Rule name
    enabled: true
    severity: low
```

Supported `where` conditions (an entry matches when all of them hold):

| Condition | Value | Matches when |
|---|---|---|
| `tags_contain_any` | `["OS: Linux"]` | At least one tag is present |
| `tags_contain_all` | `["OS: Linux", "Domain: Endpoint"]` | Every tag is present (`[]` matches every rule) |
| `tags_not_contain` | `["OS: macOS"]` | None of the tags are present |
| `type` | `"eql"` or `["eql", "query"]` | Rule type matches |
| `severity` | `"high"` or `["high", "critical"]` | Severity matches |
| `risk_score_above` | `70` | Risk score is greater than the value |
| `risk_score_below` | `30` | Risk score is less than the value |

`set`, `defaults` and per-rule overrides may set any top-level field of the
Kibana detection rules API. `tags_append` adds to the tags instead of
replacing them.

Profiles are validated strictly. Unknown keys or conditions, empty `where`
clauses and wrongly typed values are errors rather than being skipped. The
format can also be used by other applications.
See [`profiles/example.yml`](profiles/example.yml) for an annotated template.

## Commands

### Build a profile: `build_profile.py`

Reads the enabled and disabled state of every detection rule in the Kibana
space (custom and installed prebuilt rules) and writes it as a profile:

```bash
python build_profile.py --output profiles/acme.yml
```

The state is summarized as an ordered policy, using the rules' tags as
categories:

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
grouping, and local rules missing from Kibana keep their current behavior.

| Option | Effect |
|---|---|
| `--base PATH` | Start from an existing profile. Its matches, defaults and tuning are kept; captured states replace its per-rule `enabled` values. |
| `--name NAME` | Profile name (default: the base profile's name, or the output file name). |
| `--no-group` | Write one explicit enabled/disabled override per captured rule. |
| `--disable-missing` | Disable local rules that are absent from Kibana. Requires rule directories. |
| `--overwrite` | Replace an existing output file, including refreshing a profile in place with `--base`. |

The command only reads Kibana. It captures enablement only: query edits,
exceptions and actions made in Kibana aren't imported (use `sync.py pull` for
custom rule content).

### Pull rules: `sync.py pull`

Exports Kibana's custom rules and compares them with the local rules. It
reports new, changed (with the fields that differ) and unchanged rules, plus
how many local rules aren't custom rules in Kibana. Changed local rules are
never overwritten. Selected new rules are written as TOML:

```bash
python sync.py pull          # asks which new rules to add
python sync.py pull --yes    # adds every new rule
```

New rules go to `--directory`, else the config's `pull_directory`, else
`<rules-dir>/pulled` when exactly one rule directory is configured. Rules
that only convert with query-schema validation turned off get a `.warnings`
file next to them explaining what to fix.

When a rule already exists locally, pull retains its `min_stack_version` and
`min_stack_comments` during validation. This keeps newer query syntax from
being checked against older Stack grammars after Kibana's export drops that
metadata. The exported query is still validated; local validation-bypass flags
are not inherited. New rules use the normal validation targets and warning fallback.

Pull also brings the local exception files up to date; see [Exceptions](#exceptions).

### Push rules: `sync.py push`

Makes Kibana match the local rules with the profile applied. In a terminal,
push opens the full changelog in a scrollable viewer. Use the arrow keys or
Page Up / Page Down to scroll, `/` to search, and `q` to return to the prompt:

```text
Apply changes? [y] yes / [n] cancel / [r] read changelog again:
```

`y` applies the reviewed changes, `n` cancels, and `r` reopens the same
changelog. Additions, new values and enabled rules are green; removals, old
values and disabled rules are red; updated rules are yellow. Set `NO_COLOR`
to disable colors.

```bash
python sync.py push                  # review, then choose y / n / r
python sync.py push --dry-run        # review only, with no apply prompt
python sync.py push --all            # also push the rules the profile disables
python sync.py push --force          # apply without the viewer or confirmation
python sync.py push --dry-run --verbose --diff > preview.txt  # full plain-text preview
```

When input or output is redirected, push prints a plain-text dry run without
prompting. `--force` explicitly applies changes in unattended runs.

Existing rules keep their Kibana exception attachments by default, including
rule-specific and shared exception lists. Local or profile changes to
`exceptions_list` are ignored for existing rules while preservation is enabled.
Attachments are refreshed immediately before importing, so changes made while
reviewing the plan are also kept. New rules use their local exception references.

To let local rules and profile overrides control exception attachments, set this
in the environment config:

```yaml
preserve_exceptions: false  # default: true
```

With `false`, missing or empty local `exceptions_list` references detach existing
exception lists from updated rules. The preview and saved changelog show the
selected policy and any planned attachment changes. Attachments declared in
exception files are kept either way. The rule import itself never changes
exception list contents (`overwrite_exceptions=false`); the lists are synced
separately (see [Exceptions](#exceptions)).

Push also sends local exception list changes to Kibana; see [Exceptions](#exceptions).

Which rules are pushed:

- **By default:** only the rules the profile enables are created or updated. Rules the profile disables aren't pushed, but if they already exist in Kibana and are enabled there, they're disabled.
- **With `--all`:** every rule in the rule directories is created or updated. The profile still decides which are enabled; the rest are pushed disabled.
- **Never deleted:** push never deletes rules. Kibana rules that aren't in the rule directories are left alone.

The overview groups the changes:

```text
  Create        86  new rules (86 enabled, 0 disabled)
  Update        77  existing rules push overwrites with the local version: 30 newer locally, 47 same version
  Enable         0  rules that are disabled in Kibana
  Disable        0  rules that are enabled in Kibana
  Unchanged   1957  rules need no change
  Untouched    131  Kibana rules that are not in the rule directories
```

Each section then lists its rules. The viewer includes every rule and full
field diffs. Printed previews show the first 20 rules per section;
`--verbose` lists every rule.

An **update** means the rule already exists in Kibana, but Kibana's copy
differs from the local rule with the profile applied. Push replaces Kibana's
copy with the local one. For each update, the overview explains why the copies
differ and what changes in every field. Values read as Kibana's value -> the
value push writes, and `+`/`-` mark what push adds and removes:

```text
  [2856446a-34e6-435b-9fb5-f8f040bfa7ed] Account Discovery Command via SYSTEM Account
      Elastic prebuilt rule; same version (217) in Kibana and locally; only the profile's overrides differ
      tags  +Customer: Acme  (set by the profile)

  [ffba7c69-13b3-4b6d-a747-2947e73c967c] AWS Control Plane Access by Suspicious Process
      Elastic prebuilt rule; version 1 in Kibana, 2 locally
      query            4 lines added, 0 removed
      required_fields  3 added
                       + process.code_signature.subject_name (keyword)
                       + process.code_signature.trusted (boolean)
                       + process.name (keyword)
```

The reasons in the summary line are:

| Reason | Meaning |
|---|---|
| edited in Kibana | An Elastic prebuilt rule that someone customized in Kibana; push discards those edits |
| newer in Kibana | Kibana's copy has a higher version than the local rule; check before overwriting it |
| profile overrides | The rule file matches Kibana; only the profile's overrides differ |
| newer locally | The local rule has a higher version, e.g. after updating the Elastic submodule |
| same version | Same version number but different content, e.g. unreleased changes in the rule files |

For printed previews, add `--diff` to see every changed line of text fields
such as `query`, `note` and `setup`, and every added or removed list item.

Content is compared after ignoring Kibana's bookkeeping fields and the defaults
it fills in. A rule only shows up as updated when its content really differs.
Kibana may mark updated Elastic prebuilt rules as customized.

After `y` (or with `--force`), push imports the new and changed rules in batches
of 100 (overwriting by `rule_id`), then reads Kibana again and enables or disables
rules until their state matches the profile. Any failed import or state change
is listed, and the command exits non-zero.

Every applied run saves a unique timestamped `push-*.log` in `changelogs/`
next to the scripts (gitignored). Use `--changelog-dir PATH` to choose another
directory. The file contains the target Kibana and space, config, profile,
rule directories, every planned change with full diffs, and the application
output and result, including errors or interruption. Logs contain plain text
without color codes, even when the terminal preview is colored. The log is
written before applying changes; cancellation and dry runs create no log.

Without a profile, every rule counts as enabled unless its own definition
disables it.

### Validate rules: `validate.py rules`

Loads every configured rule directory, which runs the Elastic schema and
query validators, and lists every rule file that fails. With a profile, it
also reports how many rules the profile modifies or disables, and per-rule
overrides that match no local rule:

```bash
python validate.py rules
```

Unchanged rules come from the cache: they passed the same checks before, with
the same Elastic library. The output says how many. `--no-cache` checks every
file again.

### Validate telemetry: `validate.py telemetry`

Checks the `required_fields` of every enabled rule against live
Elasticsearch:

```bash
python validate.py telemetry                  # local rules with the profile applied
python validate.py telemetry --from-kibana    # the rules currently enabled in Kibana
python validate.py telemetry --enabled-only   # skip readiness advice for disabled rules
```

A field is available only when it's mapped with exactly the declared type and
at least one document inside the observation window contains it. Rules
without `index` metadata use the config's `telemetry.fallback_index_patterns`.
With a profile, the command also warns about disabled rules whose telemetry is
fully available.

Equivalent positive index-pattern lists share a scope, even when reordered or
duplicated. Scopes containing exclusions or date math keep their original
order. Mapping checks use four concurrent requests by default. Document
checks use `_msearch` batches of 20 scopes, with at most four concurrent
searches and one shard request per node for each search. Set `--workers` and
`--msearch-batch-size` (or the matching `telemetry` config keys) to tune this.
Every scope uses the same fixed observation window for the run. Failed,
partial or timed-out requests are reported as `unknown`, so they cannot be
mistaken for missing telemetry.

Successful mapping results are cached for five minutes in `.cache/telemetry/`,
isolated by Elasticsearch endpoint/cloud ID, API-key identity, index scope
and requested fields. Credentials are never written to the cache. Document
presence is always checked live. Use `--refresh-mappings` after changing
mappings, aliases, index membership or access rights; use
`--mapping-cache-ttl 0` to disable this cache. The TTL is also configurable as
`telemetry.mapping_cache_ttl`. `--no-cache` continues to control rule parsing
only. `--enabled-only` skips disabled-rule advice; `--no-enabled-only` restores
it when `telemetry.enabled_only: true` is configured.

The report shows separate times for rule loading, mapping checks and document
searches, plus scope, request and cache-hit counts. In an interactive terminal,
the colored report opens in a scrollable `less` viewer: arrows or PgUp/PgDn
scroll, `/` searches, and `q` exits. Available counts are green, unavailable
results red, and unknown results or disabled-rule advice yellow. `NO_COLOR`
disables colors; redirected output is plain text.

Every completed validation saves a plain-text report to
`reports/telemetry/telemetry-<timestamp>-<unique-id>.txt` (gitignored), including
failed and unknown results. The terminal prints its full path after viewing.
Use `--report-dir PATH` to select another directory.

Use `--lookback`, `--fallback-index-pattern`, `--timestamp-field` and
`--timeout` to override the config for one run. Empty or malformed
`required_fields` metadata is reported as `unknown`. The command exits non-zero
when any rule is unavailable or unknown, so it can gate a push.

With `ignore_ssl_errors: true`, telemetry prints one notice that TLS certificate
verification is disabled. Repeated warnings from individual requests are suppressed.

## Exceptions

`sync.py pull` and `sync.py push` keep the exception lists attached to rules in
sync with local files. This covers every rule with exceptions, custom or Elastic
prebuilt, so exceptions added to a prebuilt rule from an alert are included.

| Setting | Effect |
|---|---|
| `sync_exceptions: true` (default) | Pull and push exception lists |
| `pull_exceptions`, `push_exceptions` | Override one direction; for example `sync_exceptions: false` with `pull_exceptions: true` only saves them |
| `exceptions_directory: PATH` | Where the files live (relative to the config file) |
| `--no-exceptions` | Skip exceptions for one pull or push |
| `--exceptions-directory PATH` | Use another directory for one run |

### Files

Each list is one YAML file named after its `list_id`, holding:
- the list;
- the rules it's attached to (`rules:`);
- its items: conditions, OS scope, comments, and who made or changed each item and when.

The files keep Kibana's API fields apart from internal ids and version tokens.
Elastic's detection-rules TOML exception format can't hold `os_types` or comment
authors, so these files use their own layout.

Exceptions belong to one Kibana space, so by default they live in
`exceptions/<Kibana host>/<space>/` next to the scripts (gitignored), and
environments never share a directory. Set `exceptions_directory` to keep them
elsewhere, for example in a private repository: they contain host and user names.

### How syncing works

Every list and item in a file records Kibana's `updated_at` from its last sync.
Comparing it with Kibana's current value tells which side changed.

What pull does:
- **Takes Kibana's changes:** new and changed lists and items from Kibana.
- **Removes Kibana deletions:** items deleted in Kibana are removed from the file.
- **Keeps unpushed local changes:** local edits and new local items that haven't been pushed yet stay in the file.
- **Skips empty lists:** attached lists without items aren't saved, like the Endpoint Security list that Elastic Defend rules carry by default.
- **Never deletes files:** a file whose list was deleted in Kibana is kept, with a warning.

What push does:
- **Creates:** lists and items that exist only locally, such as ones written by hand.
- **Updates:** lists and items changed locally since the last sync. New comments are appended; existing ones are kept.
- **Attaches:** each list to the rules in its `rules:`, keeping the rules' other lists. This works for rules created by the same push too.
- **Records:** after pushing, it writes Kibana's new timestamps into the files.
- **Protects Kibana's work:** anything changed in Kibana since the last sync is skipped with a warning (pull first), and anything deleted in Kibana since then isn't recreated.
- **Never deletes:** nothing in Kibana is deleted. Items that only exist in Kibana are left alone and reported.

When the same item changed on both sides, Kibana's version wins: push skips it
and pull takes Kibana's copy. Push applies list and item changes before
importing rules, so new rules can refer to new lists, and attaches lists after
the import. The changes appear in the push overview and changelog:

```text
  Exceptions     4  exception list changes: 1 new list(s), 1 new item(s), 2 attachment(s)

Exceptions: push creates and updates exception lists from exceptions/acme
  + list    Shared tuning
  + item    Shared tuning / Backup server
  attach    Shared tuning -> Rule A
  attach    Shared tuning -> Rule B
  skipped   Exceptions for rule - Rule C / Git on host: changed in Kibana since it was last synced; pull to get Kibana's version
```

Syncing is idempotent. A second pull or push, in either order, finds nothing to
change and rewrites no files. The test suite covers each case against a fake
Kibana, and the whole flow was checked against a real Kibana 9.4.

### Writing exception lists by hand

A new list needs a `list_id`, `name`, `type` (`detection` for lists shared by
several rules) and `description`. Each item needs a unique `item_id`, a `name`
and at least one entry:

```yaml
list:
  list_id: shared-tuning
  name: Shared tuning
  type: detection
  description: Exceptions shared by several rules
rules:
- rule_id: 11111111-aaaa-4bbb-8ccc-000000000001
  name: Rule A
items:
- item_id: backup-host
  name: Backup server
  description: Nightly backups
  entries:
  - type: match
    field: host.name
    value: backup01
    operator: included
  comments:
  - comment: Approved by the SOC
```

When editing pulled or pushed files, keep their `created_at` and `updated_at`
values: they record the last sync. To recreate a list or item that was deleted
in Kibana, remove its `created_at` and `updated_at` lines.

## Migrating from `main.py`

| Before | Now |
|---|---|
| `main.py build-profile --output X [--profile BASE]` | `build_profile.py --output X [--base BASE]` |
| `main.py pull` | `sync.py pull` |
| `main.py deploy [--overwrite]` | `sync.py push` (interactive review), `sync.py push --dry-run` (preview), `sync.py push --force` (unattended) |
| `main.py test` | `validate.py rules` |
| `main.py telemetry` | `validate.py telemetry` (`--from-kibana` for Kibana's enabled rules) |

To migrate:
1. **Move the environment settings:** take `rule_dirs`, `pull_directory` and `telemetry` out of existing profiles and put them in a config file. Paths in the config are relative to the config file, not to the profile.
2. **Drop the removed options:** the connection flags (`--kibana-url`, `--api-key`, `--space`, `--elasticsearch-url`, `--cloud-id`, `--ignore-ssl-errors`) are gone. So are the `RULE_DIRS` and `PROFILE` environment variables. Use the config file and `.env` instead.

## Running the tests

```bash
python -m unittest discover -s tests -t .
```

## Updating the Elastic dependency

Run these commands from the `detection-tooling` root. Update the submodule to
the latest upstream revision:

```bash
git submodule update --init --remote --checkout external/elastic/detection-rules
```

`--remote` fetches upstream updates. Without it, `git submodule update` restores
the revision already pinned by this repository. This updates both Elastic's
rule content and its Python library. Refresh dependencies and validate:

```bash
python -m pip install --upgrade -r requirements.txt
python -m pip check
python validate.py rules --rules-dir external/elastic/detection-rules/rules
```

If upstream changes its dependencies, update `requirements.txt` to match the
selected submodule revision. Then record the new revision so other checkouts
use it:

```bash
git add external/elastic/detection-rules
git commit -m "Update Elastic detection rules"
```

Profile overrides keep applying by `rule_id`. Run `sync.py push --dry-run` to see which
rules the update changes in Kibana before pushing it.
