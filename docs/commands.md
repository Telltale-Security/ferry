# Commands

- [Common options](#common-options)
- [`build_profile.py`](#build_profilepy)
- [`sync.py pull`](#syncpy-pull)
- [`sync.py push`](#syncpy-push)
- [`sync.py update` and `sync.py publish`](upstream-updates.md)
- [`validate.py rules`](#validatepy-rules)
- [`validate.py telemetry`](#validatepy-telemetry)
- [`airgap.py prep` and `airgap.py setup`](air-gapped.md)
- [Rule cache](#rule-cache)

## Common options

Use `--config` to select the environment settings for a command. The
rule-directory and cache options apply when a command loads local rules,
including when a profile merge evaluates `match` entries. Upstream
`sync.py update` and `sync.py publish` have their own
[command options](upstream-updates.md#command-options) and use the
`upstream:` section of that config.

| Option | Effect |
|---|---|
| `--config PATH` | Environment config (default: `config.yml` next to the scripts) |
| `--profile PATH` | Profile to apply instead of the config's (not on `build_profile.py` and `sync.py pull`) |
| `--rules-dir PATH` | Rule directory; repeat to combine several. Replaces the config's `rule_dirs`. `{elastic}` stands for the checkout of the config's Elastic version, as in `--rules-dir '{elastic}/rules'` |
| `--no-cache` | Parse and validate every rule file again; see [Rule cache](#rule-cache) |

Paths given on the command line are relative to the current directory.

## `build_profile.py`

Run `python build_profile.py` to capture Kibana rule enablement and, when
configured, Fleet policies. When those profiles already exist, it asks whether
to update or rebuild them. See [building a profile from Kibana](profiles.md#building-a-profile-from-kibana).

Use `--update [PATH]` to bring an existing rule profile up to date with what
analysts changed in Kibana since the last push, changing only those rules. See
[updating a profile](profiles.md#updating-a-profile-from-kibana).

Use `--merge PROFILE PROFILE [PROFILE ...] --output PATH` to combine local
detection rule profiles. The merge prompts when values conflict and offers
`enabled: true` as the default for enablement conflicts. See
[merging profiles](profiles.md#merging-profiles) for the options and how
grouped profiles are evaluated.

## `sync.py pull`

Exports Kibana's custom rules and compares them with the local rules. It
reports new, changed (with the fields that differ) and unchanged rules, plus
how many local rules aren't custom rules in Kibana. Changed local rules are
never overwritten. Selected new rules are written as TOML. Settings analysts
changed on prebuilt rules in Kibana are reported; pull never changes the
profile. See [Settings changed in Kibana](profiles.md#settings-changed-in-kibana).

```bash
python sync.py pull          # asks which new rules to add
python sync.py pull --yes    # adds every new rule
```

Example output:

```text
Pulling custom rules from https://acme-kibana:5601 (space: default) ...

Comparison: 2 new, 1 changed, 14 unchanged, 2104 local-only

New in Kibana:
  1. [5c7e1a3b-8f2d-4c61-9a0e-3b7d2f6e1c48] Suspicious Archive Extraction by Office App
  2. [a91d0f6e-2b4c-4e8a-b7d3-6c1f9e0a2d57] Rare Service Installed on Domain Controller

Changed in Kibana (local files are not overwritten):
  [0e6b2c4d-7a1f-4b39-8d5e-2f9c3a7b1e60] Encoded PowerShell from Scheduled Task  (query, severity)

Add new rules locally? Enter comma-separated numbers, 'all', or press Enter to skip:
```

New rules go to `--directory`, else the config's `pull_directory`, else
`<rules-dir>/pulled` when exactly one rule directory is configured. Rules
that only convert with query-schema validation turned off get a `.warnings`
file next to them explaining what to fix.

When a rule already exists locally, pull retains its `min_stack_version` and
`min_stack_comments` during validation. This keeps newer query syntax from
being checked against older Stack grammars after Kibana's export drops that
metadata. The exported query is still validated; local validation-bypass flags
are not inherited. New rules use the normal validation targets and warning
fallback.

Pull also brings the local exception files up to date; see
[Exceptions](exceptions.md).
Pull doesn't read Fleet policies: `build_profile.py` builds and refreshes the
Fleet profile; see [Fleet policies](fleet.md#building-and-refreshing-the-profile).

| Option | Effect |
|---|---|
| `--directory PATH` | Where new rules are written |
| `--yes` | Add every new rule without asking |
| `--no-exceptions` | Don't pull exception lists this run |
| `--exceptions-directory PATH` | Use another exception directory this run |

## `sync.py push`

Makes Kibana match the local rules with the profile applied. It shows every
change first and only applies it after you confirm.

```bash
python sync.py push            # review, then choose y / n / r
python sync.py push --dry-run  # review only, with no apply prompt
python sync.py push --all      # also push the rules the profile disables
python sync.py push --create-missing  # also create new rules, disabled unless the profile enables them
python sync.py push --force    # apply without the viewer or confirmation
python sync.py push --dry-run --verbose --diff > preview.txt
```

| Option | Effect |
|---|---|
| `--dry-run` | Show the changes without offering to apply them |
| `--force` | Apply without the viewer or confirmation, for unattended runs |
| `--all` | Push every local rule; the ones the profile disables are pushed disabled |
| `--create-missing` | Create every local rule that is missing from Kibana, disabled unless the profile enables it; sets `create_missing: true` for this run |
| `--no-create-missing` | Only create the missing rules the profile enables, overriding `create_missing: true` |
| `--start-ml-jobs` | Set up and start the jobs of enabled machine learning rules, overriding `start_ml_jobs: false`; see [Machine learning jobs](ml-jobs.md) |
| `--no-start-ml-jobs` | Leave machine learning jobs alone, overriding `start_ml_jobs: true` |
| `-v`, `--verbose` | List every rule instead of the first 20 per section |
| `--diff` | Show every changed line and list item of updated rules |
| `--changelog-dir PATH` | Where applied-run logs go (default: `changelogs/`) |
| `--no-exceptions` | Don't push exception lists this run |
| `--exceptions-directory PATH` | Use another exception directory this run |
| `--recreate-exceptions` | Recreate exception lists and items deleted in Kibana since the last sync, overriding `recreate_exceptions: false` |
| `--no-recreate-exceptions` | Skip them this run, overriding `recreate_exceptions: true` |
| `--no-fleet` | Skip Fleet sync this run |
| `--fleet-profile PATH` | Use another Fleet profile this run; requires `sync_fleet: true` |
| `--no-install-integrations` | Stop instead of installing the integrations Fleet policies need that the destination lacks, overriding `install_integrations: true` |
| `--install-integrations` | Install them this run, overriding `install_integrations: false` |

`--config`, `--profile`, `--rules-dir` and `--no-cache` also apply. The optional
`elastic` positional argument is accepted for compatibility with existing
scripts; `sync.py push` has the same behavior as `sync.py push`.
Use `sync.py publish` for Git review-branch publication.

With `sync_fleet: true`, the same review and confirmation includes agent and
integration policy changes. Fleet push merges local settings into the existing
configuration, preserving unrelated resources and giving local values
precedence in conflicts. See [Fleet policies](fleet.md) for the profile format,
dependency checks and Fleet-only environments.

### Reviewing

In a terminal, push opens the full changelog in a scrollable `less` viewer.
Use the arrow keys or Page Up / Page Down to scroll, `/` to search, and `q` to
return to the prompt:

```text
Apply changes? [y] yes / [n] cancel / [r] read changelog again:
```

`y` applies the reviewed changes, `n` cancels, and `r` reopens the same
changelog. Additions, new values and enabled rules are green; removals, old
values and disabled rules are red; updated rules are yellow. Set `NO_COLOR`
to disable colors.

When input or output is redirected, push prints a plain-text dry run without
prompting. `--force` explicitly applies changes in unattended runs.

### Which rules are pushed

- **By default:** only the rules the profile enables are created or updated. Rules the profile disables aren't pushed, but if they already exist in Kibana and are enabled there, they're disabled.
- **With `--all`:** every rule in the rule directories is created or updated. The profile still decides which are enabled; the rest are pushed disabled.
- **With `--create-missing` or `create_missing: true`:** every rule in the rule directories that isn't in Kibana is created as well. A new rule is enabled only if the profile enables it, through its `defaults`, a match entry or a per-rule override. Its rule file's own `enabled` value doesn't count, and neither does leaving it out, which otherwise counts as enabled. Existing rules are pushed as usual. Combined with `--all`, every rule is pushed and new rules follow the same rule.
- **Never deleted:** push never deletes rules. Kibana rules that aren't in the rule directories are left alone.

### The overview

The overview groups the changes:

```text
Pushing the rules the profile enables (--all pushes every rule)

  Create        86  new rules (86 enabled, 0 disabled)
  Update        77  existing rules push overwrites with the local version: 30 newer locally, 47 same version
  Enable         0  rules that are disabled in Kibana
  Disable        0  rules that are enabled in Kibana
  Unchanged   1957  rules need no change
  Untouched    131  Kibana rules that are not in the rule directories
```

| Row | Meaning |
|---|---|
| Create | Rules that don't exist in Kibana yet |
| Update | Rules whose Kibana copy differs from the local rule with the profile applied |
| Enable, Disable | Rules whose enabled state in Kibana differs from the profile's; a rule can also be in Update |
| Unchanged | Rules that already match |
| Not pushed | Rules the profile disables that aren't in Kibana (`--all` or `--create-missing` creates them disabled) |
| Untouched | Kibana rules that aren't in the rule directories |
| Exceptions | Exception list changes; see [Exceptions](exceptions.md) |
| Fleet | Agent and integration policies push creates or updates, and integrations it installs, with `sync_fleet: true`; the review lists every install and changed setting. See [Reviewing Fleet changes](fleet.md#reviewing-fleet-changes) |
| ML jobs | Jobs of enabled machine learning rules push sets up and starts, with `start_ml_jobs: true`; see [Machine learning jobs](ml-jobs.md) |

Each section then lists its rules. The viewer includes every rule and full
field diffs. Printed previews show the first 20 rules per section;
`--verbose` lists every rule.

For each update, the overview explains why the copies differ and what changes
in every field. Values read as Kibana's value -> the value push writes, and
`+`/`-` mark what push adds and removes:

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
| newer locally | The local rule has a higher version, e.g. after `sync.py update` |
| same version | Same version number but different content, e.g. unreleased changes in the rule files |
| content differs | At least one side has no version number; the content differs |

For printed previews, add `--diff` to see every changed line of text fields
such as `query`, `note` and `setup`, and every added or removed list item.

Content is compared after ignoring Kibana's bookkeeping fields and the defaults
it fills in. A rule only shows up as updated when its content really differs.
Kibana may mark updated Elastic prebuilt rules as customized.

### Applying

After `y` (or with `--force`), push imports the new and changed rules in
batches of 100 (overwriting by `rule_id`), then reads Kibana again and enables
or disables rules until their state matches the profile. Any failed import or
state change is listed, and the command exits non-zero.

Existing rules keep the exception lists attached to them in Kibana by
default; see [Exceptions](exceptions.md#attachments-on-pushed-rules).

Every applied run saves a unique timestamped `push-*.log` in `changelogs/`
next to the scripts. The file contains the target Kibana and space, config,
profile, rule directories, every planned change with full diffs, and the
application output and result, including errors or interruption. Logs contain
plain text without color codes, even when the terminal preview is colored. The
log is written before applying changes; cancellation and dry runs create no
log.

## `validate.py rules`

Loads every configured rule directory, which runs the Elastic schema and
query validators, and lists every rule file that fails, not just the first.
With a profile, it also reports how many rules the profile modifies or
disables, and per-rule overrides that match no local rule:

```bash
python validate.py rules
```

Unchanged rules come from the cache: they passed the same checks before, with
the same Elastic library. The output says how many. `--no-cache` checks every
file again. The command exits non-zero when any rule fails.

## `validate.py telemetry`

Checks the `required_fields` of every enabled rule against live
Elasticsearch:

```bash
python validate.py telemetry                  # local rules with the profile applied
python validate.py telemetry --from-kibana    # the rules currently enabled in Kibana
python validate.py telemetry --enabled-only   # skip readiness advice for disabled rules
```

Example output:

```text
Telemetry results: 812 available, 41 unavailable, 3 unknown out of 856 enabled rules
Observation window: 24h using @timestamp

Unavailable:
  [2856446a-34e6-435b-9fb5-f8f040bfa7ed] Account Discovery Command via SYSTEM Account
    Indices: logs-endpoint.events.process-*, logs-windows.sysmon_operational-*
    - user.id: mapped as keyword, not observed recently
...
Result: NO - required telemetry is unavailable for one or more rules.
```

A field is available only when it's mapped with exactly the declared type and
at least one document inside the observation window contains it. Rules
without `index` metadata use the config's `telemetry.fallback_index_patterns`.
With a profile, the command also warns about disabled rules whose telemetry is
fully available, so they could be turned on. Failed, partial or timed-out
requests are reported as `unknown`, so they can't be mistaken for missing
telemetry. Empty or malformed `required_fields` metadata is also reported as
`unknown`.

The command exits non-zero when any rule is unavailable or unknown, so it can
gate a push.

| Option | Effect |
|---|---|
| `--from-kibana` | Check the rules enabled in Kibana instead of the local rules and profile |
| `--lookback DURATION` | Observation window, e.g. `7d` (default: `24h`) |
| `--fallback-index-pattern PATTERN` | Index pattern for rules without index metadata; repeatable |
| `--timestamp-field FIELD` | Timestamp field (default: `@timestamp`) |
| `--timeout SECONDS` | Elasticsearch timeout (default: 60) |
| `--enabled-only`, `--no-enabled-only` | Skip or include disabled-rule advice |
| `--workers N` | Concurrent mapping requests and searches (default: 4) |
| `--msearch-batch-size N` | Index scopes per search request (default: 20) |
| `--mapping-cache-ttl SECONDS` | How long to reuse mapping results; `0` disables the cache (default: 300) |
| `--refresh-mappings` | Ignore cached mappings for this run |
| `--report-dir PATH` | Where reports are saved (default: `reports/telemetry/`) |

Except for `--from-kibana`, `--timeout`, `--refresh-mappings` and
`--report-dir`, each option overrides the matching `telemetry` config key for
one run.

### Report

The report shows separate times for rule loading, mapping checks and document
searches, plus scope, request and cache-hit counts. In an interactive
terminal, the colored report opens in a scrollable `less` viewer: arrows or
PgUp/PgDn scroll, `/` searches, and `q` exits. Available counts are green,
unavailable results red, and unknown results or disabled-rule advice yellow.
`NO_COLOR` disables colors; redirected output is plain text.

Every completed validation saves a plain-text report to
`reports/telemetry/telemetry-<timestamp>-<unique-id>.txt`, including failed
and unknown results. The terminal prints its full path after viewing.

### Performance and caching

Equivalent positive index-pattern lists share a scope, even when reordered or
duplicated. Scopes containing exclusions or date math keep their original
order. Mapping checks use four concurrent requests by default. Document checks
use `_msearch` batches of 20 scopes, with at most four concurrent searches and
one shard request per node for each search. Every scope uses the same fixed
observation window for the run.

Successful mapping results are cached for five minutes in `.cache/telemetry/`,
isolated by Elasticsearch endpoint/cloud ID, API-key identity, index scope
and requested fields. Credentials are never written to the cache. Document
presence is always checked live. Use `--refresh-mappings` after changing
mappings, aliases, index membership or access rights. `--no-cache` only
controls rule parsing, not this cache.

With `ignore_ssl_errors: true`, telemetry prints one notice that TLS
certificate verification is disabled. Repeated warnings from individual
requests are suppressed.

## Rule cache

Loading a rule parses and validates its query with Elastic's library, which is
slow, especially for ES|QL rules. Two things keep runs fast:

- **Cache:** loaded rules are stored in `.cache/rules/`, keyed by each rule file's content. The next run only parses new or changed files, so loading 2,000 unchanged rules takes well under a second.
- **Parallel parsing:** uncached files are parsed by up to 8 worker processes, fewer when free memory is low (each needs about 1 GB). A full load of the Elastic rules takes about 30 seconds instead of almost two minutes.

A cache file belongs to one exact version of the Elastic library: the
files of the Elastic checkout, the installed Python packages and any `DR_*` settings. When
any of these changes, the next run builds a fresh cache, and the cache files
of older versions are cleaned up automatically. Pass `--no-cache` to any
script to parse and validate every file again without the cache. Deleting
`.cache/` is always safe.
