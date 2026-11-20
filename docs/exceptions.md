# Exceptions

`sync.py pull` and `sync.py push` keep the exception lists attached to rules
in sync with local YAML files. This covers every rule with exceptions, custom
or Elastic prebuilt, so exceptions added to a prebuilt rule from an alert are
included. Each side's changes are tracked, so neither direction overwrites the
other's work, and nothing is ever deleted in Kibana.

- [Settings](#settings)
- [Files](#files)
- [How syncing works](#how-syncing-works)
- [Writing exception lists by hand](#writing-exception-lists-by-hand)
- [Using exceptions in several installations](#using-exceptions-in-several-installations)
- [Attachments on pushed rules](#attachments-on-pushed-rules)

## Settings

| Setting | Effect |
|---|---|
| `sync_exceptions: true` (default) | Pull and push exception lists |
| `pull_exceptions`, `push_exceptions` | Override one direction; for example `sync_exceptions: false` with `pull_exceptions: true` only saves them |
| `exceptions_directory: PATH` | Where the files live (relative to the config file) |
| `recreate_exceptions: false` (default) | With `true`, push recreates lists and items deleted in Kibana since the last sync; see [Deletions](#deletions) |
| `preserve_exceptions: true` (default) | Keep the exception lists attached to existing rules in Kibana when pushing; see [Attachments on pushed rules](#attachments-on-pushed-rules) |
| `--no-exceptions` | Skip exceptions for one pull or push |
| `--exceptions-directory PATH` | Use another directory for one run |
| `--recreate-exceptions`, `--no-recreate-exceptions` | Override `recreate_exceptions` for one push |

## Files

Each list is one YAML file named after its `list_id`, holding:
- the list;
- the rules it's attached to (`rules:`);
- its items: conditions, OS scope and comments.

The files hold what any installation needs to create the lists, and nothing
specific to one installation: Kibana's internal ids, version tokens,
timestamps and authors are left out, and comments keep only their text.
Elastic's detection-rules TOML exception format can't hold `os_types`, so
these files use their own layout.

By default they live in `exceptions/<Kibana host>/<space>/` next to the
scripts (gitignored). Set `exceptions_directory` to keep them elsewhere, for
example in a private repository, which several installations can share; see
[Using exceptions in several installations](#using-exceptions-in-several-installations).
They contain host and user names.

## How syncing works

Each Kibana space has a sync state in the workspace, under
`state/exceptions/<Kibana host>/<space>.yml`. It records Kibana's `updated_at`
of every list and item at the last sync with that space. Comparing it with
Kibana's current value tells which side changed. The sync state belongs to the
machine that syncs, like `changelogs/`; the exception files don't change when
it does.

What pull does:
- **Takes Kibana's changes:** new and changed lists and items from Kibana.
- **Removes Kibana deletions:** items deleted in Kibana are removed from the file.
- **Keeps unpushed local changes:** local edits and new local items that haven't been pushed yet stay in the file.
- **Skips empty lists:** attached lists without items aren't saved, like the Endpoint Security list that Elastic Defend rules carry by default.
- **Never deletes files:** a file whose list was deleted in Kibana is kept, with a warning. A file whose list this Kibana never had is reported as one push creates.

What push does:
- **Creates:** lists and items the Kibana space doesn't have, such as ones written by hand or synced with another installation.
- **Updates:** lists and items changed locally since the last sync. New comments are appended; existing ones are kept.
- **Attaches:** each list to the rules in its `rules:`, keeping the rules' other lists. This works for rules created by the same push too.
- **Records:** after pushing, it records Kibana's new state in the sync state.
- **Protects Kibana's work:** anything changed in Kibana since the last sync is skipped with a warning (pull first), and so is anything Kibana has with different content that was never synced with it. Anything deleted in Kibana since the last sync isn't recreated; see [Deletions](#deletions).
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

Syncing is idempotent. A second pull or push, in either order, finds nothing
to change and rewrites no files. The test suite covers each case against a
fake Kibana, and the whole flow was checked against a real Kibana 9.4.

Files written by earlier versions carry Kibana's `created_at` and
`updated_at` themselves. They count as the space's sync state where they are
its own: in the space's default directory, or where they match what Kibana
has. The next pull or push that writes a file moves them into the sync state.

### Deletions

A list or item deleted in Kibana since the last sync is skipped by push, with
a warning. Pull removes deleted items from their files; delete the file of a
deleted list yourself, as pull keeps it. To have push recreate what was
deleted instead, set this in the environment config, or pass
`--recreate-exceptions` for one push:

```yaml
recreate_exceptions: true  # default: false
```

Recreated lists and items are marked in the review and the changelog:

```text
  + item    Shared tuning / Backup server  (recreated: deleted in Kibana since the last sync)
```

## Writing exception lists by hand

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

Pulled and pushed files can be edited the same way: the sync state, not the
file, records the last sync.

## Using exceptions in several installations

The files don't depend on an installation, so the same files can be pushed to
several. Copy them into each installation's directory, or point the configs of
several installations at one `exceptions_directory`. Each installation keeps
its own sync state, so each push and pull is judged against that
installation's last sync:

- **A new installation** has no sync state: push creates every list and item
  it lacks, and attaches each list to the rules in its `rules:` that exist
  there or that the same push creates.
- **An installation that already has them** with the same content needs
  nothing, so pushing again, or to it, changes nothing.
- **A local edit** is pushed to each installation that hasn't changed that
  item since its last sync.
- **A change made in one installation** reaches the files with a pull from
  it, and the other installations with a push.
- **A deletion in one installation** counts there only.

Where an installation has an item with different content that was never
synced with it, push skips it; pull from that installation to take its
version into the files.

## Attachments on pushed rules

Existing rules keep their Kibana exception attachments by default, including
rule-specific and shared exception lists. Local or profile changes to
`exceptions_list` are ignored for existing rules while preservation is
enabled. Attachments are refreshed immediately before importing, so changes
made while reviewing the plan are also kept. New rules use their local
exception references.

To let local rules and profile overrides control exception attachments, set
this in the environment config:

```yaml
preserve_exceptions: false  # default: true
```

With `false`, missing or empty local `exceptions_list` references detach
existing exception lists from updated rules. The preview and saved changelog
show the selected policy and any planned attachment changes. Attachments
declared in exception files are kept either way. The rule import itself never
changes exception list contents (`overwrite_exceptions=false`); the lists are
synced separately, as described above.
