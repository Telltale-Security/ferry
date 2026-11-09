# Upstream rule updates

`sync.py update` downloads ET Open for Suricata when enabled and updates the
local Elastic submodule. Add `--publish` to commit and push the rule content
to a new branch in your deployment repository. Your existing deployment
pipelines run from that repository.

All sync commands use `config.yml`. `sync.py pull` continues to import custom
rules and exceptions from Kibana; `sync.py update` refreshes upstream sources.

## Configure

Use the existing Python environment from [Installation](installation.md). The
upstream commands need no Kibana connection or API key. Publishing uses your
existing Git credentials and commit identity.

```bash
cp config.example.yml config.yml  # for a new checkout; keep your existing config otherwise
```

Settings live under `upstream:` in this config:

```yaml
upstream:
  suricata:
    enabled: true
    directory: rules/suricata/et-open
  elastic:
    submodule: external/elastic/detection-rules
  publish:
    repository: null  # set your deployment repository's clone URL
    base_branch: main
    branch: null      # optional; defaults to update-YYYY-MM-DD
    suricata_directory: suricata/et-open
    elastic_directory: elastic
```

`upstream.publish.repository` starts unset as a placeholder. You can update
immediately; set the clone URL of your **separate rules repository** before
publishing. The updater refuses to publish into this tooling repository.

| Setting | Default and meaning |
|---|---|
| `upstream.suricata.enabled` | `true`; set `false` to skip Suricata downloads and publication |
| `upstream.suricata.url` | `https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz` |
| `upstream.suricata.directory` | `rules/suricata/et-open`; local download directory |
| `upstream.elastic.submodule` | `external/elastic/detection-rules`; registered submodule in this checkout |
| `upstream.publish.repository` | Unset; set an SSH/HTTPS clone URL or a local Git repository path |
| `upstream.publish.base_branch` | `main`; latest remote branch to start from |
| `upstream.publish.branch` | Unset; defaults to `update-YYYY-MM-DD` using today's local date |
| `upstream.publish.suricata_directory` | `suricata/et-open`; managed directory in the destination repository |
| `upstream.publish.elastic_directory` | `elastic`; managed directory in the destination repository |

Local paths are relative to the selected config file. Source directories must be
inside this tooling checkout, and an enabled Suricata download directory must be
gitignored and contain no tracked files. Destination paths must be relative,
non-overlapping subdirectories of the deployment repository.

Select another environment with `--config PATH` after the subcommand. Local
settings stay in ignored `config.yml` or `environments/`.

## Refresh upstream sources

```bash
python sync.py update
```

When Suricata is enabled, update fetches the archive at the configured HTTPS URL,
checks its structure, and unpacks the contents of `rules/` into
`upstream.suricata.directory`. It preserves the upstream category files,
disabled rules, licenses, and supporting config
files. The whole directory is replaced, so files retired upstream disappear.
Downloads are staged and checked before the previous local snapshot is replaced.
Archive links, unsafe paths, empty rulesets and oversized archives are rejected.

Set `upstream.suricata.enabled: false` for Elastic-only updates. This skips
ET Open entirely, requires no cached Suricata rules, and leaves existing local
downloads and destination Suricata files untouched. Re-enable it to resume
ET Open updates.

The default URL follows the feed requested for this project. ET also publishes
version-specific feeds; choose the URL matching the Suricata engines in your
deployment. Archive checks do not replace a Suricata syntax test against those
engines. See the [ET Open download directory](https://rules.emergingthreats.net/open/suricata/)
and [Suricata rule management documentation](https://docs.suricata.io/en/latest/rule-management/suricata-update.html).

Elastic is refreshed using `git submodule update --init --remote --checkout`.
This follows the submodule's configured upstream branch, or upstream's default
branch when no branch is configured. Local edits or untracked files inside
the submodule stop the update. See [Git's submodule documentation](https://git-scm.com/docs/git-submodule).

Downloaded Suricata rules and `config.yml` are gitignored. Update advances the
existing tracked Elastic gitlink locally; it does not commit or push this
tooling repository. To pin a newer Elastic tooling dependency, use the separate
[dependency maintenance steps](installation.md#updating-the-elastic-dependency),
including refreshing Python dependencies and validation.

## Publish a review branch

Refresh the enabled sources and publish in one command:

```bash
python sync.py update --publish
```

Or publish the snapshot already downloaded:

```bash
python sync.py publish
python sync.py publish --branch rules/november-update
```

Publication clones the latest configured base branch into an isolated checkout
under `.cache/rule-updates/`. It replaces only the enabled sources' configured
destination directories, stages them, commits on a new branch, pushes that branch, and
verifies its remote commit hash. It leaves the destination's base branch alone
and refuses to reuse an existing remote branch. If the files are unchanged,
it creates no branch or commit.

The branch name comes from `--branch`, then `upstream.publish.branch`, then
`update-YYYY-MM-DD` using today's local date (for example, `update-2026-11-09`).
The default is stable for the whole day. When changes need publishing and that
branch already exists, choose a new name in the config or with `--branch`;
existing branches are not overwritten. An unchanged update succeeds without
creating a commit, even if today's branch already exists after a prior merge.

With the default paths, the resulting deployment repository contains:

```text
suricata/et-open/
    emerging-*.rules
    other upstream category files, licenses and supporting configuration
elastic/
    rules/                    # official Elastic TOML rules
    rules_building_block/     # official Elastic building blocks
    LICENSE.txt
    NOTICE.txt
```

The Elastic Python tooling is not copied. The commit records the Elastic
source revision and ET Open source URL. Keep custom rules outside both managed
directories: their entire contents are replaced, including removal of retired
upstream files. Configure the paths to match your existing deployment pipeline.
When Suricata is disabled, only the Elastic directory is replaced and staged.

## Preview and recovery

```bash
python sync.py publish --dry-run
python sync.py publish --no-push
python sync.py update --publish --dry-run
```

`--dry-run` compares staged file changes with the destination and prints a
diff summary without creating a branch, committing or pushing. With
`update --publish`, the update still refreshes the local sources first.

`--no-push` creates the local branch and commit, then prints the retained
checkout path and a command for pushing it later. A failed publication also
retains its checkout for inspection and retry. Successful pushes and previews
clean up their temporary checkout. Publication exits non-zero on failure;
already-downloaded local sources remain available.

Merging or opening a pull request is left to your usual review process.
