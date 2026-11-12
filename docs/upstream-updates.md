# Upstream rule updates

`sync.py update` downloads the Suricata ruleset
[Emerging Threats Open](https://rules.emergingthreats.net/open/) (ET Open) and
fetches the newest Elastic rules for the config's Elastic version, pinning them
in `upstream.lock`. Name
what to update: `suricata`, `elastic` or `all`. Add `--publish` to commit and
push the rule content to a new branch in your deployment repository. Your
existing deployment pipelines run from that repository.

All sync commands use `config.yml`. `sync.py pull` continues to import custom
rules and exceptions from Kibana; `sync.py update` refreshes upstream sources.

- [Choosing a target](#choosing-a-target)
- [Configure](#configure)
- [Choosing the Suricata feed](#choosing-the-suricata-feed)
- [Choosing the Elastic version](#choosing-the-elastic-version)
- [Refresh upstream sources](#refresh-upstream-sources)
- [Turning Suricata updates off](#turning-suricata-updates-off)
- [Publish a review branch](#publish-a-review-branch)
- [Authenticating to the rules repository](#authenticating-to-the-rules-repository)
- [Command options](#command-options)
- [Preview and recovery](#preview-and-recovery)

## Choosing a target

`sync.py update` and `sync.py push` work on one rule set at a time, or both.
Name the target after the command; there is no default:

```bash
python sync.py update suricata   # download the ET Open rules only
python sync.py update elastic    # fetch the newest Elastic rules only, and pin them
python sync.py update all        # both
```

| Target | `sync.py update` | `sync.py push` |
|---|---|---|
| `suricata` | Downloads ET Open into `upstream.suricata.directory`. The Elastic checkout and `upstream.lock` aren't touched or checked. | Publishes the downloaded ET Open rules to a new review branch in your rules repository (the same publication as `publish`, Suricata only). |
| `elastic` | Fetches the newest Elastic rules for your [Elastic version](#choosing-the-elastic-version) and pins them in `upstream.lock`. ET Open isn't downloaded, and the local ET Open rules stay as they are. | Pushes the Elastic rules to Kibana. This is the interactive push described in [Commands](commands.md#syncpy-push). |
| `all` | Both. | Both, Kibana first. Each part runs even if the other fails, and the exit code is non-zero if either did. |

Without a target, `update` and `push` print these choices and exit with status 2
without changing anything. `sync.py publish` takes no target; it publishes every
enabled source, as before. `update <target> --publish` publishes only the
sources that target updated.

A disabled Suricata (`upstream.suricata.enabled: false`) is skipped by `all`.
Naming `suricata` while it is disabled is an error, so the setting can't
silently turn a request into a no-op; see
[Turning Suricata updates off](#turning-suricata-updates-off).
[`prep.py`](air-gapped.md) takes the same target and defaults to `all`.

## Configure

Use the existing Python environment from [Installation](installation.md). The
upstream commands need no Kibana connection or API key. `update` needs outbound
HTTPS access to the ET Open host (`rules.emergingthreats.net` by default) and
Git access to the Elastic repository (`upstream.elastic.repository`). Publishing uses your existing Git
credentials and commit identity, or a personal access token for an HTTPS
repository; see [Authenticating to the rules repository](#authenticating-to-the-rules-repository).

```bash
cp config.example.yml config.yml  # for a new checkout; keep your existing config otherwise
```

Settings live under `upstream:` in this config. This shows every setting with
its default; `elastic.version` and `publish.repository` start unset:

```yaml
upstream:
  suricata:
    enabled: true
    url: https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz
    directory: rules/suricata/et-open
  elastic:
    repository: https://github.com/elastic/detection-rules.git  # or your mirror
    version: null     # optional; your Elastic Stack version, e.g. "9.5"
  publish:
    repository: null  # set your deployment repository's clone URL
    base_branch: main
    branch: null      # optional; defaults to update-YYYY-MM-DD
    suricata_directory: suricata/et-open
    elastic_directory: elastic
    token_env: GIT_PAT          # variable holding a Git token; see Authenticating
    username: x-access-token
```

Every setting is optional. Without an `upstream:` section, update downloads ET
Open from the default URL into `rules/suricata/et-open` and fetches the newest
Elastic rules from GitHub's default branch.

`upstream.publish.repository` starts unset as a placeholder. You can update
immediately; set the clone URL of your **separate rules repository** before
publishing. The updater refuses to publish into this tooling repository.

| Setting | Default and meaning |
|---|---|
| `upstream.suricata.enabled` | `true`; set `false` to skip Suricata downloads and publication, see [Turning Suricata updates off](#turning-suricata-updates-off) |
| `upstream.suricata.url` | `https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz`; the ET Open archive to download. Must use HTTPS, see [Choosing the Suricata feed](#choosing-the-suricata-feed) |
| `upstream.suricata.directory` | `rules/suricata/et-open`; local download directory, replaced on every update |
| `upstream.elastic.repository` | `https://github.com/elastic/detection-rules.git`; where Elastic's rules are downloaded from. An HTTPS or SSH clone URL or a local path, such as an internal mirror; plain `http://` and `git://` are refused because the checkout holds code the scripts run. It must allow fetching a commit by its ID, as GitHub and GitLab do. The checkouts themselves are always `external/elastic/detection-rules-<version>` |
| `upstream.elastic.version` | Unset; your Elastic Stack version as quoted `"MAJOR.MINOR"` text, such as `"9.5"`. Update checks out the branch of that name. Unset follows upstream's default branch, see [Choosing the Elastic version](#choosing-the-elastic-version) |
| `upstream.publish.repository` | Unset; set an SSH/HTTPS clone URL or a local Git repository path |
| `upstream.publish.base_branch` | `main`; latest remote branch to start from |
| `upstream.publish.branch` | Unset; defaults to `update-YYYY-MM-DD` using today's local date |
| `upstream.publish.suricata_directory` | `suricata/et-open`; managed directory in the destination repository |
| `upstream.publish.elastic_directory` | `elastic`; managed directory in the destination repository |
| `upstream.publish.token_env` | `GIT_PAT`; name of the environment variable (set in `.env`) holding a personal access token for an HTTPS repository. A variable name, never the token itself; see [Authenticating to the rules repository](#authenticating-to-the-rules-repository) |
| `upstream.publish.username` | `x-access-token`; the user name sent with the token. GitHub and GitLab accept any non-blank name |

Local paths are relative to the selected config file. Source directories must be
inside this tooling checkout and must not be symlinks. An enabled Suricata
download directory must be gitignored, contain no tracked files and not overlap
the Elastic checkout. The default `rules/` location is already gitignored, and
so is `external/`, where the Elastic checkout lives.
Destination paths must be relative, non-overlapping subdirectories of the
deployment repository.

Select another environment with `--config PATH` after the subcommand. Local
settings stay in ignored `config.yml` or `environments/`.

## Choosing the Suricata feed

The default `url` is ET's unversioned feed. ET also publishes feeds per Suricata
version; the [ET Open download directory](https://rules.emergingthreats.net/open/)
lists them. To use one, set the URL in the config:

```yaml
upstream:
  suricata:
    url: https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz
```

Choose the feed that matches the Suricata version your sensors run. Archive
checks do not replace a Suricata syntax test against those engines, such as
running Suricata in test mode (`-T`). See the
[Suricata rule management documentation](https://docs.suricata.io/en/latest/rule-management/suricata-update.html)
for how `suricata-update`, Suricata's own rule manager, handles feeds.

The URL can also point at an internal mirror, as long as it uses HTTPS and
serves a gzipped tar archive laid out like ET's; see
[the archive checks](#the-et-open-archive).

Every update replaces the whole download directory. Environments that use
different feeds therefore need different directories, or each update overwrites
the other's snapshot. Paths in an environment file are relative to that file, so
in `environments/acme.yml` the directory sits one level up:

```yaml
upstream:
  suricata:
    url: https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz
    directory: ../rules/suricata/et-open-7.0
```

Keep the directory under the gitignored `rules/`, or add it to `.gitignore`
yourself; update refuses a directory that isn't ignored.

## Choosing the Elastic version

Elastic keeps one branch of `detection-rules` per Elastic Stack version, named
like the version, for example `9.5` or `8.19`. Set `upstream.elastic.version` to
the Stack version the environment runs:

```yaml
upstream:
  elastic:
    version: "9.5"
```

Always quote the value. YAML reads an unquoted `9.5` as a number, and `9.10`
would silently become `9.1`, so the config loader rejects anything that isn't
quoted `MAJOR.MINOR` text.

The version can differ per config. Each version has its own checkout
(`external/elastic/detection-rules-9.5`), its own pin in `upstream.lock` and its
own Python packages, so `environments/acme.yml` on 9.2 and
`environments/lab.yml` on 9.5 work side by side. Run each with a virtualenv for
its version; see [Several Elastic versions](installation.md#several-elastic-versions).
Point `rule_dirs` at `"{elastic}/rules"`: `{elastic}` is the checkout of the
config's version, so the Elastic rules always match the library that validates
them. Rule directories inside another version's checkout are refused.

- **What update does:** `update elastic` (and `update all`) asks the Elastic
  repository for the newest commit of the config's branch, downloads just that
  commit into the version's checkout and writes it to `upstream.lock`. Other
  versions' checkouts and pins stay as they are. Commit the lock file to share
  the new pin. When the checkout already has the newest commit, nothing is
  downloaded.
- **Without a version**, the config follows upstream's default branch, `main`,
  Elastic's development version. That can be ahead of your stack. Set the
  version to stay on your branch.
- **Unknown versions** stop the update with an error naming the version, for
  example when Elastic has no branch of that name. The Elastic checkouts,
  `upstream.lock` and the local ET Open snapshot stay as they were.
- **After changing the version**, run `update elastic` with that config to pin
  the new version, then validate; the first run tells you which Python packages
  it needs. The rule cache keeps a separate cache per version.
- **Publishing** publishes the config's version at its pinned commit and
  records the commit in the commit message. It stops if the checkout has local
  changes.

### Fetching the pinned commit

There is no separate download step. The commands that need Elastic's rules
(`sync.py pull`, `push elastic` and `publish`, `validate.py`, `build_profile.py`)
compare the config's checkout with `upstream.lock` first and fetch the pinned
commit when the checkout is missing or at another commit: after cloning this
repository, the first time a config uses a version, or after a `git pull` that
brings someone's new pin. The commit is fetched by its ID, so it works after
the branch has moved on, and fetching never moves a pin. Only `update` does.

Local changes or untracked files in the checkout stop the fetch rather than
being discarded. A version that isn't pinned yet stops with the `update elastic`
command that pins it.

## Refresh upstream sources

```bash
python sync.py update all
```

Update works in this order. A target only runs its own steps, marked below;
`all` runs every step. A failure in step 1 or 2 changes nothing:

1. Checks the configured local paths and, for `elastic` and `all`, that the
   Elastic checkout has no local changes.
2. `suricata`, `all`: downloads the ET Open archive into a temporary directory
   and checks it (skipped for `all` when Suricata is disabled).
3. `elastic`, `all`: fetches the newest commit of the branch for
   `upstream.elastic.version` (upstream's default branch when unset), replaces
   that version's checkout with it and writes it to `upstream.lock`.
4. `suricata`, `all`: replaces the local Suricata download directory with the
   checked archive contents.

It prints where the rules went, the archive's SHA-256 and the Elastic revision
(`update suricata` prints only the ET Open lines, `update elastic` only the
Elastic ones):

```text
Downloading ET Open from https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz ...
Updating the Elastic rules (branch 9.5) from https://github.com/elastic/detection-rules.git ...
ET Open: <n> category files -> <repository>/rules/suricata/et-open
Archive SHA-256: <sha256>
Elastic 9.5: <commit> -> <repository>/external/elastic/detection-rules-9.5
Pinned in upstream.lock; commit it so other checkouts use the same rules.
```

When the pin didn't change, the last line says `upstream.lock already pins it.`

### The ET Open archive

Update unpacks the contents of the archive's `rules/` directory into
`upstream.suricata.directory`. It preserves the upstream category files,
disabled rules, licenses, and supporting config files. The count printed is the
number of non-empty `.rules` files. The whole directory is replaced, so files
retired upstream disappear. The previous local snapshot is replaced only after
the archive has passed its checks and the Elastic update has succeeded, so a
failed run leaves it in place.

The archive is rejected when:

- the download is redirected away from HTTPS or exceeds 64 MiB;
- it holds more than 10,000 entries or more than 256 MiB of expanded files;
- an entry is outside `rules/`, is anything but a regular file or directory
  (links are refused), appears twice, or has an absolute, `..`, `.git` or
  backslash path;
- it has no non-empty `.rules` file.

The SHA-256 identifies the snapshot you received, for your records or a change
ticket. Nothing in the tooling compares it with another value.

### The Elastic checkouts

Each `external/elastic/detection-rules-<version>` is a shallow Git checkout of
exactly one commit, without the rest of Elastic's history. They are gitignored;
this tooling repository only tracks `upstream.lock`. An update or fetch first
downloads the new commit next to the checkout and then swaps it in with a
rename, so a failed download leaves the previous checkout in place. Local edits
or untracked files inside a checkout stop the update or fetch, because the swap
would discard them.

The download uses your own Git configuration and credentials for the Elastic
repository, never the token or TLS setting of the rules repository. It doesn't
read this tooling repository's `.git/config` either.

## Turning Suricata updates off

Set `upstream.suricata.enabled: false` for Elastic-only updates:

```yaml
upstream:
  suricata:
    enabled: false
```

- **`update all`** skips ET Open entirely. It doesn't check the download
  directory or require an HTTPS `url`, and no cached Suricata rules are needed.
  `update elastic` is unaffected.
- **`update suricata` and `push suricata`** stop with an error, because you
  named a source that the config turns off. `push all` skips its Suricata part
  with a message.
- **Publish** replaces and stages only the Elastic directory, and the commit
  subject becomes `Update Elastic rules`. Whatever the destination repository
  already holds under `upstream.publish.suricata_directory` is left untouched.
- **Existing local downloads** stay on disk. They are not deleted, but nothing
  uses them. [`prep.py`](air-gapped.md#suricata-rules-in-the-bundle) still
  bundles them.

Set it back to `true` to resume ET Open updates; the next update downloads a
fresh snapshot. The setting belongs to one config file, so one environment can
publish Suricata rules while another doesn't.

## Publish a review branch

Refresh the enabled sources and publish in one command:

```bash
python sync.py update all --publish
```

Or publish the snapshot already downloaded:

```bash
python sync.py publish
python sync.py publish --branch rules/november-update
```

To publish one rule set only, name it. `update <target> --publish` refreshes and
publishes that target; `push suricata` publishes the ET Open rules already on disk:

```bash
python sync.py update suricata --publish   # download ET Open, publish only suricata/et-open/
python sync.py update elastic --publish    # refresh Elastic, publish only elastic/
python sync.py push suricata               # publish the ET Open rules already downloaded
```

A scoped publication replaces and stages only that target's destination
directory, so the other is left exactly as it is in the rules repository. The
commit subject names what it contains (`Update Suricata rules`, `Update Elastic
rules` or `Update Suricata and Elastic rules`), and its body records only the
matching sources. `push suricata` needs neither Kibana access nor a clean Elastic
checkout.

`publish` and `push suricata` never download anything. They need the local rules
of what they publish and stop with an error that names the fix when they're
absent, for example "ET Open rules are missing; run sync.py update suricata
first". They publish whatever snapshot is on disk, so run `update` first when you
want the latest rules.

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

The Elastic Python tooling is not copied. The commit records the ET Open source
URL and the Elastic source revision:

```text
Update Suricata and Elastic rules

ET Open source: https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz
Elastic source revision: <commit>
```

Keep custom rules outside both managed
directories: their entire contents are replaced, including removal of retired
upstream files. Configure the paths to match your existing deployment pipeline.
When Suricata is disabled, only the Elastic directory is replaced and staged.

## Authenticating to the rules repository

Publishing clones the rules repository and pushes a branch to it. With an SSH
URL, Git uses your SSH keys and nothing here applies. With an HTTPS URL, Git has
to authenticate, and the updater runs it without prompts, so a repository that
isn't covered by a Git credential helper needs a personal access token (PAT).

1. **Create a token** that can write to the rules repository and nothing else,
   with a short expiry. On GitHub that is a fine-grained token with
   *Contents: Read and write* on that repository, or a classic token with the
   `repo` scope. On GitLab it is a token with the `write_repository` scope.
2. **Put it in `.env`** next to the scripts. The file is gitignored; start from
   `.env.example`:

   ```bash
   GIT_PAT=<your token>
   ```

   A variable set in your shell takes precedence over `.env`.
3. **Publish as usual.** The output confirms which variable was used, never its
   value: `Using the token in GIT_PAT for git.example.com.`

For several environments with different rules repositories, name a variable per
environment, as `api_key_env` does for the Elastic API key:

```yaml
upstream:
  publish:
    repository: https://git.example.com/acme/rules.git
    token_env: ACME_GIT_PAT   # and ACME_GIT_PAT=<token> in .env
```

GitHub and GitLab accept any non-blank user name together with a token, so the
default `username: x-access-token` works. Set `upstream.publish.username` for a
host that needs a real one, such as Bitbucket.

How the token is handled:

- **Only the rules repository gets it.** Git applies the token as an HTTP
  `Authorization` header limited to that repository's URL. It is not sent to
  other repositories or hosts, and the Elastic download and the ET Open
  download never use it.
- **HTTPS only.** SSH, local and plain `http://` repositories ignore the token
  and the output says so. The token is never sent without TLS.
- **It never touches disk or output.** The token reaches Git through its process
  environment. It is not in the repository URL, on a command line, in the
  retained checkout's `.git/config`, or in any message; it is scrubbed from Git's
  own error text. This needs Git 2.31 or newer.
- **It stays out of `config.yml`.** `token_env` takes the name of a variable. A
  value that looks like a GitHub or GitLab token is rejected, so a pasted token
  can't end up in the config. A token containing whitespace is refused before
  anything is downloaded.
- **Air-gapped bundles don't carry it.** [`prep.py`](air-gapped.md) leaves `.env`
  out of the archive.

`--no-push` keeps a local checkout and prints a command to push it later. The
checkout doesn't hold the token or the TLS setting below, so run that command
with your own Git configuration.

When authentication fails, the error says what to check. If no token is set, it
points to `GIT_PAT`; if a token was sent, it asks you to check that the token
hasn't expired and has write access to the repository. Some organizations also
require a token to be authorized for single sign-on before it works.

### Certificate errors

An internal or self-signed certificate authority makes Git refuse the rules
repository, and the clone or push fails with a message such as `SSL certificate
OpenSSL verify result: self-signed certificate`. The error then explains the
options. The safe fix is to make Git trust your certificate authority, either
with the `GIT_SSL_CAINFO` environment variable or Git's `http.sslCAInfo`
setting, pointing at the authority's certificate file.

To skip certificate verification instead, use the setting the tooling already has
for Kibana and Elasticsearch. Either of these enables it; the config file wins
over the environment variable, as everywhere else:

```bash
IGNORE_SSL_ERRORS=true        # in .env or the shell
```

```yaml
ignore_ssl_errors: true       # in the config file
```

This is insecure: Git then accepts any certificate for the rules repository, so
anyone who can intercept the connection can read the token and the pushed rules
or alter what you clone. Use it on a trusted network, and only until you can
trust your certificate authority. What it covers:

- **Only the rules repository.** Git applies it to that repository's URL alone,
  for the clone and the push, and only for the commands that contact it. It does
  not affect other remotes, the Elastic download or the ET Open
  download, which keep verifying certificates.
- **HTTPS repositories only.** SSH, local and plain-HTTP repositories have no
  certificate to verify, so the setting does nothing for them.
- **It is never silent.** Every publication that skips verification prints
  `WARNING: TLS certificate verification is disabled for <host>` on stderr, once.

## Command options

`update` takes the target (`suricata`, `elastic` or `all`) as its first
argument; it's required. `publish` takes none. Both accept these options after the
subcommand, and `push suricata` and `push all` accept the publication ones too:

| Option | Commands | Effect |
|---|---|---|
| `--config PATH` | `update`, `publish`, `push` | Environment config (default: `config.yml` next to the scripts); its Elastic version selects the checkout and pin |
| `--publish` | `update` | Also commit and push a review branch with the sources this run updated |
| `--branch NAME` | `publish`, `update --publish`, `push suricata\|all` | New branch name (default: `upstream.publish.branch`, then `update-YYYY-MM-DD`) |
| `--dry-run` | `publish`, `update --publish`, `push` | Compare with the destination without committing or pushing |
| `--no-push` | `publish`, `update --publish`, `push suricata\|all` | Commit locally and keep the checkout without pushing |

`--dry-run` and `--no-push` can't be combined. On `update`, `--branch`,
`--dry-run` and `--no-push` require `--publish`. The remaining `push` options
are described in [Commands](commands.md#syncpy-push). Whether Suricata is
included in `all` is set only in the config (`upstream.suricata.enabled`).

## Preview and recovery

```bash
python sync.py publish --dry-run
python sync.py publish --no-push
python sync.py update all --publish --dry-run
python sync.py push suricata --dry-run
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
