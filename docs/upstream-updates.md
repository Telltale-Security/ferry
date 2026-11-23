# Upstream Elastic rule updates

`sync.py update` fetches the newest Elastic detection rules for the config's
Elastic version and pins their commit in `upstream.lock`. Add `--publish` to
publish the rule content to a new review branch in a separate deployment
repository. Your existing deployment pipelines run from that repository.

All sync commands use `config.yml`. `sync.py pull` imports custom rules and
exceptions from Kibana, and `sync.py push` reviews and applies local rules in
Kibana. The upstream commands below need no Kibana connection or API key.

- [Configure](#configure)
- [Choosing the Elastic version](#choosing-the-elastic-version)
- [Refresh upstream rules](#refresh-upstream-rules)
- [Publish a review branch](#publish-a-review-branch)
- [Authenticating to the rules repository](#authenticating-to-the-rules-repository)
- [Command options](#command-options)
- [Preview and recovery](#preview-and-recovery)

## Configure

Use the Python environment from [Installation](installation.md). Updating needs
Git access to `upstream.elastic.repository`. Publishing uses your existing Git
credentials and commit identity, or a personal access token for an HTTPS
repository.

```bash
cp config.example.yml config.yml  # for a new checkout; keep your existing config otherwise
```

Settings live under `upstream:` in the same config. These are the defaults:

```yaml
upstream:
  elastic:
    repository: https://github.com/elastic/detection-rules.git
    version: null     # your Elastic Stack version, e.g. "9.5"
  publish:
    repository: null  # set your separate deployment repository's clone URL
    base_branch: main
    branch: null      # defaults to update-YYYY-MM-DD
    elastic_directory: elastic
    token_env: GIT_PAT
    username: x-access-token
```

Without an `upstream:` section, update follows Elastic's development branch
(`main`). Set the version to match your stack. Publication requires a separate
rules repository; publishing into the tooling repository is refused.

| Setting | Default and meaning |
|---|---|
| `upstream.elastic.repository` | `https://github.com/elastic/detection-rules.git`; where Elastic's rules are downloaded from. An HTTPS or SSH clone URL or a local path, such as an internal mirror; plain `http://` and `git://` are refused because the checkout holds code the scripts run. It must allow fetching a commit by its ID, as GitHub and GitLab do. The checkouts themselves are always `external/elastic/detection-rules-<version>` |
| `upstream.elastic.version` | Unset; your Elastic Stack version as quoted `"MAJOR.MINOR"` text, such as `"9.5"`. Update checks out the branch of that name. Unset follows upstream's default branch, see [Choosing the Elastic version](#choosing-the-elastic-version) |
| `upstream.publish.repository` | Unset; set an SSH/HTTPS clone URL or a local Git repository path |
| `upstream.publish.base_branch` | `main`; latest remote branch to start from |
| `upstream.publish.branch` | Unset; defaults to `update-YYYY-MM-DD` using today's local date |
| `upstream.publish.elastic_directory` | `elastic`; managed directory in the destination repository |
| `upstream.publish.token_env` | `GIT_PAT`; name of the environment variable (set in `.env`) holding a personal access token for an HTTPS repository. A variable name, never the token itself; see [Authenticating to the rules repository](#authenticating-to-the-rules-repository) |
| `upstream.publish.username` | `x-access-token`; the user name sent with the token. GitHub and GitLab accept any non-blank name |

The Elastic checkout must be gitignored, untracked and inside this tooling
checkout, with no symlinks in its path. The default `external/` location is
already ignored. The publication destination must be a relative subdirectory
of the deployment repository.

Select another environment with `--config PATH` after the subcommand. Paths in
the config are relative to that file; saved settings stay in ignored
`config.yml` or `environments/`.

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

- **What update does:** `update` asks the Elastic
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
  `upstream.lock` stay as they were.
- **After changing the version**, run `update` with that config to pin
  the new version, then validate; the first run tells you which Python packages
  it needs. The rule cache keeps a separate cache per version.
- **Publishing** publishes the config's version at its pinned commit and
  records the commit in the commit message. It stops if the checkout has local
  changes.

### Fetching the pinned commit

There is no separate download step. The commands that need Elastic's rules
(`sync.py pull`, `push` and `publish`, `validate.py`, `build_profile.py`)
compare the config's checkout with `upstream.lock` first and fetch the pinned
commit when the checkout is missing or at another commit: after cloning this
repository, the first time a config uses a version, or after a `git pull` that
brings someone's new pin. The commit is fetched by its ID, so it works after
the branch has moved on, and fetching never moves a pin. Only `update` does.

Local changes or untracked files in the checkout stop the fetch rather than
being discarded.

A version that `upstream.lock` doesn't pin yet, or every version when there is
no lock file, is pinned by the first command that needs it. If its checkout is
already on disk, that commit is pinned, so the rules stay as they were and
nothing is downloaded. Otherwise the newest commit is fetched and pinned, as
`update` does:

```text
upstream.lock had no pin for Elastic 9.5; pinned the commit already checked out, <commit>. Commit upstream.lock so other checkouts use the same rules.
```

## Refresh upstream rules

```bash
python sync.py update
python sync.py update --config environments/acme.yml
```

Update checks that the local checkout path is safe and the checkout has no
local changes, finds the newest commit of the config's Elastic branch, fetches
it into a staging directory and swaps it into place. It then writes the new
pin to `upstream.lock`. A failed fetch leaves the previous checkout in place.

```text
Updating the Elastic rules (branch 9.5) from https://github.com/elastic/detection-rules.git ...
Elastic 9.5: <commit> -> <repository>/external/elastic/detection-rules-9.5
Pinned in upstream.lock. Commit upstream.lock so other checkouts use the same rules.
```

When the tooling repository gitignores `upstream.lock`, the last line says
instead that other checkouts pin their own.

When the checkout already has the newest commit, nothing is downloaded. When
the pin is unchanged, the last line says `upstream.lock already pins it.`
The optional `elastic` argument remains accepted for compatibility:
`sync.py update elastic` runs the same update.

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

## Publish a review branch

Refresh and publish in one command, or publish the pinned snapshot:

```bash
python sync.py update --publish
python sync.py publish
python sync.py publish --branch rules/november-update
```

Publication fetches the pinned Elastic commit if necessary, checks its rules
and refuses local modifications. It clones the latest configured base branch
into an isolated checkout under `.cache/rule-updates/`, replaces only the
configured Elastic destination directory, stages it, commits on a new branch,
pushes that branch and verifies its remote commit hash. The base branch and
other directories stay untouched. Unchanged files create no branch or commit.

The branch name comes from `--branch`, then `upstream.publish.branch`, then
`update-YYYY-MM-DD` using today's local date. When changes need publishing and
that branch already exists, choose a new name; existing branches are never
overwritten. An unchanged publication succeeds even if the branch exists.

With the default destination, the deployment repository contains:

```text
elastic/
    rules/                    # official Elastic TOML rules
    rules_building_block/     # official Elastic building blocks
    LICENSE.txt
    NOTICE.txt
```

The Elastic Python tooling is not copied. The commit records the revision:

```text
Update Elastic rules

Elastic source revision: <commit> (branch 9.5)
```

Keep custom rules outside the managed destination: its entire contents are
replaced, including removal of retired upstream files. Configure the path to
match your deployment pipeline. Publishing needs Git metadata, so publish from
the machine that made an air-gapped bundle rather than from the bundle itself.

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
  other repositories or hosts, and the Elastic download never uses it.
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
- **Air-gapped bundles don't carry it.** [`airgap.py prep`](air-gapped.md) leaves `.env`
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
  not affect other remotes, the Elastic download, which keeps verifying certificates.
- **HTTPS repositories only.** SSH, local and plain-HTTP repositories have no
  certificate to verify, so the setting does nothing for them.
- **It is never silent.** Every publication that skips verification prints
  `WARNING: TLS certificate verification is disabled for <host>` on stderr, once.

## Command options

`update` defaults to Elastic and also accepts the optional `elastic` argument.
`publish` takes no target. Both accept these options after the subcommand:

| Option | Commands | Effect |
|---|---|---|
| `--config PATH` | `update`, `publish` | Environment config; its Elastic version selects the checkout and pin |
| `--publish` | `update` | Also commit and push a review branch with the updated Elastic rules |
| `--branch NAME` | `publish`, `update --publish` | New branch name (default: configured branch, then `update-YYYY-MM-DD`) |
| `--dry-run` | `publish`, `update --publish` | Compare with the destination without committing or pushing |
| `--no-push` | `publish`, `update --publish` | Commit locally and retain the checkout without pushing |

`--dry-run` and `--no-push` can't be combined. On `update`, `--branch`,
`--dry-run` and `--no-push` require `--publish`. Kibana push options are described
in [Commands](commands.md#syncpy-push).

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
