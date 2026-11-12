# detection-tooling

Manage Elastic detection rules as code and prepare upstream Suricata and
Elastic updates for review. Keep rules, tuning and exceptions in
Git, decide per environment which rules run, review every change before it
reaches Kibana, and check that each rule has the data it needs.

Rules can come from several repositories at once, such as Elastic's prebuilt
rules and your own. The tooling builds on the official
[`elastic/detection-rules`](https://github.com/elastic/detection-rules)
library. Each Elastic version your configs use gets its own checkout in
`external/elastic/detection-rules-<version>`, at the commit pinned in
[`upstream.lock`](upstream.lock); the scripts download it when they first need it.

## Contents

- [Tools](#tools)
- [Configuration](#configuration)
- [Quickstart](#quickstart)
- [Installation](docs/installation.md): requirements, repository structure and updating the Elastic dependency
- [Profiles](docs/profiles.md): choosing and tuning rules per environment
- [Commands](docs/commands.md): every command and option in detail
- [Exceptions](docs/exceptions.md): keeping rule exception lists in Git
- [Upstream updates](docs/upstream-updates.md): pulling Suricata (ET Open) and Elastic rules, choosing the Suricata feed and publishing a review branch
- [Air-gapped machines](docs/air-gapped.md): bundling the tooling and its dependencies for a machine without internet access

## Tools

| Command | What it does | Details |
|---|---|---|
| `build_profile.py` | Reads which rules are enabled in Kibana and writes a profile that reproduces it, summarized by tag categories | [Profiles](docs/profiles.md#building-a-profile-from-kibana) |
| `sync.py push <target>` | Sends rules to their destination; name a target, there is no default. `elastic`: shows every change needed to make Kibana match the local rules with the profile applied, then applies it after you confirm (never deletes rules). `suricata`: publishes the downloaded ET Open rules to a review branch in your rules repository. `all`: both. | [Commands](docs/commands.md#syncpy-push) |
| `sync.py pull` | Saves new custom rules from Kibana as local TOML files and reports rules changed there. Never overwrites local files. | [Commands](docs/commands.md#syncpy-pull) |
| `sync.py update <target>` | Refreshes upstream rules; name a target, there is no default. `suricata`: downloads the Suricata ET Open ruleset (on by default; see [Configuration](#configuration)). `elastic`: fetches the newest Elastic rules for the config's Elastic version and pins them in `upstream.lock`. `all`: both. Add `--publish` to also commit and push a new branch in a separate rules repository. | [Upstream updates](docs/upstream-updates.md) |
| `sync.py publish` | Commits and pushes the locally downloaded Suricata and Elastic rules to a review branch. | [Upstream updates](docs/upstream-updates.md#publish-a-review-branch) |
| `validate.py rules` | Runs Elastic's schema and query validators on every rule and lists every file that fails | [Commands](docs/commands.md#validatepy-rules) |
| `validate.py telemetry` | Checks that each enabled rule's required fields are mapped and present in recent data | [Commands](docs/commands.md#validatepy-telemetry) |
| `prep.py` | Runs `sync.py update all` (or the `suricata` or `elastic` target you name), then packs the project and every Python package it needs into a `.tar.gz` for a machine without internet access | [Air-gapped machines](docs/air-gapped.md) |

Two things tie the tools together:

- **Profiles** say which rules to enable and how to tune them in one environment. They're applied when rules are pushed, so rule files never change. See [Profiles](docs/profiles.md).
- **Exception sync:** pull and push keep the exception lists attached to rules in sync with local YAML files, for custom and Elastic prebuilt rules. See [Exceptions](docs/exceptions.md).

## Configuration

The scripts read their settings from an environment config file. Start from
the annotated template:

```bash
cp config.example.yml config.yml
```

`config.yml` next to the scripts is used by default. For several
environments, keep one file per environment, such as `environments/acme.yml`,
and select it with `--config`. Both locations are gitignored.

The config file holds:

| Setting | Purpose |
|---|---|
| `rule_dirs` | Rule directories to load; list several to combine repositories |
| `pull_directory` | Where `sync.py pull` writes new rules |
| `profile` | Profile applied when `--profile` isn't given |
| `kibana.url`, `kibana.space` | The Kibana and space to sync with |
| `elasticsearch.url` or `cloud_id` | Elasticsearch for telemetry checks, or an Elastic Cloud deployment |
| `api_key_env` | Name of the environment variable that holds this environment's API key |
| `ignore_ssl_errors` | Skip TLS certificate verification for Kibana, Elasticsearch and the HTTPS rules repository that publishing pushes to; the `IGNORE_SSL_ERRORS` environment variable sets it too. See [Certificate errors](docs/upstream-updates.md#certificate-errors) |
| `preserve_exceptions`, `sync_exceptions`, `exceptions_directory` | Exception handling; see [Exceptions](docs/exceptions.md#settings) |
| `telemetry` | Defaults for `validate.py telemetry` |
| `upstream.suricata` | Whether to download Suricata's ET Open rules (`enabled`), the feed `url` and the local `directory`; see [Upstream updates](docs/upstream-updates.md#configure) |
| `upstream.elastic` | Your Elastic Stack `version`, which selects the Elastic rules and library this config uses, and the `repository` to download them from, such as an internal mirror; see [Choosing the Elastic version](docs/upstream-updates.md#choosing-the-elastic-version) |
| `upstream.publish` | The rules repository, branch and directories that `--publish` writes to, and `token_env`, the variable holding a Git token for an HTTPS repository; see [Authenticating](docs/upstream-updates.md#authenticating-to-the-rules-repository) |

Paths in the file are relative to the config file.
[`config.example.yml`](config.example.yml) explains every setting.

### Set outside the config file

The API key never goes in the config file. Copy the environment template and
set `ELASTIC_API_KEY` to your base64-encoded API key:

```bash
cp .env.example .env
```

Edit `.env` next to the scripts; it is gitignored and loaded automatically.
The [template](.env.example) also shows optional connection fallbacks. You can
set variables in your shell instead; existing shell variables take precedence
over `.env`. For multiple environments, use `api_key_env` in each config and
add a matching variable to `.env`.

| Variable | Purpose |
|---|---|
| `ELASTIC_API_KEY` | API key for Kibana and Elasticsearch. Set `api_key_env` in the config to use another variable per environment. |
| `GIT_PAT` | Optional personal access token for the HTTPS rules repository that `--publish`, `sync.py publish` and `sync.py push suricata` push to. Set `upstream.publish.token_env` to use another variable per environment. See [Authenticating](docs/upstream-updates.md#authenticating-to-the-rules-repository). |
| `KIBANA_URL`, `KIBANA_SPACE`, `ELASTICSEARCH_URL`, `ELASTIC_CLOUD_ID`, `IGNORE_SSL_ERRORS` | Fallbacks, used only when the config file leaves the matching setting out |
| `NO_COLOR` | Turn off colored output |

Values in the config file always win over environment variables. This way,
switching `--config` can never reach another environment's Kibana through a
leftover variable. The API key needs Elastic Security rule privileges; see
[Requirements](docs/installation.md#requirements).

## Quickstart

You need Python 3.12 and a Kibana API key with Elastic Security rule
privileges. See [Installation](docs/installation.md) for details and
troubleshooting.

1. **Install** the tooling:

   ```bash
   git clone <repository-url> detection-tooling
   cd detection-tooling
   python3.12 -m venv .venv
   . .venv/bin/activate
   python -m pip install --upgrade pip
   python -m pip install -r requirements.txt
   ```

   Elastic's rules and library aren't part of the clone. The first command
   that needs them downloads them for your config's Elastic version, at the
   commit in `upstream.lock`. Each Elastic version needs its own Python
   packages: the first run names the file to install, such as
   `python -m pip install -r external/elastic/requirements-9.5.txt`. See
   [Installation](docs/installation.md#install).

2. **Configure** it as described [above](#configuration): copy
   `config.example.yml` to `config.yml` and `.env.example` to `.env`, then
   set your Elastic version (`upstream.elastic.version`), rule directories,
   connection settings and API key.

3. **Try it.** These commands don't change anything in Kibana:

   ```bash
   python validate.py rules               # load and check every rule; the first run builds the cache
   python sync.py push elastic --dry-run  # see what a push to Kibana would change
   ```

4. **Capture your current setup** (optional). To start from the rules already
   enabled in Kibana, create a profile from them and set it as `profile` in
   the config:

   ```bash
   python build_profile.py --output profiles/acme.yml
   ```

### Typical workflow

```bash
python build_profile.py --output profiles/acme.yml  # once: capture today's setup
$EDITOR profiles/acme.yml                           # tune
python validate.py rules                            # schema and queries
python validate.py telemetry                        # data coverage
python sync.py push elastic                         # review, then apply
python sync.py pull                                 # bring Kibana-side rules and exceptions back
```

The validators exit non-zero when anything fails, and push runs without
prompts when asked to, so the same steps can gate an unattended push, for
example in CI:

```bash
python validate.py rules && python validate.py telemetry && python sync.py push elastic --force
```

### Refresh upstream rules for your deployment repository

`sync.py update` refreshes Elastic's prebuilt rules and downloads the Suricata
[Emerging Threats Open](https://rules.emergingthreats.net/open/) (ET Open)
ruleset. It uses the `upstream:` section of the same `config.yml` and needs no
Kibana API key. Suricata updates are on by default, so this works without
any `upstream` settings. Name what to update; `update` and `push` have no
default target, so without one they list the choices and change nothing:

```bash
python sync.py update all                     # refresh Elastic and ET Open
python sync.py update suricata                # only the ET Open rules
python sync.py update elastic                 # only the Elastic rules
```

Set your Elastic version, and optionally the Suricata feed, under `upstream` in
`config.yml`. The Suricata values below are the defaults:

```yaml
upstream:
  elastic:
    version: "9.5"       # your Elastic Stack version; no default (see below)
  suricata:
    enabled: true        # false: skip ET Open and update only Elastic
    url: https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz
    directory: rules/suricata/et-open   # local download, replaced on every update
```

- **`elastic.version`** selects the Elastic branch of that name (such as
  `"9.5"`) for this config: its own checkout, pin and Python packages, so
  environments on different Elastic versions can share one tooling repository.
  Update fetches the branch's newest commit and pins it in `upstream.lock`.
  Quote it. Without a version, the config follows Elastic's default branch
  (`main`), the development version, which can be ahead of your stack. Commit
  `upstream.lock` after an update; other checkouts then download the same
  commit the next time they need it. See
  [Updating the Elastic dependency](docs/installation.md#updating-the-elastic-dependency).
- **`suricata.url`** must use HTTPS. ET also publishes a feed per Suricata
  version, such as `https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz`;
  choose the one that matches your sensors.
- **`suricata.directory`** must be gitignored and inside this checkout. The default
  is under `rules/`, which is already ignored. Environments that use different
  feeds need different directories.

To also publish, set `upstream.publish.repository` and the destination paths in
`config.yml`, then run:

```bash
python sync.py update all --publish           # refresh, commit on a new branch, push
python sync.py push suricata --dry-run        # compare only the Suricata rules with the destination
python sync.py publish --dry-run              # compare the local snapshot with the destination
```

For an HTTPS repository, put a personal access token with write access to it in
`.env` as `GIT_PAT` so the push can authenticate without a prompt. The token is
sent only to that repository; see
[Authenticating to the rules repository](docs/upstream-updates.md#authenticating-to-the-rules-repository).
SSH repositories use your SSH keys instead. If Git rejects the repository's
certificate (an internal or self-signed CA), `ignore_ssl_errors: true` or
`IGNORE_SSL_ERRORS=true` skips verification for that repository only; trusting
your CA is safer. See [Certificate errors](docs/upstream-updates.md#certificate-errors).

Publishing copies the ET Open category files to `suricata/et-open/` and Elastic's
rule files to `elastic/` in the configured repository, replacing both
directories completely; your existing pipelines can deploy them after review
and merge. `update <target> --publish` and `push suricata` publish only that
target's directory. Set `upstream.suricata.enabled: false` to leave
the destination's Suricata files alone (`update suricata` and `push suricata`
then stop with an error, while `all` skips Suricata). The branch name uses
`upstream.publish.branch` when set, otherwise `update-YYYY-MM-DD` for today's
local date. See [Upstream updates](docs/upstream-updates.md) for the Elastic
version, feed choice, archive checks, layout and recovery options.
