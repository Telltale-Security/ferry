# detection-tooling

Manage Elastic detection rules as code and prepare upstream Suricata and
Elastic updates for review. Keep rules, tuning and exceptions in
Git, decide per environment which rules run, review every change before it
reaches Kibana, and check that each rule has the data it needs.

Rules can come from several repositories at once, such as Elastic's prebuilt
rules and your own. The tooling builds on the official
[`elastic/detection-rules`](https://github.com/elastic/detection-rules)
library, included as a pinned git submodule.

## Contents

- [Tools](#tools)
- [Configuration](#configuration)
- [Quickstart](#quickstart)
- [Installation](docs/installation.md): requirements, repository structure and updating the Elastic dependency
- [Profiles](docs/profiles.md): choosing and tuning rules per environment
- [Commands](docs/commands.md): every command and option in detail
- [Exceptions](docs/exceptions.md): keeping rule exception lists in Git
- [Upstream updates](docs/upstream-updates.md): pulling ET Open and Elastic rules and publishing a review branch
- [Air-gapped machines](docs/air-gapped.md): bundling the tooling and its dependencies for a machine without internet access

## Tools

| Command | What it does | Details |
|---|---|---|
| `build_profile.py` | Reads which rules are enabled in Kibana and writes a profile that reproduces it, summarized by tag categories | [Profiles](docs/profiles.md#building-a-profile-from-kibana) |
| `sync.py push` | Shows every change needed to make Kibana match the local rules with the profile applied, then applies it after you confirm. Never deletes rules. | [Commands](docs/commands.md#syncpy-push) |
| `sync.py pull` | Saves new custom rules from Kibana as local TOML files and reports rules changed there. Never overwrites local files. | [Commands](docs/commands.md#syncpy-pull) |
| `sync.py update` | Refreshes the Elastic submodule and downloads ET Open when enabled. Add `--publish` to commit and push a new branch in a separate rules repository. | [Upstream updates](docs/upstream-updates.md) |
| `sync.py publish` | Commits and pushes the locally downloaded upstream rules to a review branch. | [Upstream updates](docs/upstream-updates.md#publish-a-review-branch) |
| `validate.py rules` | Runs Elastic's schema and query validators on every rule and lists every file that fails | [Commands](docs/commands.md#validatepy-rules) |
| `validate.py telemetry` | Checks that each enabled rule's required fields are mapped and present in recent data | [Commands](docs/commands.md#validatepy-telemetry) |
| `prep.py` | Runs `sync.py update`, then packs the project and every Python package it needs into a `.tar.gz` for a machine without internet access | [Air-gapped machines](docs/air-gapped.md) |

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
| `ignore_ssl_errors` | Skip TLS certificate verification |
| `preserve_exceptions`, `sync_exceptions`, `exceptions_directory` | Exception handling; see [Exceptions](docs/exceptions.md#settings) |
| `telemetry` | Defaults for `validate.py telemetry` |
| `upstream` | ET Open enable/disable setting, source paths, publication repository and branch; see [Upstream updates](docs/upstream-updates.md) |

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

1. **Install** the tooling with the Elastic submodule:

   ```bash
   git clone --recurse-submodules <repository-url> detection-tooling
   cd detection-tooling
   python3.12 -m venv .venv
   . .venv/bin/activate
   python -m pip install --upgrade pip
   python -m pip install -r requirements.txt
   ```

2. **Configure** it as described [above](#configuration): copy
   `config.example.yml` to `config.yml` and `.env.example` to `.env`, then
   set your rule directories, connection settings and API key.

3. **Try it.** These commands don't change anything in Kibana:

   ```bash
   python validate.py rules        # load and check every rule; the first run builds the cache
   python sync.py push --dry-run   # see what a push would change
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
python sync.py push                                 # review, then apply
python sync.py pull                                 # bring Kibana-side rules and exceptions back
```

The validators exit non-zero when anything fails, and push runs without
prompts when asked to, so the same steps can gate an unattended push, for
example in CI:

```bash
python validate.py rules && python validate.py telemetry && python sync.py push --force
```

### Refresh upstream rules for your deployment repository

Upstream updates use the `upstream:` section in the same `config.yml` and need
no Kibana API key:

```bash
python sync.py update                         # refresh Elastic and enabled ET Open
```

Set `upstream.publish.repository` and the destination paths in `config.yml`, then run:

```bash
python sync.py update --publish               # refresh, commit on a new branch, push
python sync.py publish --dry-run              # compare the local snapshot with the destination
```

Downloaded Suricata rules live under `rules/`, which is gitignored. Publishing
copies ET Open categories and Elastic rule files to the configured repository;
your existing pipelines can deploy them after review and merge. Set
`upstream.suricata.enabled: false` to update only Elastic and leave Suricata
files in the destination alone. The branch name uses `upstream.publish.branch`
when set, otherwise `update-YYYY-MM-DD` for today's local date. See
[Upstream updates](docs/upstream-updates.md) for the layout and recovery options.
