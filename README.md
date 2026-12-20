# Ferry

Ferry carries detection rules and Fleet policies into Elastic Security
clusters, including air-gapped ones.

Manage Kibana detection rules as code and prepare upstream Elastic updates
for review. Keep rules, tuning and exceptions in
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
- [Common flows](#common-flows): new Elastic rules on an air-gapped machine, moving to a fresh installation, `--update` or `--base`
- [Installation](docs/installation.md): requirements, repository structure and updating the Elastic dependency
- [Profiles](docs/profiles.md): choosing and tuning rules per environment
- [Commands](docs/commands.md): every command and option in detail
- [Exceptions](docs/exceptions.md): keeping rule exception lists in Git
- [Fleet policies](docs/fleet.md): optional complementary sync of agent and integration policies
- [Machine learning jobs](docs/ml-jobs.md): optionally starting the jobs of enabled machine learning rules
- [Upstream updates](docs/upstream-updates.md): updating and pinning Elastic rules and publishing a review branch
- [Air-gapped machines](docs/air-gapped.md): bundling the tooling and its dependencies for a machine without internet access
- [Library API](docs/library.md): using profiles, lightweight clients and telemetry in applications
- [Releases](docs/releases.md): versions, CI and installable wheels

## Tools

| Command | What it does | Details |
|---|---|---|
| `build_profile.py` | Reads which rules are enabled in Kibana and writes a profile that reproduces it, summarized by tag categories. With `sync_fleet: true`, also captures Fleet's policies in the Fleet profile. | [Profiles](docs/profiles.md#building-a-profile-from-kibana) |
| `build_profile.py --update` | Brings an existing profile up to date with what analysts changed in Kibana since the last push, changing only those rules. | [Updating a profile](docs/profiles.md#updating-a-profile-from-kibana) |
| `build_profile.py --merge` | Combines two or more detection rule profiles into one YAML file and prompts when values conflict. | [Merging profiles](docs/profiles.md#merging-profiles) |
| `sync.py push` | Reviews the changes needed to make Kibana match the local rules and profile, then applies them after confirmation. Never deletes rules. | [Commands](docs/commands.md#syncpy-push) |
| `sync.py pull` | Saves new custom rules from Kibana as local TOML files and reports rules changed there. Never overwrites local files. | [Commands](docs/commands.md#syncpy-pull) |
| `sync.py update` | Fetches the newest Elastic rules for the config's version and pins them in `upstream.lock`. Add `--publish` to also publish a review branch in a separate rules repository. | [Upstream updates](docs/upstream-updates.md) |
| `sync.py publish` | Publishes the pinned Elastic rules to a review branch. | [Upstream updates](docs/upstream-updates.md#publish-a-review-branch) |
| `validate.py rules` | Runs Elastic's schema and query validators on every rule and lists every file that fails | [Commands](docs/commands.md#validatepy-rules) |
| `validate.py telemetry` | Checks that each enabled rule's required fields are mapped and present in recent data | [Commands](docs/commands.md#validatepy-telemetry) |
| `airgap.py` | Prepares an offline bundle with `prep` and installs it with `setup`, automatically bootstrapping pip when needed. | [Air-gapped machines](docs/air-gapped.md) |

The tools share per-environment configuration:

- **Profiles** say which rules to enable and how to tune them in one environment. They're applied when rules are pushed, so rule files never change. See [Profiles](docs/profiles.md).
- **Exception sync:** pull and push keep the exception lists attached to rules in sync with local YAML files, for custom and Elastic prebuilt rules. See [Exceptions](docs/exceptions.md).
- **Fleet sync:** opt in with `sync_fleet: true` to capture agent and integration policies in a separate `fleet-profiles/` profile with `build_profile.py`, and apply it with push. Push merges settings and preserves unrelated remote configuration; local values win conflicts. See [Fleet policies](docs/fleet.md).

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
| `browser.executable`, `browser.timeout` | Optional browser path and login timeout; see [Authentication](docs/authentication.md) |
| `ignore_ssl_errors` | Skip TLS certificate verification for Kibana, Elasticsearch and the HTTPS rules repository that publishing pushes to; the `IGNORE_SSL_ERRORS` environment variable sets it too. See [Certificate errors](docs/upstream-updates.md#certificate-errors) |
| `preserve_exceptions`, `sync_exceptions`, `exceptions_directory`, `recreate_exceptions` | Exception handling; see [Exceptions](docs/exceptions.md#settings) |
| `create_missing` | Let push create every rule that is missing from Kibana, disabled unless the profile enables it; see [Which rules are pushed](docs/commands.md#which-rules-are-pushed) |
| `start_ml_jobs` | Let push set up and start the anomaly detection jobs of enabled machine learning rules (default: `false`); see [Machine learning jobs](docs/ml-jobs.md) |
| `sync_fleet`, `fleet_profile` | Fleet policy sync, disabled by default, with a separate profile under `fleet-profiles/`; see [Fleet policies](docs/fleet.md) |
| `install_integrations` | Let push install the integration packages that its Fleet policies need and the destination lacks, after listing them in the review (default: `true`); see [Integration packages](docs/fleet.md#integration-packages) |
| `telemetry` | Defaults for `validate.py telemetry` |
| `upstream.elastic` | Your Elastic Stack `version`, which selects the Elastic rules and library this config uses, and the `repository` to download them from, such as an internal mirror; see [Choosing the Elastic version](docs/upstream-updates.md#choosing-the-elastic-version) |
| `upstream.publish` | The rules repository, branch and directories that `--publish` writes to, and `token_env`, the variable holding a Git token for an HTTPS repository; see [Authenticating](docs/upstream-updates.md#authenticating-to-the-rules-repository) |

Paths in the file are relative to the config file.
[`config.example.yml`](config.example.yml) explains every setting.

### Set outside the config file

Copy the environment template. Leave `ELASTIC_API_KEY` empty to sign in to
Kibana interactively, or set your base64-encoded API key for API access.
If a proxy redirects a keyed request to SSO, the tooling switches to browser
login automatically. See [Authentication](docs/authentication.md).
The API key never goes in the config file:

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
| `ELASTIC_API_KEY` | Optional for Kibana: unset opens browser login when needed. Required for direct Elasticsearch telemetry. Set `api_key_env` to select another variable per environment. |
| `GIT_PAT` | Optional personal access token for the HTTPS rules repository that `--publish` and `sync.py publish` push to. Set `upstream.publish.token_env` to use another variable per environment. See [Authenticating](docs/upstream-updates.md#authenticating-to-the-rules-repository). |
| `KIBANA_URL`, `KIBANA_SPACE`, `ELASTICSEARCH_URL`, `ELASTIC_CLOUD_ID`, `IGNORE_SSL_ERRORS` | Fallbacks, used only when the config file leaves the matching setting out |
| `NO_COLOR` | Turn off colored output |

Values in the config file always win over environment variables. This way,
switching `--config` can never reach another environment's Kibana through a
leftover variable. The API key needs Elastic Security rule privileges; see
[Requirements](docs/installation.md#requirements).

## Quickstart

You need Python 3.12 or newer and a Kibana user session or API key with
Elastic Security rule privileges. See [Installation](docs/installation.md) for details and
troubleshooting.

1. **Install** the tooling:

   ```bash
   git clone <repository-url> ferry
   cd ferry
   python3.12 -m venv .venv
   . .venv/bin/activate
   python -m pip install --upgrade pip
   python -m pip install -r requirements.txt
   ```

   Elastic's rules and library aren't part of the clone. The first command
   that needs them downloads them for your config's Elastic version, at the
   commit in `upstream.lock`. Without a pin there, it downloads the newest and
   pins them; no separate `sync.py update` is needed. Each Elastic version needs its own Python
   packages: the first run names the file to install, such as
   `python -m pip install -r external/elastic/requirements-9.5.txt`. See
   [Installation](docs/installation.md#install).

2. **Configure** it as described [above](#configuration): copy
   `config.example.yml` to `config.yml` and `.env.example` to `.env`, then
   set your Elastic version (`upstream.elastic.version`), rule directories,
   connection settings, and optionally an API key. Without one, a browser
   window opens for your normal Kibana/Keycloak login.

3. **Try it.** These commands don't change anything in Kibana:

   ```bash
   python validate.py rules               # load and check every rule; the first run builds the cache
   python sync.py push --dry-run  # see what a push to Kibana would change
   ```

4. **Capture your current setup** (optional). To start from the rules already
   enabled in Kibana, create a profile from them and set it as `profile` in
   the config:

   ```bash
   python build_profile.py --output profiles/acme.yml
   ```

### Typical workflow

```bash
python build_profile.py                             # once: capture today's setup at the config's paths
$EDITOR profiles/acme.yml                           # tune
python validate.py rules                            # schema and queries
python validate.py telemetry                        # data coverage
python sync.py push                         # review, then apply
python sync.py pull                                 # bring Kibana-side rules and exceptions back
python build_profile.py --update                    # and the rule states and settings analysts changed
```

The validators exit non-zero when anything fails, and push runs without
prompts when asked to, so the same steps can gate an unattended push, for
example in CI:

```bash
python validate.py rules && python validate.py telemetry && python sync.py push --force
```

### Refresh upstream Elastic rules

`sync.py update` fetches the newest Elastic prebuilt rules for your config's
version and pins their commit in `upstream.lock`. It uses the same `config.yml`
and needs no Kibana API key:

```bash
python sync.py update
```

Set the Elastic Stack version under `upstream.elastic`:

```yaml
upstream:
  elastic:
    version: "9.5"
```

Quote the version. Each version has its own checkout, pin and Python packages,
so environments on different Elastic versions can share the tooling. Without a
version, the config follows Elastic's development branch (`main`). Commit
`upstream.lock` after an update so other checkouts use the same rules. See
[Updating the Elastic dependency](docs/installation.md#updating-the-elastic-dependency).

To publish the rule files to a separate deployment repository, set
`upstream.publish.repository`, then run:

```bash
python sync.py update --publish    # refresh, commit on a new branch, push
python sync.py publish --dry-run   # compare the pinned rules with the destination
```

For an HTTPS repository, put a personal access token with write access in
`.env` as `GIT_PAT`; SSH repositories use your SSH keys. Publication replaces
the managed `elastic/` directory with Elastic's rules, building blocks and
license files. Keep custom rules outside it. The branch name uses
`upstream.publish.branch` when set, otherwise `update-YYYY-MM-DD` for today's
local date. See [Upstream updates](docs/upstream-updates.md) for configuration,
authentication and recovery.

## Common flows

### Load new Elastic rules on an air-gapped machine

The air-gapped machine can't download anything, so a machine with internet
access packs the newest Elastic rules together with the tooling and its
Python packages. See [Air-gapped machines](docs/air-gapped.md) for details.

1. **Pack** on the machine with internet access, using the config of the
   air-gapped environment, so the bundle holds its Elastic version:

   ```bash
   python airgap.py prep --config environments/acme.yml   # writes dist/ferry-<date>-<time>.tar.gz
   ```


2. **Copy** the archive to the air-gapped machine and install it:

   ```bash
   tar -xzf ferry-<date>-<time>.tar.gz
   cd ferry
   python3 airgap.py setup
   source .venv/bin/activate
   ```

   When a previous bundle is installed, extract the new one into a new
   directory and move `.env` across, along with anything written on the
   air-gapped machine, such as `state/`, exception files and pulled rules.

3. **Check the config** points at the local Kibana. The bundle leaves out
   `.env`: create one for an API key, or sign in in the browser.

4. **Review and push:**

   ```bash
   python sync.py push --dry-run   # see what would change
   python sync.py push             # review, then apply
   ```

   Push updates the rules your profile enables to Elastic's new versions and
   creates the new rules it enables. Add `--create-missing` to also create the
   other new Elastic rules, disabled, so analysts can find and enable them in
   Kibana.

### Save your rules and deploy them to a fresh installation

What an installation runs can be kept in Git: custom rules, exception lists,
and a profile with which rules are enabled and how they're tuned. Here the
current installation's config is `environments/old.yml`.

1. **Save** what the current installation has:

   ```bash
   python sync.py pull --config environments/old.yml       # custom rules as TOML, exception lists as YAML
   python build_profile.py --config environments/old.yml   # enabled states and prebuilt rule settings, as a profile
   ```

   Make sure the config's `rule_dirs` include the directory pull writes to, so
   push finds the pulled rules. With `sync_fleet: true`, the second command also
   saves the Fleet policies.

2. **Commit** the pulled rules, `exceptions/` and `profiles/` (and
   `fleet-profiles/`) to Git.

3. **Configure the fresh installation:** copy the config to
   `environments/new.yml` and change `kibana.url` and `kibana.space`, and
   `upstream.elastic.version` if the new stack runs another version. The
   exception files and Fleet profile are saved per Kibana host by default, so
   point the new config at the saved ones:

   ```yaml
   # Relative to environments/; the saved files are at exceptions/<host>/<space>.
   exceptions_directory: ../exceptions/old-kibana/default
   fleet_profile: ../fleet-profiles/old-kibana/default.yml   # with sync_fleet: true
   ```

4. **Review and push:**

   ```bash
   python sync.py push --config environments/new.yml --dry-run
   python sync.py push --config environments/new.yml
   ```

   Push creates the rules the profile enables, with their tuning, then the
   exception lists, attached to their rules. Add `--create-missing` to create
   the other rules as well, disabled. Fleet policies need the outputs and
   Fleet Server hosts they reference to exist first; see
   [Shared settings](docs/fleet.md#shared-settings).

From then on, keep the new installation's profile current with
`--update`, as below: the first push recorded it.

### Keep a profile current: `--update` or `--base`

Analysts change things in Kibana too: they enable or disable rules and tune
prebuilt ones. Take those into the profile before the next push, or push
reverts them.

**Use `--update`** for the routine, once this workspace has pushed to the
installation:

1. Bring back what analysts did:

   ```bash
   python sync.py pull                # new custom rules and exception changes
   python build_profile.py --update   # rules enabled, disabled or tuned in Kibana since the last push
   ```

   It lists the changes and asks before writing. Only those rules' lines change;
   profile edits you haven't pushed yet stay.

2. Review the diff (`git diff profiles/`), commit, and push.

**Use `--base`** to rebuild the profile from Kibana's enabled state for every
rule, keeping your defaults, match entries and tuning:

```bash
python build_profile.py --base profiles/acme.yml --overwrite
```

Rebuild when:

- **No push from this workspace has recorded the installation yet**, for
  example when you start managing an installation that was set up by hand, or
  one that was pushed from another checkout. `--update` has nothing to compare
  with and changes nothing.
- **You want the profile to be exactly what Kibana runs now**, dropping profile
  edits you haven't pushed yet.

The rebuild can touch many lines, so review the diff before committing.
Running plain `python build_profile.py` while the profile exists asks which of
the two you want, and suggests `--update` once a push has recorded the
installation.

## License

Ferry is released under the [MIT License](LICENSE).

It downloads and uses Elastic's
[detection-rules](https://github.com/elastic/detection-rules), which Elastic
publishes under its own license. That license, not this one, covers Elastic's
rules and library, including copies the tooling places in your rules
repository or an air-gapped bundle.
