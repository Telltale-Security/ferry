# Installation

The [quickstart](../README.md#quickstart) covers the basic steps. This page
has the details.

- [Requirements](#requirements)
- [Install](#install)
- [Repository structure](#repository-structure)
- [Updating the Elastic dependency](#updating-the-elastic-dependency)
- [Running the tests](#running-the-tests)
- [Migrating from `main.py`](#migrating-from-mainpy)

## Install as a CLI or library

For development in a checkout, install the command-line extras in editable mode:

```bash
python -m pip install -e '.[cli]'
detection-tooling validate rules
python validate.py rules
```

The console command and the root script use the same implementation. Console
subcommands are `build-profile`, `sync`, `validate` and `airgap`, for example
`detection-tooling sync push --dry-run`. The root scripts remain available.

An application that only needs the library installs the base package:

```bash
python -m pip install .
```

Its dependencies are PyYAML and requests. Elastic's detection-rules library is
not a pip dependency. Core profile, grouping and telemetry modules import
without loading Elastic, modifying `sys.path`, reading `.env` or downloading
anything. See [Library API](library.md) for supported entry points.

### Runtime workspace

Installed commands write runtime data into a workspace, never `site-packages`.
Choose one explicitly when running from an installed package:

```bash
detection-tooling --workspace /srv/detection-tooling sync update
DETECTION_TOOLING_HOME=/srv/detection-tooling detection-tooling validate rules
```

The order is `--workspace PATH`, then `DETECTION_TOOLING_HOME`, then the source
checkout or bundle when the scripts (`sync.py`) sit next to the package, then
the current directory. The CLI alone resolves this choice. A workspace holds `config.yml`,
`.env`, `upstream.lock`, Elastic checkouts under `external/elastic/`, caches,
exception lists, Fleet profiles under `fleet-profiles/`, changelogs and reports. Configured paths remain relative to
the config file; command-line paths remain relative to the current directory.
Library callers pass a `Workspace` or explicit paths and cache objects.

## Requirements

- **Read-only API access:** building a profile without local rule directories
  and `validate.py telemetry --from-kibana` use the lightweight HTTP client and
  need no Elastic checkout or SDK. The user session or API key needs read access to Security
  rules in the selected Kibana space. Telemetry also needs Elasticsearch `read`
  and `view_index_metadata` on the rules' index patterns. Alert lookups through
  the library additionally need `read` on `.alerts-security.alerts-<space>`.
- **Python 3.12 or newer.** The default offline wheels cover Python 3.12,
  3.13 and 3.14.
- **Kibana authentication:** without an API key, the tooling opens Chromium or
  Chrome for your normal browser login, including Keycloak and MFA. If a key
  is configured, it is tried first; SSO redirects or login HTML switch to the
  browser session. The user or key needs the relevant Security/Fleet privileges.
  Direct Elasticsearch telemetry still requires an API key. See [Authentication](authentication.md).
- **A graphical desktop and Chromium/Chrome** when a new browser login is
  needed. `airgap.py prep` includes Chromium by default for Linux targets on
  the prep host's architecture. Existing valid sessions can be reused.
- **`less`**, for the interactive push review and telemetry report.
- **Fleet policy privileges**, when opting in to [Fleet sync](fleet.md): read
  agent/integration policies and referenced settings for `build_profile.py` and preview, plus
  policy write access for push. Fleet-only configurations need no Elastic
  detection-rules checkout or SDK.
- **Internet access for `sync.py update`**, and the first time a command needs
  an Elastic version's rules or a pin has moved: Git access to the Elastic
  repository (GitHub, or your mirror in `upstream.elastic.repository`). See
  [Upstream updates](upstream-updates.md#configure). Otherwise the commands
  work offline.

## Install

Clone and install the tooling's own packages:

```bash
git clone <repository-url> detection-tooling
cd detection-tooling
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Elastic's detection-rules aren't part of the clone. Each config names its
Elastic version (`upstream.elastic.version`), and every version gets its own
shallow Git checkout in `external/elastic/detection-rules-<version>`, at the
commit `upstream.lock` pins for it. The commands that need
it download it when it is missing or the pin has changed. These include
`sync.py pull`, `push` and `publish`, `validate.py`, and
`build_profile.py` when it loads local rule definitions. The checkouts are
gitignored. Track `upstream.lock` in Git to give every checkout the same pins.

Without a pin for the config's version, such as in a new clone without a lock
file, the first of these commands pins one itself: the commit already checked
out when there is one, otherwise the newest, which it downloads. See
[Fetching the pinned commit](upstream-updates.md#fetching-the-pinned-commit).

The scripts load `detection_rules` and its bundled KQL and Kibana packages
(`lib/kql`, `lib/kibana`) straight from the checkout, but each Elastic version
needs its own Python packages: 9.2 and 9.5, for example, need different `eql`
releases and different KQL parsers. The first run with a version names the
file to install when packages are missing or at other versions:

```text
ERROR: this Python environment doesn't have the packages Elastic 9.5 needs:
  eql 0.9.19 is installed, needs ==1.0.1
  lark isn't installed (needs >=1.3.1)
  ...
Install them with: python -m pip install -r external/elastic/requirements-9.5.txt
```

That file is generated from the checkout's `pyproject.toml` files and includes
`requirements.txt`. Install it and run the command again.

### Several Elastic versions

Because their packages conflict, use one virtualenv per Elastic version, and
run each environment's commands with the virtualenv of its version:

```bash
python3.12 -m venv .venv-9.2
.venv-9.2/bin/python validate.py rules --config environments/acme.yml   # names the requirements to install
.venv-9.2/bin/python -m pip install -r external/elastic/requirements-9.2.txt
```

A command that runs with the wrong virtualenv stops with the message above
before loading anything. The rule cache keeps one cache per version.

If an older standalone `detection-rules`, `detection-rules-kql` or
`detection-rules-kibana` distribution is installed in a virtualenv, you can
remove it (`python -m pip uninstall detection-rules detection-rules-kql
detection-rules-kibana`): the checkout takes precedence.

After installing, copy `config.example.yml` to `config.yml` and `.env.example`
to `.env`. Set your rule directories, connection settings and optional API key as
described in [Configuration](../README.md#configuration).

## Repository structure

```text
detection-tooling/
├── build_profile.py          # capture Kibana rule state or merge local rule profiles
├── sync.py                   # pull | push | update | publish
├── validate.py               # validate.py rules | validate.py telemetry
├── airgap.py                 # prepare and install air-gapped bundles
├── config.example.yml        # environment and upstream settings template
├── requirements.txt
├── upstream.lock             # the pinned Elastic detection-rules commit per version
├── docs/                     # this documentation
├── profiles/
│   └── example.yml           # annotated profile template
├── detection_tooling/        # shared code used by the scripts
│   ├── cli.py                # common options, .env loading, error handling
│   ├── config.py             # environment config loading
│   ├── profiles.py           # profile format, validation and application
│   ├── grouping.py           # turns rule states into category matches
│   ├── rules.py              # local rule loading (cached, parallel) and comparison
│   ├── diff.py               # readable field changes for push
│   ├── review.py             # changelog viewer and per-run logs
│   ├── exceptions.py         # exception list sync
│   ├── elastic.py            # Kibana and Elasticsearch access
│   ├── upstream.py           # upstream downloads and Git publication
│   ├── telemetry.py          # required-field checks
│   ├── telemetry_cache.py    # short-lived mapping cache
│   └── telemetry_report.py   # telemetry report viewer and saved reports
├── tests/                    # unit tests
└── external/elastic/                # gitignored; downloaded as needed
    ├── detection-rules-<version>/   # Elastic's rules and library for one Elastic version
    └── requirements-<version>.txt   # that version's Python packages, generated when needed
```

Published rule content lives in separate repositories. The scripts create
these local files and directories as you use them.
All are gitignored:

| Path | Contents |
|---|---|
| `config.yml`, `environments/` | Environment and upstream updater settings |
| `external/` | One Elastic detection-rules checkout per Elastic version, and the generated requirements files |
| `rules/` | Local Kibana rules, including `sync.py pull` output |
| `profiles/*` (except `example.yml`) | Your profiles |
| `.env` | API keys, an optional Git token for the rules repository (`GIT_PAT`) and connection fallbacks |
| `.cache/` | Parsed rules, telemetry mappings and publication checkouts; preserve any retained unpublished commits |
| `changelogs/` | One log per applied push |
| `reports/telemetry/` | One report per telemetry run |
| `exceptions/` | Exception lists pulled from Kibana, per host and space |
| `state/` | Each Kibana space's exception sync state, and the rule states and revisions push recorded for `sync.py pull` and `build_profile.py --update`; keep it with the workspace |
| `vendor/` | Python packages bundled by `airgap.py prep`; see [Air-gapped machines](air-gapped.md) |
| `dist/` | Archives written by `airgap.py prep` |

## Updating the Elastic dependency

Each checkout provides both Elastic's prebuilt rules and its Python library, and
`upstream.lock` decides which commit of each version every checkout of this
tooling uses:

```json
{
  "elastic": {
    "9.2": "<full commit ID>",
    "9.5": "<full commit ID>"
  }
}
```

[`sync.py update`](upstream-updates.md#refresh-upstream-rules) moves the pin
of the config's version: it fetches the newest commit of that branch, replaces
the version's checkout and writes the commit to `upstream.lock`. Other versions'
pins stay as they are.

After an update, validate and record the new pin so other checkouts use it:

```bash
python sync.py update --config environments/acme.yml
python validate.py rules --config environments/acme.yml
git add upstream.lock
git commit -m "Update Elastic 9.5 detection rules"
```

When the new commit changes the version's Python packages, the validation
stops and names the requirements file to install first.

To return to an earlier pin, restore `upstream.lock` from Git; the next command
fetches that commit:

```bash
git checkout HEAD~1 -- upstream.lock
```

To stop using a version, delete its entry from `upstream.lock` and its
`external/elastic/detection-rules-<version>` directory.

Profile overrides keep applying by `rule_id`. Run `sync.py push --dry-run` to
see which rules the update changes in Kibana before pushing it.

### Migrating from the submodule

Earlier versions kept Elastic's detection-rules as a Git submodule. After
pulling the change that replaced it, update each config once:

1. Delete `upstream.elastic.submodule`; the scripts refuse the setting and name it.
2. Replace `external/elastic/detection-rules/rules` in `rule_dirs` with
   `"{elastic}/rules"`. The scripts refuse rule directories inside another
   version's checkout, or the old submodule path.
3. Delete the old submodule checkout and its history:
   `rm -rf external/elastic/detection-rules .git/modules/external/elastic/detection-rules`.

## Running the tests

`python -m unittest discover tests/core` needs no Elastic checkout or network.
The `tests/elastic` package bootstraps the pinned Elastic library and requires
its version-specific packages. Run it separately when those are available.

```bash
python -m unittest discover -s tests/core -t .
python -m unittest discover -s tests/elastic -t .
```

The tests that need Elastic's library or rules use the newest Elastic version
pinned in `upstream.lock`, so run them in a virtualenv with that version's
packages (`external/elastic/requirements-<version>.txt`).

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
