# Installation

The [quickstart](../README.md#quickstart) covers the basic steps. This page
has the details.

- [Requirements](#requirements)
- [Install](#install)
- [Repository structure](#repository-structure)
- [Updating the Elastic dependency](#updating-the-elastic-dependency)
- [Running the tests](#running-the-tests)
- [Migrating from `main.py`](#migrating-from-mainpy)

## Requirements

- **Python 3.12.** The pinned Elastic toolchain only supports and builds with
  Python 3.12.
- **A Kibana API key** with Elastic Security rule privileges. Building a
  profile and `sync.py push elastic --dry-run` only need permission to read rules.
  The same key is used for Elasticsearch, where telemetry checks need read
  access to the rules' indices.
- **`less`**, for the interactive push review and telemetry report.
- **Internet access for `sync.py update`**, and the first time a command needs
  an Elastic version's rules or a pin has moved: HTTPS to the ET Open host and
  Git access to the Elastic repository (GitHub, or your mirror in
  `upstream.elastic.repository`). See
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
commit [`upstream.lock`](../upstream.lock) pins for it. The commands that need
it (`sync.py pull`, `push elastic` and `publish`, `validate.py`,
`build_profile.py`) download it themselves when it is missing or at another
commit than the pin, for example after a `git pull` that moved the pin. The
checkouts are gitignored; only `upstream.lock` is part of this repository.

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
to `.env`. Set your rule directories, connection settings and API key as
described in [Configuration](../README.md#configuration).

## Repository structure

```text
detection-tooling/
├── build_profile.py          # capture Kibana's rule states as a profile
├── sync.py                   # pull | push | update | publish
├── validate.py               # validate.py rules | validate.py telemetry
├── prep.py                   # bundle for air-gapped machines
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

Published rule content lives in separate repositories. The upstream updater
downloads ET Open locally only when you run `sync.py update suricata` (or
`update all`) with Suricata enabled. The scripts create these local files and directories as you use them.
All are gitignored:

| Path | Contents |
|---|---|
| `config.yml`, `environments/` | Environment and upstream updater settings |
| `external/` | One Elastic detection-rules checkout per Elastic version, and the generated requirements files |
| `rules/` | Downloaded Suricata ET Open rules (`rules/suricata/et-open` by default; see [Upstream updates](upstream-updates.md#configure)) |
| `profiles/*` (except `example.yml`) | Your profiles |
| `.env` | API keys, an optional Git token for the rules repository (`GIT_PAT`) and connection fallbacks |
| `.cache/` | Parsed rules, telemetry mappings and publication checkouts; preserve any retained unpublished commits |
| `changelogs/` | One log per applied push |
| `reports/telemetry/` | One report per telemetry run |
| `exceptions/` | Exception lists pulled from Kibana, per host and space |
| `vendor/` | Python packages bundled by `prep.py`; see [Air-gapped machines](air-gapped.md) |
| `dist/` | Archives written by `prep.py` |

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

[`sync.py update elastic`](upstream-updates.md#choosing-a-target) moves the pin
of the config's version: it fetches the newest commit of that branch, replaces
the version's checkout and writes the commit to `upstream.lock`. Other versions'
pins stay as they are. `update all` also downloads ET Open when
`upstream.suricata.enabled` is true.

After an update, validate and record the new pin so other checkouts use it:

```bash
python sync.py update elastic --config environments/acme.yml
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

Profile overrides keep applying by `rule_id`. Run `sync.py push elastic --dry-run` to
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

```bash
python -m unittest discover -s tests -t .
```

The tests that need Elastic's library or rules use the newest Elastic version
pinned in `upstream.lock`, so run them in a virtualenv with that version's
packages (`external/elastic/requirements-<version>.txt`).

## Migrating from `main.py`

| Before | Now |
|---|---|
| `main.py build-profile --output X [--profile BASE]` | `build_profile.py --output X [--base BASE]` |
| `main.py pull` | `sync.py pull` |
| `main.py deploy [--overwrite]` | `sync.py push elastic` (interactive review), `sync.py push elastic --dry-run` (preview), `sync.py push elastic --force` (unattended) |
| `main.py test` | `validate.py rules` |
| `main.py telemetry` | `validate.py telemetry` (`--from-kibana` for Kibana's enabled rules) |

To migrate:
1. **Move the environment settings:** take `rule_dirs`, `pull_directory` and `telemetry` out of existing profiles and put them in a config file. Paths in the config are relative to the config file, not to the profile.
2. **Drop the removed options:** the connection flags (`--kibana-url`, `--api-key`, `--space`, `--elasticsearch-url`, `--cloud-id`, `--ignore-ssl-errors`) are gone. So are the `RULE_DIRS` and `PROFILE` environment variables. Use the config file and `.env` instead.
