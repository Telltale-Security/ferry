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
  profile and `sync.py push --dry-run` only need permission to read rules.
  The same key is used for Elasticsearch, where telemetry checks need read
  access to the rules' indices.
- **`less`**, for the interactive push review and telemetry report.

## Install

Clone with the Elastic submodule and install the dependencies:

```bash
git clone --recurse-submodules <repository-url> detection-tooling
cd detection-tooling
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

In an existing clone, synchronize the submodule URL and fetch the pinned revision:

```bash
git submodule sync --recursive
git submodule update --init --recursive
```

The requirements install the KQL and Kibana libraries from the pinned
submodule checkout, and the scripts load `detection_rules` straight from that
checkout. If an older standalone `detection-rules` distribution is installed
in the environment, remove it first (`python -m pip uninstall detection-rules`)
so its pinned EQL version doesn't conflict with the submodule's KQL parser.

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
└── external/elastic/
    └── detection-rules/      # official Elastic library submodule
```

Published rule content lives in separate repositories. The upstream updater
downloads ET Open locally only when you run `sync.py update` with Suricata
enabled. The scripts create these local files and directories as you use them.
All are gitignored:

| Path | Contents |
|---|---|
| `config.yml`, `environments/` | Environment and upstream updater settings |
| `rules/` | Downloaded Suricata rules |
| `profiles/*` (except `example.yml`) | Your profiles |
| `.env` | API keys and connection fallbacks |
| `.cache/` | Parsed rules, telemetry mappings and publication checkouts; preserve any retained unpublished commits |
| `changelogs/` | One log per applied push |
| `reports/telemetry/` | One report per telemetry run |
| `exceptions/` | Exception lists pulled from Kibana, per host and space |
| `vendor/` | Python packages bundled by `prep.py`; see [Air-gapped machines](air-gapped.md) |
| `dist/` | Archives written by `prep.py` |

## Updating the Elastic dependency

The submodule provides both Elastic's prebuilt rules and its Python library.
[`sync.py update`](upstream-updates.md) refreshes this submodule together
with ET Open when `upstream.suricata.enabled` is true. It leaves the advanced
gitlink uncommitted in this tooling checkout and can publish the rule content
to a separate rules repository.

To update and pin just the tooling dependency manually, follow the steps below.
Run these commands from the `detection-tooling` root. Update the submodule to
the latest upstream revision:

```bash
git submodule update --init --remote --checkout external/elastic/detection-rules
```

`--remote` fetches upstream updates. Without it, `git submodule update`
restores the revision already pinned by this repository. Refresh dependencies
and validate:

```bash
python -m pip install --upgrade -r requirements.txt
python -m pip check
python validate.py rules --rules-dir external/elastic/detection-rules/rules
```

If upstream changes its dependencies, update `requirements.txt` to match the
selected submodule revision. Then record the new revision so other checkouts
use it:

```bash
git add external/elastic/detection-rules
git commit -m "Update Elastic detection rules"
```

Profile overrides keep applying by `rule_id`. Run `sync.py push --dry-run` to
see which rules the update changes in Kibana before pushing it.

## Running the tests

```bash
python -m unittest discover -s tests -t .
```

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
