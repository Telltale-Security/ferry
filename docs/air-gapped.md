# Air-gapped machines

`prep.py` packs the tooling, the latest upstream rules and every Python
package the scripts need into one archive. Copy the archive to a machine
without internet access and install it there without a network.

A bundle carries one Elastic version: the one in the config you make it with.
Elastic versions need different Python packages, so make one bundle per
version, for example `python prep.py --config environments/acme.yml` for an
environment on 9.2 and `python prep.py --config environments/lab.yml` for one
on 9.5.

- [Prepare the bundle](#prepare-the-bundle)
- [Suricata rules in the bundle](#suricata-rules-in-the-bundle)
- [Install on the air-gapped machine](#install-on-the-air-gapped-machine)

## Prepare the bundle

On a machine with internet access, with the virtualenv active:

```bash
python prep.py
```

It runs these steps and stops at the first failure:

1. **Update:** runs `sync.py update all` to download the Suricata ET Open rules
   (unless `upstream.suricata.enabled` is `false`) and fetch the newest Elastic
   rules for the config's version. This moves that version's pin in
   `upstream.lock`; commit it afterwards to record what the bundle contains. Name a target to refresh only one of them, as in
   `python prep.py suricata` or `python prep.py elastic`; the default is `all`.
   Pass `--config` to choose the config, or `--no-update` to package the rules
   already on disk (it can't be combined with a target).
2. **Check:** makes sure the version's checkout is the commit `upstream.lock`
   pins, fetching it if needed. The air-gapped copy has no Git metadata, so this
   is the last point where the pin can be checked.
3. **Vendor:** rebuilds `vendor/` from scratch. `vendor/wheels/` holds every
   package as a wheel and `vendor/requirements.txt` lists what to install from
   it: `requirements.txt` plus the packages the bundled Elastic version declares
   in its `pyproject.toml` files. Elastic's library and its KQL and Kibana
   packages aren't wheels: the scripts load them from the bundled checkout.
4. **Test:** installs from `vendor/` into a temporary virtualenv without a
   package index, checks the dependencies and imports the scripts. This step is
   skipped when this machine's Python isn't one of the target versions.
5. **Archive:** writes `dist/detection-tooling-<date>-<time>.tar.gz`. Use
   `--output` to write it somewhere else, such as removable media.

### What the archive contains

Everything in the checkout, including `upstream.lock`, the bundled version's
Elastic checkout, `rules/`, `exceptions/`, `profiles/`, `config.yml`,
`environments/` and `vendor/`, except:

| Left out | Why |
|---|---|
| `.env`, `.envrc` | Secrets, including the Kibana API key and any `GIT_PAT`. Create a `.env` on the air-gapped machine. |
| `.venv`, `venv` | A virtualenv only works with the Python installation it was created from. |
| `.git` | Git history, including the Elastic checkout's. The air-gapped machine doesn't need it. |
| Other Elastic versions | Their checkouts need packages that aren't in `vendor/`; make a bundle with their config. |
| `.cache/`, `__pycache__/`, `*.egg-info` | Rebuilt as needed. |
| `changelogs/`, `reports/` | This machine's push logs and telemetry reports. |
| `dist/` | Earlier archives. |

### Target machine

By default the wheels cover CPython 3.12, 3.13 and 3.14 on x86_64 Linux with
glibc 2.17 or later, which includes practically every current distribution.
Check the air-gapped machine with `python3 --version` and `uname -m`. For
another target, repeat `--python-version` and `--platform`:

```bash
python prep.py --python-version 3.12 --platform manylinux2014_aarch64 --platform manylinux_2_17_aarch64
```

## Suricata rules in the bundle

The ET Open download directory (`upstream.suricata.directory`, by default
`rules/suricata/et-open`) is part of the archive, so the Suricata rules travel
with the tooling. The config used for the update step (`--config`, else
`config.yml`) decides which feed is downloaded, so set `upstream.suricata.url` to
the feed that matches the Suricata version on your sensors; see
[Choosing the Suricata feed](upstream-updates.md#choosing-the-suricata-feed).

- **Freshness:** the rules are as current as the `prep.py` run. With
  `--no-update` the bundle holds whatever is already on disk. Update prints the
  archive's SHA-256, which identifies the snapshot.
- **Disabled Suricata:** `upstream.suricata.enabled: false` skips the download
  but doesn't delete an existing snapshot, and the archive still includes it.
  Remove the directory first if the bundle shouldn't carry Suricata rules.
- **Updating and publishing:** the archive has no `.git`, and `sync.py update`,
  `sync.py publish` and `sync.py push suricata` need the Git checkout, so run them on the machine where
  you ran `prep.py`. On the air-gapped machine the rules are plain files in the
  download directory.

## Install on the air-gapped machine

```bash
tar -xzf detection-tooling-<date>-<time>.tar.gz
cd detection-tooling
python3 -m venv .venv
.venv/bin/pip install --no-index --find-links vendor/wheels -r vendor/requirements.txt
```

`--no-index` makes pip install only from `vendor/wheels`, never from the
network. Then create `.env` with that environment's API key, and check that
the config points at the local Kibana. The interactive `sync.py push elastic` review
also needs `less`.

If `python3 -m venv` reports that `ensurepip` is not available (Debian and
Ubuntu ship it separately in `python3-venv`), create the virtualenv without pip
and run pip from the bundled wheel:

```bash
python3 -m venv --without-pip .venv
pip_wheel=$(echo vendor/wheels/pip-*.whl)
.venv/bin/python "$pip_wheel/pip" install --no-index --find-links vendor/wheels pip -r vendor/requirements.txt
```

To update, rerun `prep.py`, extract the new archive into a new directory and
move `.env`, plus any files written on the air-gapped machine that you want to
keep, across from the old one.
