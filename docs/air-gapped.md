# Air-gapped machines

`prep.py` packs the tooling, the latest upstream rules and every Python
package the scripts need into one archive. Copy the archive to a machine
without internet access and install it there without a network.

- [Prepare the bundle](#prepare-the-bundle)
- [Install on the air-gapped machine](#install-on-the-air-gapped-machine)

## Prepare the bundle

On a machine with internet access, with the virtualenv active:

```bash
python prep.py
```

It runs four steps and stops at the first failure:

1. **Update:** runs `sync.py update` to refresh ET Open and the Elastic
   submodule. Pass `--config` to choose the config, or `--no-update` to
   package the rules already on disk.
2. **Vendor:** rebuilds `vendor/` from scratch. `vendor/wheels/` holds every
   package as a wheel and `vendor/requirements.txt` lists what to install from
   it. The KQL and Kibana libraries are built from the submodule; other
   packages are the newest versions `requirements.txt` allows.
3. **Test:** installs from `vendor/` into a temporary virtualenv without a
   package index, checks the dependencies and imports the scripts. This step is
   skipped when this machine's Python isn't one of the target versions.
4. **Archive:** writes `dist/detection-tooling-<date>-<time>.tar.gz`. Use
   `--output` to write it somewhere else, such as removable media.

### What the archive contains

Everything in the checkout, including the Elastic submodule's files, `rules/`,
`exceptions/`, `profiles/`, `config.yml`, `environments/` and `vendor/`, except:

| Left out | Why |
|---|---|
| `.env`, `.envrc` | Secrets. Create a `.env` on the air-gapped machine. |
| `.venv`, `venv` | A virtualenv only works with the Python installation it was created from. |
| `.git` | Git history. The air-gapped machine doesn't need it. |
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

## Install on the air-gapped machine

```bash
tar -xzf detection-tooling-<date>-<time>.tar.gz
cd detection-tooling
python3 -m venv .venv
.venv/bin/pip install --no-index --find-links vendor/wheels -r vendor/requirements.txt
```

`--no-index` makes pip install only from `vendor/wheels`, never from the
network. Then create `.env` with that environment's API key, and check that
the config points at the local Kibana. The interactive `sync.py push` review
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
