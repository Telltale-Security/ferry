# Air-gapped machines

`airgap.py` handles both sides of an offline installation: `prep` packs the
tooling, the latest Elastic rules and every Python package the scripts need
into one archive; `setup` installs the extracted bundle without a network.

A bundle carries one Elastic version: the one in the config you make it with.
Elastic versions need different Python packages, so make one bundle per
version, for example `python airgap.py prep --config environments/acme.yml` for an
environment on 9.2 and `python airgap.py prep --config environments/lab.yml` for one
on 9.5.

Prep records the selected Elastic branch and commit in `airgap.json` inside the
archive. A config without `upstream.elastic.version` uses that bundled version,
including when you replace `config.yml` with `config.example.yml`. An explicit
version in a config still takes precedence. Keep `airgap.json` with the bundle;
replacing a config does not require changing `upstream.lock`.

- [Prepare the bundle](#prepare-the-bundle)
- [Install on the air-gapped machine](#install-on-the-air-gapped-machine)
- [Repair an older bundle selecting main](#repair-an-older-bundle-selecting-main)

## Prepare the bundle

On a machine with internet access, with the virtualenv active:

```bash
python airgap.py prep
```

It runs these steps and stops at the first failure:

1. **Update:** runs `sync.py update` to fetch the newest Elastic rules for the
   config's version. This moves that version's pin in `upstream.lock`; commit it
   afterwards to record what the bundle contains. Pass `--config` to choose the
   config, or `--no-update` to package the pinned rules already on disk.
2. **Check:** makes sure the version's checkout is the commit `upstream.lock`
   pins, fetching it if needed. The air-gapped copy has no Git metadata, so this
   is the last point where the pin can be checked.
3. **Vendor:** rebuilds `vendor/` from scratch. `vendor/wheels/` holds every
   package as a wheel and `vendor/requirements.txt` lists what to install from
   it: `requirements.txt` plus the packages the bundled Elastic version declares
   in its `pyproject.toml` files. Elastic's library and its KQL and Kibana
   packages aren't wheels: the scripts load them from the bundled checkout.
   Chromium is also downloaded into `vendor/browsers` for interactive login.
   Use `--no-browser` to omit it when the target already has Chromium/Chrome or
   only uses API-key access without an SSO proxy. Bundled Chromium must match
   the prep host's Linux architecture.
4. **Test:** runs the same setup procedure used on the target machine, installing
   from `vendor/` into a temporary virtualenv, checking the dependencies and
   importing the scripts. This step is
   skipped when this machine's Python isn't one of the target versions.
5. **Archive:** writes `dist/detection-tooling-<date>-<time>.tar.gz`. Use
   `--output` to write it somewhere else, such as removable media.

### What the archive contains

Everything in the checkout, including `upstream.lock`, the bundled version's
Elastic checkout, `airgap.json`, `rules/`, `exceptions/`, `profiles/`, `fleet-profiles/`, `config.yml`,
`environments/` and `vendor/`, except:

| Left out | Why |
|---|---|
| `.env`, `.envrc` | Secrets, including the Kibana API key and any `GIT_PAT`. Create a `.env` on the air-gapped machine. |
| `.venv`, `venv` | A virtualenv only works with the Python installation it was created from. |
| `.git` | Git history, including the Elastic checkout's. The air-gapped machine doesn't need it. |
| `rules/suricata/` | Obsolete network rule downloads from earlier versions of the tooling. |
| Other Elastic versions | Their checkouts need packages that aren't in `vendor/`; make a bundle with their config. |
| `.cache/`, `__pycache__/`, `*.egg-info` | Rebuilt as needed. |
| `changelogs/`, `reports/` | This machine's push logs and telemetry reports. |
| `dist/` | Earlier archives. |

[Fleet sync](fleet.md) profiles and their local sync baselines are included,
and so is `state/`, the exception sync state of each Kibana space. Fleet
integration packages are separate Elastic assets and not part of the Python
wheel bundle: push installs missing ones from the stack's package registry,
so point Kibana at a local registry or install the required versions on the
destination stack before pushing policies.

Browser login sessions and browser profiles are kept under `.cache/browser-auth/`
and are excluded from the archive. Each user signs in on the target machine.
The target needs a graphical desktop and the OS libraries required by Chromium;
Python wheels do not contain those system libraries. A configured or installed
Chromium/Chrome can be used instead of the bundled browser.

### Target machine

By default the wheels cover CPython 3.12, 3.13 and 3.14 on x86_64 Linux with
glibc 2.17 or later, which includes practically every current distribution.
Check the air-gapped machine with `python3 --version` and `uname -m`. For
another target, repeat `--python-version` and `--platform`:

```bash
python airgap.py prep --no-browser --python-version 3.12 --platform manylinux2014_aarch64 --platform manylinux_2_17_aarch64
```

Updating and publishing need the Git checkout, so run `sync.py update` and
`sync.py publish` on the machine where you ran `airgap.py prep`.

## Install on the air-gapped machine

```bash
tar -xzf detection-tooling-<date>-<time>.tar.gz
cd detection-tooling
python3 airgap.py setup
source .venv/bin/activate
```

Setup starts using only Python's standard library, so pip, PyYAML and the
other project packages need not be installed first. It creates `.venv` with
`--without-pip`, avoiding the `ensurepip` dependency shipped separately in
Debian/Ubuntu's `python3-venv` package. Python's `venv` module itself must be
present.

If `.venv` already exists, setup reuses it, including a partially created
environment from a failed attempt. It checks pip inside that environment:
when available, it uses it; otherwise, it runs pip directly from a compatible
bundled wheel. It installs pip and the project packages with `--no-index`
and `--only-binary=:all:` from `vendor/wheels`, then checks the installed
dependencies. Pip's user settings and environment variables are ignored.
Running setup again is supported; it does not replace `.env` or your configs.

Check that the config points at the local Kibana. Leave the API key empty to
sign in interactively, or set it in `.env` for API access. A proxy login
redirect activates browser login even with a key configured. See
[Authentication](authentication.md). The interactive `sync.py push` review also needs
`less`. Use `--workspace PATH` to set up a bundle outside the default workspace.

To update, rerun `airgap.py prep`, extract the new archive into a new directory and
move `.env`, plus any files written on the air-gapped machine that you want to
keep, across from the old one.

## Repair an older bundle selecting main

If a command on the air-gapped machine reports `upstream.lock pins no Elastic
main rules yet` and then fails to fetch them, the effective config has no
Elastic version and the older bundle has no manifest.
Check the checkout that was actually packed:

```bash
ls -d external/elastic/detection-rules-*
```

Set `upstream.elastic.version` in the config used by the command to that
checkout's version. For `detection-rules-9.2`, merge this into its existing
`upstream` section:

```yaml
upstream:
  elastic:
    version: "9.2"
```

Then run `python sync.py pull --config config.yml`, or select your environment's
config instead. The existing pin and bundled checkout are sufficient; an
upstream update needs Internet access and is unnecessary for this repair.
