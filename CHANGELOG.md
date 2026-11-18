# Changelog

Changes follow [semantic versioning](https://semver.org/). The public Python
APIs listed in [docs/library.md](docs/library.md) and profile schema version 1
(`detection-rules-v1`) keep their compatibility within a major version.

## Unreleased

### Added

- `sync.py push --create-missing`, or `create_missing: true` in the config,
  creates every local rule that is missing from Kibana. New rules start
  disabled unless the profile enables them, whatever their rule file says.
  `--no-create-missing` turns the setting off for one run.

### Changed

- `build_profile.py` disables local rules that are absent from Kibana by
  default; `--keep-missing` restores the previous behavior.
  `build_profile_from_states` now defaults to `disable_missing=True`.

### Removed

- `build_profile.py --disable-missing`, as its behavior is now the default.
  Remove the option from scripts that pass it.

### Fixed

- `build_profile.py` no longer enables local rules that are missing from
  Kibana. Rule files rarely set `enabled`, so every rule Kibana didn't have
  installed, for example in an environment with outdated rules, counted as
  enabled, and the profile grouped them into broad categories that push then
  created and enabled. They are now disabled in the profile, so it enables only
  the rules Kibana runs.
- Reading Kibana rules with the read client sorts the pages by name. Unsorted,
  rules that ran between two page requests moved in the listing, so spaces
  with more than 1000 rules intermittently failed with "duplicate rule_id".

## 0.1.0 - 2026-11-15

### Added

- Installable Python package with a `detection-tooling` console command and
  compatible root script shims.
- Explicit `Workspace` paths for installed applications and separate core and
  Elastic-dependent test suites.
- A lightweight requests-based Kibana and Elasticsearch read client, Cloud ID
  decoding, configurable certificate trust and typed connection errors.
- Pure profile-building and telemetry APIs, structured results, optional
  progress callbacks and caller-controlled cache paths.
- Shared profile grouping options, disabled defaults for future rules, bounded
  searches, traced profile application, canonical hashes and diagnostics.
- Python 3.12 core CI, optional scheduled/manual tests with the pinned Elastic
  library, and tag-triggered wheel/source builds with GitHub Release assets.

### Changed

- Kibana read workflows can run without loading Elastic's detection-rules
  library; push, pull and exception writes retain that library.
- Runtime data belongs to the selected workspace rather than `site-packages`.

### Removed

- Suricata and Emerging Threats Open downloading, configuration, publication
  targets and bundle inclusion. This repository now focuses on Kibana rules.
