# Changelog

Changes follow [semantic versioning](https://semver.org/). The public Python
APIs listed in [docs/library.md](docs/library.md) and profile schema version 1
(`detection-rules-v1`) keep their compatibility within a major version.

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
