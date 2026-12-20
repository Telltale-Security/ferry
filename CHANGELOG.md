# Changelog

Changes follow [semantic versioning](https://semver.org/). The public Python
APIs listed in [docs/library.md](docs/library.md) and profile schema version 1
(`detection-rules-v1`) keep their compatibility within a major version.

## Unreleased

## 2.0.0 - 2026-12-20

### Changed

- The project is now called Ferry and is released under the MIT License. This
  breaks existing installs and imports:
  - the distribution is `ferry-rules` (was `detection-tooling`);
  - the Python package is `ferry_rules` (was `detection_tooling`), and the
    library logger is renamed to match;
  - the console command is `ferry` (was `detection-tooling`);
  - the workspace environment variable is `FERRY_HOME` (was
    `DETECTION_TOOLING_HOME`);
  - air-gapped bundles are named `ferry-<date>-<time>.tar.gz` and unpack into
    `ferry/`.

### Added

- The push review lists the integration policies Fleet has on the profile's
  agent policies that the Fleet profile doesn't list. Push never removes or
  detaches them, so those agent policies keep them next to the profile's
  integrations. The overview counts them, and they are listed even when
  nothing else changes.

### Fixed

- Pushing a Fleet profile to a stack other than the one it was built from
  took over a destination policy that had the same ID under another name,
  such as a policy from a `kibana.yml` both stacks share: push renamed it and
  added the profile's integrations next to its own. In another stack, a
  policy with the profile's ID now matches only under the same name (an
  integration policy also only for the same package). Push creates new
  policies there under an ID derived from the profile's, so later pushes find
  them again after a rename. See [Complementary push](docs/fleet.md#complementary-push).

## 1.0.0 - 2026-11-23

### Added

- Commands that need Elastic's rules pin a version that `upstream.lock` has no
  commit for, instead of stopping with advice to run `sync.py update`. They pin
  the checkout already on disk, keeping its rules without a download, or else
  fetch and pin the newest commit. The advice to commit the lock file is left
  out when the tooling repository gitignores it.

- `build_profile.py --merge` combines local detection rule profiles into one
  YAML file and prompts on conflicts, with enabled as the default for
  enablement conflicts. See [Merging profiles](docs/profiles.md#merging-profiles).
- `sync.py push --create-missing`, or `create_missing: true` in the config,
  creates every local rule that is missing from Kibana. New rules start
  disabled unless the profile enables them, whatever their rule file says.
  `--no-create-missing` turns the setting off for one run.
- The push review shows every Fleet policy setting push changes, with Fleet's
  value and the value push writes, and the overview counts Fleet changes.
  Settings that may hold credentials only say that they change.
- Push installs the integration packages its Fleet policies need when the
  destination doesn't have them, at the profile's versions. The review and
  the changelog list each install, and push makes them after confirmation,
  before writing any Fleet policy. It never upgrades or downgrades an
  installed package. `install_integrations: false` in the config, or
  `--no-install-integrations`, makes push stop instead, as before. When
  Kibana ends a long install request, push waits for Fleet to finish or roll
  back the install.
- Exception files can be pushed to several installations. Each Kibana space
  keeps its own sync state in `state/exceptions/<Kibana host>/<space>.yml`,
  so push creates the lists and items a new installation lacks, and pushing
  again, or to an installation that already has them, changes nothing.
  Several environments can share one `exceptions_directory`.
- `start_ml_jobs: true` in the config, or `sync.py push --start-ml-jobs`, makes
  push set up and start the anomaly detection jobs of enabled machine
  learning rules, from Kibana's ML modules or the integration packages that
  bring them, before it pushes the rules. The review and the changelog list
  every job first, and push never stops one. Off by default.
- `build_profile.py` keeps the settings analysts change on prebuilt rules in
  Kibana, such as a rule name override, as per-rule overrides in the profile,
  so push no longer reverts them. It uses the fields Kibana marks as
  customized (Kibana 9.1 and later). `sync.py pull` reports them, with the
  overrides that would keep them, but never changes the profile; it leaves
  out rules still at the revision push recorded.
- `build_profile.py --update` brings an existing rule profile up to date with
  what analysts changed in Kibana since the last push: enabled states, and
  the settings of prebuilt rules, as per-rule overrides. Profile changes not
  pushed yet are left alone, settings changed on both sides are asked, and
  defaults, match entries, the order of the rules and comments stay as they
  are, so it suits merged profiles. It lists the changes and asks before
  writing; `--yes` skips that. See
  [Updating a profile from Kibana](docs/profiles.md#updating-a-profile-from-kibana).
- `build_profile.py` without options asks what to do when the config's
  profiles already exist: update the rule profile (`--update`, the default
  once a push has recorded the space) or rebuild it (`--base`), and refresh
  the Fleet profile (`--fleet-base`) or leave it. Without a terminal it stops
  as before, naming the options.
- Push records every rule's enabled state after the push, and a fingerprint
  of each rule's content next to its revision, in
  `state/rules/<Kibana host>/<space>.yml`. To record them as they are, push
  reads Kibana once more after enabling rules or attaching exception lists.
- `recreate_exceptions: true` in the config, or `--recreate-exceptions`, lets
  push recreate exception lists and items deleted in Kibana since the last
  sync. The review and the changelog mark them as recreated.

### Changed

- The scripts recognize their own checkout or bundle as the workspace by
  `sync.py` next to the package rather than by `upstream.lock`, so a checkout
  without a lock file still finds its `config.yml` when run from another
  directory.
- Fleet profiles are built by `build_profile.py` instead of `sync.py pull`:
  `--fleet-output` builds one and `--fleet-base` refreshes one, keeping local
  edits. A profile records the Kibana and space it came from, and a refresh
  from another environment is refused. Refreshing matches policies the way
  push does and drops policies Fleet no longer has unless they were edited.
- `build_profile.py` writes to the config's `profile` and, with
  `sync_fleet: true`, its Fleet profile path when no output is given. Existing
  files are only replaced with `--overwrite`.
- `build_profile.py` disables local rules that are absent from Kibana by
  default; `--keep-missing` restores the previous behavior.
  `build_profile_from_states` now defaults to `disable_missing=True`.
- When integrations push can't use are installed in the destination, or
  missing with installs turned off, push lists all of them in one error, along
  with the version that is installed, if any.
- Exception files no longer hold Kibana's timestamps and authors, and their
  comments keep only the text. Files written by earlier versions keep
  working: their timestamps count as the sync state of the space whose
  default directory holds them, or where they match what Kibana has, and the
  next pull or push that writes a file moves them into the sync state. Items
  keep their order in a file; new items from Kibana follow in the order
  Kibana created them.
- `config.example.yml` lists every setting uncommented, at its default, with
  `null` where the environment or a computed path fills it in.
  `pull_exceptions: null` and `push_exceptions: null` now follow
  `sync_exceptions`, like leaving them out.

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
- Pulling a new environment into an existing Fleet profile kept the old
  environment's policies, so push stopped with "multiple local Fleet policies
  resolve to the same destination policy". That error now names both entries
  and the policy they match.
- The Fleet part of the push review came after the full lists of rules push
  leaves alone, and repeated its heading; it now follows the other changes.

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
