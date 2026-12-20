# Releases and compatibility

The package version lives in `ferry_rules.__version__`; `pyproject.toml`
reads that value when building the wheel and source distribution. Release tags
have the form `vMAJOR.MINOR.PATCH`, such as `v0.1.0`.

Artifacts are published only when the tagged release workflow succeeds.
A version in the source tree alone does not establish a published release.

## Compatibility contract

The public API is the surface listed in [Library API](library.md). Profile
schema version 1 (`detection-rules-v1`) and those APIs retain compatibility
within a major version, including the initial `0.x` series:

- **Patch:** fixes that preserve the public API and profile semantics.
- **Minor:** additive APIs and optional settings with compatible defaults.
- **Major:** incompatible API or profile-format/semantics changes.

Internal helpers and undocumented modules do not carry this contract. Changes
are recorded in [CHANGELOG.md](../CHANGELOG.md). Existing root CLI scripts
remain supported alongside the console command.

## Validation workflows

`.github/workflows/core.yml` installs the package with its CLI extra and runs
`tests/core` on Python 3.12 for pushes, pull requests and manual runs. It needs
no Elastic checkout, Kibana instance or credentials.

`.github/workflows/elastic.yml` runs on a weekly schedule and on manual request.
It fetches exactly the commit selected from `upstream.lock` by the Elastic test
bootstrap, installs that checkout's declared Python packages, and runs
`tests/elastic`. It never moves a pin. These tests need Git/network access to
the configured upstream source, but do not access a live Kibana cluster.

`.github/workflows/release.yml` runs only when a `v*` tag is pushed. Its
`build` job, which has a read-only token, checks that the tag equals `v` plus
`__version__`, runs the core tests, builds an sdist and a wheel, and tests
importing the installed wheel outside the checkout. A separate `publish` job
then attaches both distributions to a GitHub Release. Only `publish` can write
to the repository, and it runs no project code or third-party Python packages:
it downloads the built distributions and calls `gh`. The tag must already
exist remotely; the release step uses `gh release create --verify-tag` and
never creates a tag. Tags containing a prerelease suffix create prereleases.

The workflows use the official [checkout](https://github.com/actions/checkout),
[setup-python](https://github.com/actions/setup-python),
[upload-artifact](https://github.com/actions/upload-artifact) and
[download-artifact](https://github.com/actions/download-artifact) actions,
pinned to full commit SHAs with the version in a comment. To update one, look
up the new release's commit and replace both. Release creation follows the
[GitHub CLI documentation](https://cli.github.com/manual/gh_release_create).

## Preparing a release

1. Merge and validate the changes intended for the release. For the first
   release, complete the packaging, client and library API work before tagging.
2. Set `__version__` to the release version. Move the relevant changelog entries
   into a dated version section and leave a fresh `Unreleased` section.
3. Run the core suite, relevant Elastic tests and a local package build:

   ```bash
   python -m pip install -e '.[cli]' build
   python -m unittest discover -s tests/core -t .
   python -m unittest discover -s tests/elastic -t .
   python -m build
   ```

4. Review and commit the version, changelog and changes together. Once the
   intended commit is on the release branch and CI is green, explicitly create
   and push its annotated version tag through your normal release process.
5. Check that the tag workflow succeeded and that both distributions are
   attached to the matching GitHub Release before pinning it downstream.

A failed workflow can be rerun. If it already created a release, inspect that
release and its assets before rerunning the publication step; existing assets
are not overwritten automatically.

## Installing a pinned version

Install from Git at a published tag:

```bash
python -m pip install 'ferry-rules @ git+https://github.com/Telltale-Security/ferry.git@v2.0.0'
```

For CLI use, request the extra:

```bash
python -m pip install 'ferry-rules[cli] @ git+https://github.com/Telltale-Security/ferry.git@v2.0.0'
```

Or download the wheel attached to a published release and install it locally:

```bash
python -m pip install ./ferry_rules-2.0.0-py3-none-any.whl
```

The tag and filenames above identify version `2.0.0`, the first release under
the name Ferry; use them only after
that release has been published successfully. A wheel contains the library and
commands, not the per-version Elastic checkout or workspace settings.

For an air-gapped application build, vendor the release wheel and every
transitive dependency wheel on a connected machine, then install using
`--no-index --find-links <wheel-directory>`. For the standalone tooling and
Elastic rule snapshot, use the existing [air-gapped bundle](air-gapped.md).
