import contextlib
import io
import shutil
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import patch

import prep
from detection_tooling import ToolError


def write(path: Path, text: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


class BuildVendorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_bundles_the_tooling_requirements_and_those_of_the_elastic_version(self):
        write(self.root / "requirements.txt", "# tooling\nPyYAML\n")
        checkout = self.root / "external/elastic/detection-rules-9.5"
        write(checkout / "pyproject.toml", '[project]\ndependencies = ["eql==1.0.1", '
              '"detection-rules-kql @ git+https://example.test/dr.git#subdirectory=lib/kql"]\n')
        write(checkout / "lib/kql/pyproject.toml", '[project]\ndependencies = ["lark>=1.3.1"]\n')
        write(checkout / "lib/kibana/pyproject.toml", '[project]\ndependencies = []\n')
        with patch.object(prep, "TOOL_ROOT", self.root):
            lines = prep.bundle_requirements(checkout)
        self.assertEqual([line for line in lines if line and not line.startswith("#")],
                         ["PyYAML", "eql==1.0.1", "lark>=1.3.1"])

    def test_vendor_is_rebuilt_from_scratch_with_the_given_requirements(self):
        vendor = self.root / "vendor"
        with (
            patch.object(prep, "VENDOR", vendor), patch.object(prep, "WHEELS", vendor / "wheels"),
            patch.object(prep, "REQUIREMENTS", vendor / "requirements.txt"), patch.object(prep, "pip") as pip,
        ):
            write(vendor / "wheels" / "stale-1-py3-none-any.whl")
            prep.build_vendor(["3.12"], ["manylinux2014_x86_64"], ["# comment", "eql==1.0.1", "PyYAML"])
        self.assertEqual((vendor / "requirements.txt").read_text(), "# comment\neql==1.0.1\nPyYAML\n")
        self.assertEqual(list((vendor / "wheels").iterdir()), [])
        self.assertEqual([call.args[0] for call in pip.call_args_list],
                         ["Collecting pure-Python packages", "Downloading packages for Python 3.12"])


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "checkout"
        for name in (
            "sync.py", "detection_tooling/__init__.py", "config.yml", ".env", ".env.example", ".envrc", ".git/HEAD", ".venv/bin/python",
            ".cache/rules/a.json", "changelogs/push.log", "reports/telemetry/a.txt", "dist/old.tar.gz",
            "__pycache__/sync.cpython-314.pyc", "rules/suricata/et-open/a.rules", "exceptions/host/a.yml",
            "vendor/requirements.txt", "vendor/wheels/a-1-py3-none-any.whl",
            "upstream.lock", "external/elastic/detection-rules-9.5/.git/HEAD",
            "external/elastic/detection-rules-9.5/rules/a.toml",
            "external/elastic/detection-rules-9.5/lib/kql/detection_rules_kql.egg-info/PKG-INFO",
            "external/elastic/detection-rules-9.5/.github/workflows/ci.yml",
            # Other versions, the old submodule path, generated requirements and staging stay behind.
            "external/elastic/detection-rules-9.2/rules/b.toml", "external/elastic/detection-rules/rules/c.toml",
            "external/elastic/requirements-9.5.txt", "external/elastic/.detection-rules-9.5-x/checkout/d.toml",
        ):
            write(self.root / name)
        patcher = patch.object(prep, "TOOL_ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def archived(self, output: Path) -> set[str]:
        with contextlib.redirect_stdout(io.StringIO()):
            archive = prep.write_archive(output, self.root / "external/elastic/detection-rules-9.5")
        with tarfile.open(archive) as tar:
            return {str(PurePosixPath(name).relative_to("detection-tooling")) for name in tar.getnames()
                    if name != "detection-tooling"}

    def test_keeps_the_project_and_leaves_out_local_state(self):
        files = {name for name in self.archived(self.root / "dist") if (self.root / name).is_file()}

        self.assertEqual(files, {
            "sync.py", "detection_tooling/__init__.py", "config.yml", ".env.example", "exceptions/host/a.yml",
            "vendor/requirements.txt", "vendor/wheels/a-1-py3-none-any.whl", "upstream.lock",
            "external/elastic/detection-rules-9.5/rules/a.toml",
            "external/elastic/detection-rules-9.5/.github/workflows/ci.yml",
        })

    def test_data_only_workspace_bundles_the_installed_application_and_shims(self):
        shutil.rmtree(self.root / "detection_tooling")
        names = self.archived(self.root / "dist")
        self.assertIn("detection_tooling/commands/sync.py", names)
        self.assertIn("detection_tooling/py.typed", names)
        self.assertIn("validate.py", names)
        self.assertIn("prep.py", names)
        self.assertIn("requirements.txt", names)
        self.assertNotIn(".env", names)
        self.assertNotIn("rules/suricata/et-open/a.rules", names)

    def test_archive_written_inside_the_project_is_not_added_to_itself(self):
        names = self.archived(self.root)
        self.assertFalse(any(name.endswith(".tar.gz") for name in names))


class MainTests(unittest.TestCase):
    def run_main(self, *argv: str) -> list[tuple]:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        archive = Path(temporary.name) / "bundle.tar.gz"
        archive.write_bytes(b"x")
        with (
            patch.object(prep, "call") as call,
            patch.object(prep, "load_config") as load_config,
            patch.object(prep, "ensure_checkout") as ensure_checkout,
            patch.object(prep, "bundle_requirements", return_value=["PyYAML"]) as bundle_requirements,
            patch.object(prep, "build_vendor") as build_vendor,
            patch.object(prep, "verify_install") as verify_install,
            patch.object(prep, "write_archive", return_value=archive) as write_archive,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(prep.main(list(argv)), 0)
        # The config's Elastic version is bundled at its pinned commit, with or without an update.
        ensure_checkout.assert_called_once_with(load_config.return_value.upstream)
        checkout = ensure_checkout.return_value
        bundle_requirements.assert_called_once_with(checkout)
        self.assertEqual(build_vendor.call_args.args[2], ["PyYAML"])
        self.assertEqual(verify_install.call_args.args[1], checkout)
        self.assertEqual(write_archive.call_args.args[1], checkout)
        self.config_argument = load_config.call_args.args[0]
        return [c.args for c in call.call_args_list]

    def test_update_runs_first_with_the_config(self):
        calls = self.run_main("--config", "environments/acme.yml")
        self.assertEqual(calls, [(
            "Fetching upstream rules with sync.py update", sys.executable, "-m", "detection_tooling",
            "--workspace", prep.TOOL_ROOT, "sync", "update",
            "--config", "environments/acme.yml",
        )])

    def test_updates_elastic_with_or_without_the_compatibility_target(self):
        self.assertEqual(self.run_main()[0][7:], ("update",))
        self.assertEqual(self.run_main("elastic", "--config", "acme.yml")[0][7:],
                         ("update", "--config", "acme.yml"))

    def test_no_update_skips_it(self):
        self.assertEqual(self.run_main("--no-update"), [])
        self.run_main("--no-update", "--config", "environments/acme.yml")
        self.assertEqual(self.config_argument, "environments/acme.yml")

    def test_a_version_without_a_pinned_checkout_stops_before_vendoring(self):
        with (
            patch.object(prep, "load_config"),
            patch.object(prep, "ensure_checkout", side_effect=ToolError("pins no Elastic 9.5 rules yet")),
            patch.object(prep, "build_vendor") as build_vendor,
            patch.object(prep, "write_archive") as write_archive,
            self.assertRaisesRegex(ToolError, "pins no Elastic 9.5"),
        ):
            prep.main(["--no-update"])
        build_vendor.assert_not_called()
        write_archive.assert_not_called()

    def test_a_target_conflicts_with_no_update(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            prep.parse_args(["elastic", "--no-update"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            prep.parse_args(["suricata"])

    def test_rejects_malformed_python_versions(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            prep.parse_args(["--python-version", "312"])


if __name__ == "__main__":
    unittest.main()
