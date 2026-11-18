import contextlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import patch

import airgap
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
        with patch.object(airgap, "TOOL_ROOT", self.root):
            lines = airgap.bundle_requirements(checkout)
        self.assertEqual([line for line in lines if line and not line.startswith("#")],
                         ["PyYAML", "eql==1.0.1", "lark>=1.3.1"])

    def test_vendor_is_rebuilt_from_scratch_with_the_given_requirements(self):
        vendor = self.root / "vendor"
        with (
            patch.object(airgap, "VENDOR", vendor), patch.object(airgap, "WHEELS", vendor / "wheels"),
            patch.object(airgap, "REQUIREMENTS", vendor / "requirements.txt"), patch.object(airgap, "pip") as pip,
        ):
            write(vendor / "wheels" / "stale-1-py3-none-any.whl")
            airgap.build_vendor(["3.12"], ["manylinux2014_x86_64"], ["# comment", "eql==1.0.1", "PyYAML"])
        self.assertEqual((vendor / "requirements.txt").read_text(), "# comment\neql==1.0.1\nPyYAML\n")
        self.assertEqual(list((vendor / "wheels").iterdir()), [])
        self.assertEqual([call.args[0] for call in pip.call_args_list],
                         ["Collecting pure-Python packages", "Downloading packages for Python 3.12"])

    def test_browser_packaging_uses_the_collected_host_wheels(self):
        vendor = self.root / "vendor"
        with patch.object(airgap, "VENDOR", vendor), patch.object(airgap, "WHEELS", vendor / "wheels"), \
                patch.object(airgap, "REQUIREMENTS", vendor / "requirements.txt"), patch.object(airgap, "pip"), \
                patch.object(airgap, "bundle_browser") as browser:
            airgap.build_vendor(["3.12"], ["manylinux2014_x86_64"], ["playwright"], include_browser=True)
        browser.assert_called_once()
        self.assertEqual(browser.call_args.args[0].name, "host")

    def test_browser_download_isolated_in_vendor_without_stale_host_links(self):
        vendor = self.root / "vendor"
        write(vendor / "browsers/.links/host", "temporary installation")
        with patch.object(airgap, "VENDOR", vendor), patch.object(airgap, "call") as call, patch.object(airgap, "pip") as pip:
            airgap.bundle_browser(self.root / "host-wheels")
        self.assertIn("--no-index", pip.call_args.args)
        self.assertIn(self.root / "host-wheels", pip.call_args.args)
        self.assertEqual(call.call_args.kwargs["env"]["PLAYWRIGHT_BROWSERS_PATH"], str(vendor / "browsers"))
        self.assertFalse((vendor / "browsers/.links").exists())


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "checkout"
        for name in (
            "sync.py", "airgap.py", "detection_tooling/__init__.py", "config.yml", ".env", ".env.example", ".envrc", ".git/HEAD", ".venv/bin/python",
            ".cache/rules/a.json", "changelogs/push.log", "reports/telemetry/a.txt", "dist/old.tar.gz",
            "__pycache__/sync.cpython-314.pyc", "rules/suricata/et-open/a.rules", "exceptions/host/a.yml",
            "vendor/requirements.txt", "vendor/wheels/a-1-py3-none-any.whl",
            "vendor/browsers/chromium-123/chrome-linux64/chrome",
            ".cache/browser-auth/site/cookies.json", ".cache/browser-auth/site/profile/Default/Cookies",
            # Retired scripts left in an older workspace must not enter the new bundle.
            "prep.py", "detection_tooling/commands/prep.py",
            "upstream.lock", "external/elastic/detection-rules-9.5/.git/HEAD",
            "external/elastic/detection-rules-9.5/rules/a.toml",
            "external/elastic/detection-rules-9.5/lib/kql/detection_rules_kql.egg-info/PKG-INFO",
            "external/elastic/detection-rules-9.5/.github/workflows/ci.yml",
            # Other versions, the old submodule path, generated requirements and staging stay behind.
            "external/elastic/detection-rules-9.2/rules/b.toml", "external/elastic/detection-rules/rules/c.toml",
            "external/elastic/requirements-9.5.txt", "external/elastic/.detection-rules-9.5-x/checkout/d.toml",
        ):
            write(self.root / name)
        write(self.root / "upstream.lock", json.dumps({"elastic": {"9.5": "a" * 40}}))
        patcher = patch.object(airgap, "TOOL_ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def archived(self, output: Path) -> set[str]:
        with contextlib.redirect_stdout(io.StringIO()):
            archive = airgap.write_archive(output, self.root / "external/elastic/detection-rules-9.5")
        with tarfile.open(archive) as tar:
            return {str(PurePosixPath(name).relative_to("detection-tooling")) for name in tar.getnames()
                    if name != "detection-tooling"}

    def test_keeps_the_project_and_leaves_out_local_state(self):
        files = {name for name in self.archived(self.root / "dist") if (self.root / name).is_file()}

        self.assertEqual(files, {
            "sync.py", "airgap.py", "detection_tooling/__init__.py", "config.yml", ".env.example", "exceptions/host/a.yml",
            "vendor/requirements.txt", "vendor/wheels/a-1-py3-none-any.whl", "upstream.lock",
            "vendor/browsers/chromium-123/chrome-linux64/chrome",
            "external/elastic/detection-rules-9.5/rules/a.toml",
            "external/elastic/detection-rules-9.5/.github/workflows/ci.yml",
        })

    def test_data_only_workspace_bundles_the_installed_application_and_shims(self):
        shutil.rmtree(self.root / "detection_tooling")
        (self.root / "airgap.py").unlink()
        names = self.archived(self.root / "dist")
        self.assertIn("detection_tooling/commands/sync.py", names)
        self.assertIn("detection_tooling/browser_auth.py", names)
        self.assertIn("detection_tooling/py.typed", names)
        self.assertIn("validate.py", names)
        self.assertNotIn("prep.py", names)
        self.assertNotIn("detection_tooling/commands/prep.py", names)
        self.assertIn("airgap.py", names)
        self.assertIn("requirements.txt", names)
        self.assertNotIn(".env", names)
        self.assertNotIn("rules/suricata/et-open/a.rules", names)

    def test_generated_airgap_script_starts_without_dependencies_in_an_extracted_bundle(self):
        shutil.rmtree(self.root / "detection_tooling")
        (self.root / "airgap.py").unlink()
        with contextlib.redirect_stdout(io.StringIO()):
            archive = airgap.write_archive(self.root / "dist", self.root / "external/elastic/detection-rules-9.5")
        destination = self.root.parent / "extracted"
        with tarfile.open(archive) as tar:
            tar.extractall(destination, filter="data")
        result = subprocess.run([sys.executable, "-S", str(destination / "detection-tooling/airgap.py"),
                                 "setup", "--help"], capture_output=True, text=True, cwd=self.root.parent)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--workspace", result.stdout)

    def test_archive_written_inside_the_project_is_not_added_to_itself(self):
        names = self.archived(self.root)
        self.assertFalse(any(name.endswith(".tar.gz") for name in names))

    def test_manifest_records_only_the_packed_version_without_editing_the_source(self):
        old = json.dumps({"schema_version": 1, "elastic": {"branch": "9.2", "commit": "b" * 40}})
        write(self.root / "airgap.json", old)
        original_config = (self.root / "config.yml").read_bytes()
        with contextlib.redirect_stdout(io.StringIO()):
            archive = airgap.write_archive(self.root / "dist", self.root / "external/elastic/detection-rules-9.5")
        with tarfile.open(archive) as tar:
            name = "detection-tooling/airgap.json"
            self.assertEqual(tar.getnames().count(name), 1)
            manifest = json.load(tar.extractfile(name))
        self.assertEqual(manifest, {"schema_version": 1, "elastic": {"branch": "9.5", "commit": "a" * 40}})
        self.assertEqual((self.root / "airgap.json").read_text(), old)
        self.assertEqual((self.root / "config.yml").read_bytes(), original_config)

    def test_replaced_example_config_uses_the_extracted_checkout_without_git_or_network(self):
        shutil.rmtree(self.root / "detection_tooling")
        write(self.root / "external/elastic/detection-rules-9.5/detection_rules/__init__.py")
        with contextlib.redirect_stdout(io.StringIO()):
            archive = airgap.write_archive(self.root / "dist", self.root / "external/elastic/detection-rules-9.5")
        destination = self.root.parent / "offline"
        with tarfile.open(archive) as tar:
            tar.extractall(destination, filter="data")
        bundle = destination / "detection-tooling"
        source = Path(airgap.__file__).resolve().parents[2]
        shutil.copyfile(source / "config.example.yml", bundle / "config.yml")
        script = '''
import pathlib, socket, sys
root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root))
def forbidden(*args, **kwargs):
    raise AssertionError("offline config tried to use Git or the network")
socket.socket.connect = forbidden
from detection_tooling.config import load_config
from detection_tooling.workspace import Workspace
from detection_tooling import upstream
upstream.git = forbidden
config = load_config(workspace=Workspace(root))
assert config.upstream.elastic_branch == "9.5"
assert upstream.ensure_checkout(config.upstream) == root / "external/elastic/detection-rules-9.5"
assert pathlib.Path(upstream.__file__).is_relative_to(root)
'''
        result = subprocess.run([sys.executable, "-c", script, str(bundle)], cwd=destination,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


class MainTests(unittest.TestCase):
    def run_main(self, *argv: str) -> list[tuple]:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        archive = Path(temporary.name) / "bundle.tar.gz"
        archive.write_bytes(b"x")
        with (
            patch.object(airgap, "call") as call,
            patch("detection_tooling.config.load_config") as load_config,
            patch("detection_tooling.upstream.ensure_checkout") as ensure_checkout,
            patch.object(airgap, "bundle_requirements", return_value=["PyYAML"]) as bundle_requirements,
            patch.object(airgap, "build_vendor") as build_vendor,
            patch.object(airgap, "verify_install") as verify_install,
            patch.object(airgap, "write_archive", return_value=archive) as write_archive,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(airgap.main(["prep", *argv]), 0)
        # The config's Elastic version is bundled at its pinned commit, with or without an update.
        ensure_checkout.assert_called_once_with(load_config.return_value.upstream)
        checkout = ensure_checkout.return_value
        bundle_requirements.assert_called_once_with(checkout)
        self.assertEqual(build_vendor.call_args.args[2], ["PyYAML"])
        self.assertEqual(verify_install.call_args.args[1], checkout)
        self.assertEqual(write_archive.call_args.args[1], checkout)
        self.include_browser = build_vendor.call_args.kwargs["include_browser"]
        self.config_argument = load_config.call_args.args[0]
        return [c.args for c in call.call_args_list]

    def test_update_runs_first_with_the_config(self):
        calls = self.run_main("--config", "environments/acme.yml")
        self.assertEqual(calls, [(
            "Fetching upstream rules with sync.py update", sys.executable, "-m", "detection_tooling",
            "--workspace", airgap.TOOL_ROOT, "sync", "update",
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

    def test_prep_includes_chromium_unless_explicitly_omitted(self):
        self.run_main("--no-update")
        self.assertTrue(self.include_browser)
        self.run_main("--no-update", "--no-browser")
        self.assertFalse(self.include_browser)

    def test_cross_arch_browser_bundle_fails_before_any_network_or_vendoring(self):
        with patch("platform.machine", return_value="x86_64"), patch.object(airgap, "call") as call, \
                patch.object(airgap, "build_vendor") as vendor, self.assertRaisesRegex(ToolError, "--no-browser"):
            airgap.main(["prep", "--platform", "manylinux2014_aarch64"])
        call.assert_not_called()
        vendor.assert_not_called()

    def test_a_version_without_a_pinned_checkout_stops_before_vendoring(self):
        with (
            patch("detection_tooling.config.load_config"),
            patch("detection_tooling.upstream.ensure_checkout", side_effect=ToolError("pins no Elastic 9.5 rules yet")),
            patch.object(airgap, "build_vendor") as build_vendor,
            patch.object(airgap, "write_archive") as write_archive,
            self.assertRaisesRegex(ToolError, "pins no Elastic 9.5"),
        ):
            airgap.main(["prep", "--no-update"])
        build_vendor.assert_not_called()
        write_archive.assert_not_called()

    def test_a_target_conflicts_with_no_update(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            airgap.parse_args(["prep", "elastic", "--no-update"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            airgap.parse_args(["prep", "suricata"])

    def test_rejects_malformed_python_versions(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            airgap.parse_args(["prep", "--python-version", "312"])


class SetupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "offline bundle"
        self.wheels = self.root / "vendor/wheels"
        self.wheel = self.wheels / "pip-26.3-py3-none-any.whl"
        write(self.wheel)
        write(self.root / "vendor/requirements.txt", "PyYAML\n")
        self.environment = self.root / ".venv"
        self.python = self.environment / "bin/python"

    def existing_environment(self):
        write(self.environment / "pyvenv.cfg")
        write(self.python)

    def run_install(self, *returncodes):
        with (
            patch.object(airgap, "call") as call,
            patch.object(airgap.subprocess, "run", side_effect=[
                subprocess.CompletedProcess([], code) for code in returncodes
            ]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(airgap.install_environment(self.root), self.python)
        return [item.args for item in call.call_args_list]

    def test_existing_pip_is_used_without_a_bundled_pip_wheel(self):
        self.existing_environment()
        self.wheel.unlink()
        calls = self.run_install(0)
        self.assertFalse(any("venv" in command for command in calls))
        install = next(command for command in calls if command[0] == "Installing bundled packages offline")
        self.assertEqual(install[1:4], (self.python, "-m", "pip"))
        for option in ("--isolated", "--no-index", "--only-binary=:all:", "--no-cache-dir"):
            self.assertIn(option, install)

    def test_new_environment_bootstraps_pip_without_ensurepip(self):
        calls = self.run_install(1, 0)
        self.assertEqual(calls[0][1:], (sys.executable, "-m", "venv", "--without-pip", self.environment))
        install = next(command for command in calls if command[0] == "Installing bundled packages offline")
        self.assertEqual(install[1:3], (self.python, f"{self.wheel}/pip"))
        self.assertIn("pip", install)
        self.assertEqual(calls[-1][-1], "check")

    def test_partial_environment_without_pip_is_reused(self):
        self.existing_environment()
        calls = self.run_install(1, 0)
        self.assertFalse(any("venv" in command for command in calls))
        self.assertIn(f"{self.wheel}/pip", calls[1])

    def test_skips_a_pip_wheel_that_cannot_run_on_the_target_python(self):
        self.existing_environment()
        write(self.wheels / "pip-99.0-py3-none-any.whl")
        calls = self.run_install(1, 1, 0)
        self.assertIn(f"{self.wheel}/pip", calls[1])

    def test_missing_pip_wheel_reports_how_to_rebuild_the_bundle(self):
        self.existing_environment()
        self.wheel.unlink()
        with (
            patch.object(airgap, "call") as call,
            patch.object(airgap.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)),
            self.assertRaisesRegex(ToolError, "no usable pip wheel.*airgap.py prep --python-version"),
        ):
            airgap.install_environment(self.root)
        self.assertEqual([item.args[0] for item in call.call_args_list], ["Checking the virtualenv"])

    def test_missing_vendor_stops_before_creating_an_environment(self):
        shutil.rmtree(self.root / "vendor")
        with patch.object(airgap, "call") as call, self.assertRaisesRegex(ToolError, "offline packages are missing"):
            airgap.install_environment(self.root)
        call.assert_not_called()
        self.assertFalse(self.environment.exists())

    def test_preserves_a_non_virtualenv_directory(self):
        write(self.environment / "keep.txt", "keep me")
        with patch.object(airgap, "call") as call, self.assertRaisesRegex(ToolError, "is not a virtualenv"):
            airgap.install_environment(self.root)
        call.assert_not_called()
        self.assertEqual((self.environment / "keep.txt").read_text(), "keep me")

    def test_bare_python_reaches_setup_without_project_dependencies(self):
        shutil.rmtree(self.root / "vendor")
        result = subprocess.run([sys.executable, "-S", str(Path(airgap.__file__).parents[2] / "airgap.py"),
                                 "setup", "--workspace", str(self.root)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("offline packages are missing", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_workspace_option_is_accepted_before_and_after_setup(self):
        for arguments in (["--workspace", str(self.root), "setup"], ["setup", "--workspace", str(self.root)]):
            with (
                patch.object(airgap, "install_environment", return_value=self.python) as install,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(airgap.main(arguments), 0)
            install.assert_called_once_with(self.root)

    def test_console_command_passes_its_workspace_to_setup(self):
        from detection_tooling.cli import console_main

        with (
            patch.object(airgap, "install_environment", return_value=self.python) as install,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(console_main(["--workspace", str(self.root), "airgap", "setup"]), 0)
        install.assert_called_once_with(self.root)

if __name__ == "__main__":
    unittest.main()
