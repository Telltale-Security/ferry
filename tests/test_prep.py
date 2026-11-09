import contextlib
import io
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


class VendorRequirementsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.requirements = self.root / "requirements.txt"

    def project(self, name: str, body: str) -> None:
        write(self.root / "lib" / name / "pyproject.toml", body)

    def test_local_projects_are_pinned_by_name(self):
        self.project("kql", '[project]\nname = "detection-rules-kql"\nversion = "0.1.17"\n')
        self.project("kibana", '[project]\nname = "detection-rules-kibana"\nversion = "0.4.7"\n')
        write(self.requirements, "# libraries\n-e ./lib/kql\n./lib/kibana\n\nPyYAML\nrequests>=2\n")

        lines, projects = prep.vendor_requirements(self.requirements)

        self.assertEqual(lines, [
            "# libraries", "detection-rules-kql==0.1.17", "detection-rules-kibana==0.4.7", "", "PyYAML", "requests>=2",
        ])
        self.assertEqual(projects, [self.root / "lib" / "kql", self.root / "lib" / "kibana"])

    def test_missing_submodule_is_reported(self):
        write(self.requirements, "-e ./lib/kql\n")
        with self.assertRaisesRegex(ToolError, "git submodule update"):
            prep.vendor_requirements(self.requirements)

    def test_dynamic_version_is_rejected(self):
        self.project("kql", '[project]\nname = "detection-rules-kql"\ndynamic = ["version"]\n')
        write(self.requirements, "-e ./lib/kql\n")
        with self.assertRaisesRegex(ToolError, "static project name and version"):
            prep.vendor_requirements(self.requirements)


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "checkout"
        for name in (
            "sync.py", "config.yml", ".env", ".env.example", ".envrc", ".git/HEAD", ".venv/bin/python",
            ".cache/rules/a.json", "changelogs/push.log", "reports/telemetry/a.txt", "dist/old.tar.gz",
            "__pycache__/sync.cpython-314.pyc", "rules/suricata/et-open/a.rules", "exceptions/host/a.yml",
            "vendor/requirements.txt", "vendor/wheels/a-1-py3-none-any.whl",
            "external/elastic/detection-rules/.git", "external/elastic/detection-rules/rules/a.toml",
            "external/elastic/detection-rules/lib/kql/detection_rules_kql.egg-info/PKG-INFO",
            "external/elastic/detection-rules/.github/workflows/ci.yml",
        ):
            write(self.root / name)
        patcher = patch.object(prep, "TOOL_ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def archived(self, output: Path) -> set[str]:
        with contextlib.redirect_stdout(io.StringIO()):
            archive = prep.write_archive(output)
        with tarfile.open(archive) as tar:
            return {str(PurePosixPath(name).relative_to("detection-tooling")) for name in tar.getnames()
                    if name != "detection-tooling"}

    def test_keeps_the_project_and_leaves_out_local_state(self):
        files = {name for name in self.archived(self.root / "dist") if (self.root / name).is_file()}

        self.assertEqual(files, {
            "sync.py", "config.yml", ".env.example", "rules/suricata/et-open/a.rules", "exceptions/host/a.yml",
            "vendor/requirements.txt", "vendor/wheels/a-1-py3-none-any.whl",
            "external/elastic/detection-rules/rules/a.toml",
            "external/elastic/detection-rules/.github/workflows/ci.yml",
        })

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
            patch.object(prep, "build_vendor") as build_vendor,
            patch.object(prep, "verify_install") as verify_install,
            patch.object(prep, "write_archive", return_value=archive),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(prep.main(list(argv)), 0)
        build_vendor.assert_called_once()
        verify_install.assert_called_once()
        return [c.args for c in call.call_args_list]

    def test_update_runs_first_with_the_config(self):
        calls = self.run_main("--config", "environments/acme.yml")
        self.assertEqual(calls, [(
            "Fetching upstream rules with sync.py update", sys.executable, prep.TOOL_ROOT / "sync.py", "update",
            "--config", "environments/acme.yml",
        )])

    def test_no_update_skips_it(self):
        self.assertEqual(self.run_main("--no-update"), [])

    def test_rejects_malformed_python_versions(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            prep.parse_args(["--python-version", "312"])


if __name__ == "__main__":
    unittest.main()
