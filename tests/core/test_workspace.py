import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detection_tooling import cli
from detection_tooling.config import UpstreamConfig, load_config
from detection_tooling.workspace import Workspace


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_explicit_workspace_wins_over_the_environment(self):
        with patch.dict(os.environ, {"DETECTION_TOOLING_HOME": str(self.root / "environment")}):
            self.assertEqual(Workspace.resolve(self.root / "explicit").root, self.root / "explicit")
            self.assertEqual(Workspace.resolve().root, self.root / "environment")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_checkout_is_used_before_current_directory(self):
        checkout = Path(cli.__file__).resolve().parent.parent
        with patch.dict(os.environ, {"DETECTION_TOOLING_HOME": ""}):
            self.assertEqual(Workspace.resolve().root, checkout)
            with patch.object(Path, "is_file", return_value=False), patch.object(Path, "cwd", return_value=self.root):
                self.assertEqual(Workspace.resolve().root, self.root)

    def test_config_and_every_mutable_path_belong_to_the_workspace(self):
        workspace = Workspace(self.root)
        workspace.config.write_text("upstream:\n  elastic:\n    version: '9.5'\n")
        config = load_config(workspace=workspace)
        self.assertEqual(config.path, workspace.config)
        self.assertEqual(config.upstream.elastic_directory, self.root / "external/elastic/detection-rules-9.5")
        self.assertEqual(config.upstream.elastic_lock, self.root / "upstream.lock")
        for path in (workspace.rules_cache, workspace.telemetry_cache, workspace.telemetry_reports,
                     workspace.changelogs, workspace.exceptions):
            self.assertTrue(path.is_relative_to(self.root))
            self.assertFalse(path.exists())

    def test_library_defaults_use_cwd_without_resolving_cli_environment(self):
        with patch.dict(os.environ, {"DETECTION_TOOLING_HOME": str(self.root / "ignored")}), \
                patch.object(Path, "cwd", return_value=self.root):
            config = load_config(validate_rule_dirs=False)
            upstream = UpstreamConfig()
        self.assertEqual(config.workspace.root, self.root)
        self.assertEqual(config.upstream.elastic_root, self.root / "external/elastic")
        self.assertEqual(upstream.elastic_root, self.root / "external/elastic")
        self.assertEqual(upstream.elastic_lock, self.root / "upstream.lock")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_run_loads_only_the_selected_workspaces_dotenv(self):
        called = []
        def command(argv):
            called.append((argv, cli.workspace_for(type("Args", (), {})()).root))
            return 0
        with patch("dotenv.load_dotenv") as dotenv, self.assertRaises(SystemExit) as exit:
            cli.run(command, ["sync", "push", "--workspace", str(self.root)])
        self.assertEqual(exit.exception.code, 0)
        dotenv.assert_called_once_with(self.root / ".env")
        self.assertEqual(called, [(["sync", "push"], self.root)])
        self.assertIsNone(cli._ACTIVE_WORKSPACE.get())

    def test_importing_core_modules_has_no_runtime_side_effects(self):
        source = Path(__file__).resolve().parents[2]
        script = '''
import pathlib, socket, sys
before = list(sys.path)
def forbidden(*args, **kwargs):
    raise AssertionError("core import attempted runtime I/O")
socket.create_connection = forbidden
socket.socket.connect = forbidden
pathlib.Path.mkdir = forbidden
import detection_tooling.profiles, detection_tooling.grouping, detection_tooling.telemetry
assert sys.path == before
assert not any(name in sys.modules for name in ("dotenv", "detection_rules", "kibana", "kql", "elasticsearch"))
'''
        environment = {**os.environ, "PYTHONPATH": str(source)}
        completed = subprocess.run([sys.executable, "-c", script], cwd=self.root, env=environment,
                                   capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "")
        self.assertEqual(completed.stderr, "")
        self.assertEqual(list(self.root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
