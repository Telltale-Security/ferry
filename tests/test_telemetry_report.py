import contextlib
import io
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detection_tooling import ToolError
from detection_tooling.config import Config
from detection_tooling import telemetry_report
from detection_tooling.telemetry import FieldTelemetryCheck, RuleTelemetryCheck


class TerminalOutput(io.StringIO):
    def isatty(self):
        return True


class TelemetryReportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = Config(
            path=self.root / "config.yml", rule_dirs=(self.root / "rules",),
            profile=self.root / "profile.yml", elasticsearch_url="https://es.example",
            kibana_url="https://kibana.example", kibana_space="test",
        )
        self.rules = [
            {"rule_id": "ready", "enabled": True},
            {"rule_id": "missing", "enabled": True},
            {"rule_id": "unknown", "enabled": True},
            {"rule_id": "disabled", "enabled": False},
        ]
        self.checks = [
            RuleTelemetryCheck("ready", "Ready rule", ("logs-*",), "available"),
            RuleTelemetryCheck("missing", "Missing telemetry", ("logs-*",), "unavailable", fields=(
                FieldTelemetryCheck("process.name", "keyword", (), None, "missing"),
            )),
            RuleTelemetryCheck("unknown", "Unknown rule", ("logs-*",), "unknown", reason="search timed out"),
            RuleTelemetryCheck("disabled", "Disabled but ready", ("logs-*",), "available"),
        ]
        self.options = dict(
            from_kibana=False, include_disabled=True, lookback="24h", timestamp_field="@timestamp",
            generated_at="2026-10-19T14:00:00+00:00",
            extra_lines=("Timings: loading 0.1s; mappings 0.2s; searches 0.3s",),
        )

    def test_color_preserves_report_content_and_distinguishes_statuses(self):
        plain = telemetry_report.render_telemetry_report(self.config, self.rules, self.checks, **self.options)
        colored = telemetry_report.render_telemetry_report(
            self.config, self.rules, self.checks, **self.options, color=True,
        )
        self.assertEqual(re.sub(r"\x1b\[[0-9;]*m", "", colored), plain)
        for style in ("32", "31", "33"):
            self.assertIn(f"\033[{style}m", colored)
        self.assertIn("1 available, 1 unavailable, 1 unknown out of 3 enabled rules", plain)
        self.assertIn("search timed out", plain)
        self.assertIn("process.name: not mapped", plain)
        self.assertIn("Disabled but ready", plain)
        self.assertIn("Timings: loading 0.1s", plain)
        self.assertIn(f"Profile: {self.config.profile}", plain)

    def test_redirected_report_is_saved_in_full_and_prints_its_path(self):
        output = io.StringIO()
        with (
            patch.object(telemetry_report, "is_interactive", return_value=False),
            patch.object(telemetry_report, "show_text") as viewer,
            contextlib.redirect_stdout(output),
        ):
            passed = telemetry_report.present_telemetry_report(
                self.config, self.rules, self.checks, **self.options, report_dir=self.root / "reports",
            )
        self.assertFalse(passed)
        viewer.assert_not_called()
        [path] = list((self.root / "reports").glob("telemetry-*.txt"))
        saved = path.read_text(encoding="utf-8")
        self.assertEqual(output.getvalue(), saved + f"Telemetry report written to: {path}\n")
        self.assertIn("Elasticsearch: https://es.example", saved)
        self.assertIn("Result: NO", saved)
        self.assertNotIn("\033[", saved)

    def test_viewer_opens_after_saving_and_leaves_a_visible_path(self):
        output = io.StringIO()

        def inspect_viewer(text, *, title):
            [path] = list((self.root / "reports").glob("telemetry-*.txt"))
            self.assertNotIn("\033[", path.read_text(encoding="utf-8"))
            self.assertIn("\033[31m", text)
            self.assertEqual(title, "Telemetry report")

        with (
            patch.object(telemetry_report, "is_interactive", return_value=True),
            patch.object(telemetry_report, "supports_color", return_value=True),
            patch.object(telemetry_report, "show_text", side_effect=inspect_viewer) as viewer,
            contextlib.redirect_stdout(output),
        ):
            passed = telemetry_report.present_telemetry_report(
                self.config, self.rules, self.checks, **self.options, report_dir=self.root / "reports",
            )
        self.assertFalse(passed)
        viewer.assert_called_once()
        self.assertTrue(output.getvalue().startswith("Telemetry report written to: "))
        self.assertNotIn("Telemetry validation report", output.getvalue())

    def test_no_color_is_respected_in_the_terminal_viewer(self):
        output = TerminalOutput()
        with (
            patch.dict(os.environ, {"NO_COLOR": "1"}),
            patch.object(telemetry_report, "is_interactive", return_value=True),
            patch.object(telemetry_report, "show_text") as viewer,
            contextlib.redirect_stdout(output),
        ):
            telemetry_report.present_telemetry_report(
                self.config, self.rules, self.checks, **self.options, report_dir=self.root / "reports",
            )
        self.assertNotIn("\033[", viewer.call_args.args[0])

    def test_saved_runs_are_distinct_and_successful_result_stays_successful(self):
        options = {**self.options, "include_disabled": False, "from_kibana": True}
        with patch.object(telemetry_report, "is_interactive", return_value=False), contextlib.redirect_stdout(io.StringIO()):
            for _ in range(2):
                self.assertTrue(telemetry_report.present_telemetry_report(
                    self.config, self.rules[:1], self.checks[:1], **options, report_dir=self.root / "reports",
                ))
        paths = list((self.root / "reports").glob("telemetry-*.txt"))
        self.assertEqual(len(paths), 2)
        for path in paths:
            saved = path.read_text(encoding="utf-8")
            self.assertIn("Rule source: https://kibana.example (space: test)", saved)
            self.assertIn("Profile: (not applied to Kibana rules)", saved)
            self.assertIn("Result: YES", saved)
            self.assertNotIn("Disabled but ready", saved)

    def test_empty_validation_still_saves_an_unknown_report(self):
        with patch.object(telemetry_report, "is_interactive", return_value=False), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(telemetry_report.present_telemetry_report(
                self.config, [], [], **self.options, report_dir=self.root / "reports",
            ))
        [path] = list((self.root / "reports").glob("telemetry-*.txt"))
        self.assertIn("Result: UNKNOWN - there are no enabled rules to validate.", path.read_text(encoding="utf-8"))

    def test_unwritable_report_is_reported_before_opening_the_viewer(self):
        blocked = self.root / "blocked"
        blocked.write_text("a file blocks the directory", encoding="utf-8")
        with patch.object(telemetry_report, "show_text") as viewer:
            with self.assertRaisesRegex(ToolError, "could not write the telemetry report"):
                telemetry_report.present_telemetry_report(
                    self.config, self.rules, self.checks, **self.options, report_dir=blocked,
                )
        viewer.assert_not_called()

    def test_viewer_failure_does_not_hide_the_saved_report_path(self):
        output = io.StringIO()
        with (
            patch.object(telemetry_report, "is_interactive", return_value=True),
            patch.object(telemetry_report, "show_text", side_effect=ToolError("viewer failed")),
            contextlib.redirect_stdout(output),
        ):
            with self.assertRaisesRegex(ToolError, "viewer failed"):
                telemetry_report.present_telemetry_report(
                    self.config, self.rules, self.checks, **self.options, report_dir=self.root / "reports",
                )
        self.assertIn("Telemetry report written to:", output.getvalue())
        self.assertEqual(len(list((self.root / "reports").glob("telemetry-*.txt"))), 1)


if __name__ == "__main__":
    unittest.main()
