"""Fleet must share the sync command's opt-in and review boundaries."""

import contextlib
import io
import tempfile
import unittest
from dataclasses import dataclass, replace
from pathlib import Path
from unittest.mock import Mock, patch

from detection_tooling import ToolError
from detection_tooling.commands import sync
from detection_tooling.config import Config
from detection_tooling.rules import LocalRule
from detection_tooling.workspace import Workspace


@dataclass
class FleetPlan:
    is_empty: bool = False

    def describe(self):
        return ["Create agent policy: Test Linux; fields: namespace"]


class FleetSyncTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.profile = self.root / "fleet-profiles" / "test.yml"
        self.config = Config(
            workspace=Workspace(self.root), kibana_url="https://kibana.example",
            sync_fleet=True, fleet_profile=self.profile, sync_exceptions=False,
            push_exceptions=False, pull_exceptions=False,
        )
        self.plan = FleetPlan()
        self.client = object()
        self.output = io.StringIO()
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(contextlib.redirect_stdout(self.output))
        self.stack.enter_context(contextlib.redirect_stderr(self.output))
        self.factory = self.stack.enter_context(patch.object(sync, "fleet_client", return_value=self.client))
        self.loader = self.stack.enter_context(patch.object(sync.fleet_sync, "load_profile", return_value={
            "schema_version": 1, "agent_policies": [], "package_policies": [],
        }))
        self.planner = self.stack.enter_context(patch.object(sync.fleet_sync, "plan_push", return_value=self.plan))
        self.applier = self.stack.enter_context(patch.object(sync.fleet_sync, "apply_plan", return_value=True))
        self.rule_loader = self.stack.enter_context(patch.object(sync, "load_rules", side_effect=AssertionError("rules loaded")))
        self.rule_profile = self.stack.enter_context(patch.object(sync, "selected_profile", side_effect=AssertionError("rule profile loaded")))
        self.rule_client = self.stack.enter_context(patch.object(sync, "kibana_client", side_effect=AssertionError("rule client created")))
        self.interactive = self.stack.enter_context(patch.object(sync, "is_interactive", return_value=False))
        self.viewer = self.stack.enter_context(patch.object(sync, "show_changelog"))

    def push(self, *arguments, config=None):
        args = sync.parse_args(["push", *arguments])
        return sync.push(config or self.config, args)

    def test_default_disabled_empty_rule_push_makes_no_fleet_requests(self):
        self.rule_loader.side_effect = None
        self.rule_loader.return_value = []
        config = replace(self.config, sync_fleet=False, rule_dirs=(self.root,))
        self.assertEqual(self.push("--force", config=config), 0)
        self.factory.assert_not_called()
        self.loader.assert_not_called()
        self.applier.assert_not_called()

    def test_default_disabled_without_rules_keeps_existing_configuration_error(self):
        with self.assertRaisesRegex(ToolError, "no rule directories configured"):
            self.push(config=replace(self.config, sync_fleet=False))
        self.factory.assert_not_called()

    def test_fleet_only_dry_run_plans_without_rule_dependencies_or_writes(self):
        config = replace(self.config, profile=self.root / "absent-rule-profile.yml")
        self.assertEqual(self.push("--dry-run", config=config), 0)
        self.factory.assert_called_once_with(config)
        self.loader.assert_called_once_with(self.profile)
        self.planner.assert_called_once()
        self.applier.assert_not_called()
        self.rule_loader.assert_not_called()
        self.rule_profile.assert_not_called()
        self.rule_client.assert_not_called()
        self.assertFalse(self.config.workspace.changelogs.exists())
        self.assertIn("Create agent policy: Test Linux", self.output.getvalue())

    def test_redirected_push_remains_a_dry_run(self):
        self.assertEqual(self.push(), 0)
        self.applier.assert_not_called()
        self.assertIn("Dry run", self.output.getvalue())

    def test_force_creates_changelog_before_fleet_apply(self):
        def apply(client, plan):
            self.assertIs(client, self.client)
            self.assertIs(plan, self.plan)
            logs = list(self.config.workspace.changelogs.glob("push-*.log"))
            self.assertEqual(len(logs), 1)
            self.assertIn("Fleet profile:", logs[0].read_text())
            self.assertIn("Create agent policy: Test Linux", logs[0].read_text())
            return True

        self.applier.side_effect = apply
        self.assertEqual(self.push("--force"), 0)
        self.applier.assert_called_once()
        self.assertIn("Push complete", self.output.getvalue())

    def test_fleet_failure_has_nonzero_status_and_is_logged(self):
        self.applier.return_value = False
        self.assertEqual(self.push("--force"), 1)
        log = next(self.config.workspace.changelogs.glob("push-*.log"))
        self.assertIn("Push finished with errors", log.read_text())

    def test_fleet_error_after_review_is_recorded_and_propagated(self):
        self.applier.side_effect = ToolError("Fleet changed while reviewing")
        with self.assertRaisesRegex(ToolError, "Fleet changed while reviewing"):
            self.push("--force")
        log = next(self.config.workspace.changelogs.glob("push-*.log"))
        self.assertIn("Push stopped (ToolError)", log.read_text())

    def test_cancel_does_not_apply_or_create_changelog(self):
        self.interactive.return_value = True
        with patch.object(sync, "confirm_push", return_value=False) as confirm:
            self.assertEqual(self.push(), 0)
        confirm.assert_called_once()
        self.applier.assert_not_called()
        self.assertFalse(self.config.workspace.changelogs.exists())

    def test_combined_rule_and_fleet_changes_have_one_confirmation(self):
        self.interactive.return_value = True
        self.rule_loader.side_effect = None
        self.rule_loader.return_value = [LocalRule("test", "Test rule", self.root / "rule.toml", {
            "rule_id": "test", "name": "Test rule", "enabled": True,
        })]
        self.rule_profile.side_effect = None
        self.rule_profile.return_value = None
        self.rule_client.side_effect = None
        self.rule_client.return_value = object()
        config = replace(self.config, rule_dirs=(self.root,))
        with patch.object(sync, "fetch_rules", return_value={}), \
                patch.object(sync, "confirm_push", return_value=True) as confirm, \
                patch.object(sync, "apply_plan", return_value=True) as apply:
            self.assertEqual(self.push(config=config), 0)
        confirm.assert_called_once()
        self.assertIn("Test rule", confirm.call_args.args[0])
        self.assertIn("Create agent policy: Test Linux", confirm.call_args.args[0])
        self.assertIs(apply.call_args.args[1].fleet, self.plan)

    def test_no_fleet_override_skips_fleet(self):
        with self.assertRaisesRegex(ToolError, "no rule directories configured"):
            self.push("--no-fleet")
        self.factory.assert_not_called()

    def test_cli_fleet_profile_override_is_independent_of_rule_profile(self):
        self.assertEqual(self.push("--dry-run", "--fleet-profile", str(self.root / "other.yml")), 0)
        self.loader.assert_called_once_with(self.root / "other.yml")
        self.rule_profile.assert_not_called()

    def test_empty_fleet_plan_does_not_apply_or_create_log(self):
        self.plan.is_empty = True
        self.assertEqual(self.push("--force"), 0)
        self.applier.assert_not_called()
        self.assertFalse(self.config.workspace.changelogs.exists())

    def test_fleet_only_pull_skips_rules_and_saves_separate_profile(self):
        result = Mock()
        result.describe.return_value = ["Saved Fleet profile"]
        with patch.object(sync.fleet_sync, "pull_profile", return_value=result) as pull:
            self.assertEqual(sync.pull(self.config, sync.parse_args(["pull", "--yes"])), 0)
        pull.assert_called_once_with(self.client, self.profile)
        self.rule_loader.assert_not_called()
        self.rule_client.assert_not_called()

    def test_main_fleet_only_never_fetches_an_elastic_checkout(self):
        config = self.root / "config.yml"
        config.write_text("sync_fleet: true\nrule_dirs: []\nkibana:\n  url: https://kibana.example\n")
        with patch("detection_tooling.cli.ensure_checkout", side_effect=AssertionError("Elastic checkout fetched")), \
                patch("detection_tooling.cli.check_requirements", side_effect=AssertionError("Elastic packages checked")):
            self.assertEqual(sync.main(["push", "--config", str(config), "--dry-run"]), 0)
        self.applier.assert_not_called()


if __name__ == "__main__":
    unittest.main()
