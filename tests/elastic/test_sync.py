import contextlib
import copy
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

import sync
from tests.elastic import isolate_cli
from detection_tooling import ToolError, config as config_module
from detection_tooling.config import Config
from detection_tooling.elastic import BulkResult, ImportResult
from detection_tooling.rules import LocalRule


def local_rule(rule_id, *, tags=("OS: Linux",), query="process where true", **extra):
    return {
        "rule_id": rule_id, "name": f"Rule {rule_id}", "type": "eql", "language": "eql",
        "query": query, "tags": list(tags), "risk_score": 21, "severity": "low",
        "required_fields": [{"name": "process.name", "type": "keyword", "ecs": True}], **extra,
    }


def kibana_rule(rule_id, *, enabled, **changes):
    """A Kibana copy of local_rule, with the fields Kibana adds."""
    rule = local_rule(rule_id)
    rule.update({
        "id": f"object-{rule_id}", "enabled": enabled, "immutable": False, "revision": 3,
        "created_at": "2026-01-01T00:00:00Z", "updated_by": "elastic", "output_index": "",
        "rule_source": {"type": "internal"}, "actions": [], "to": "now", "interval": "5m",
        "max_signals": 100, "exceptions_list": [], "version": 7,
        # Kibana recomputes the ECS flag.
        "required_fields": [{"name": "process.name", "type": "keyword", "ecs": False}],
    })
    rule.update(changes)
    return rule


def loaded(source):
    """A rule as the loader returns it."""
    return LocalRule(source["rule_id"], source["name"], Path(f"/rules/{source['rule_id']}.toml"), dict(source))


EXCEPTION_REFS = [
    {"id": "default-id", "list_id": "rule-exceptions", "type": "rule_default", "namespace_type": "single"},
    {"id": "shared-id", "list_id": "shared-exceptions", "type": "detection", "namespace_type": "single"},
    {"id": "endpoint-id", "list_id": "endpoint_list", "type": "endpoint", "namespace_type": "agnostic"},
]


class ExceptionPreservationTests(unittest.TestCase):
    def test_preserved_references_do_not_trigger_content_updates_or_mutate_inputs(self):
        for local_refs in (None, [], [EXCEPTION_REFS[1]]):
            with self.subTest(local_refs=local_refs):
                local = [local_rule("existing", enabled=True)]
                if local_refs is not None:
                    local[0]["exceptions_list"] = local_refs
                remote = {"existing": kibana_rule("existing", enabled=True, exceptions_list=EXCEPTION_REFS)}
                original_local, original_remote = copy.deepcopy(local), copy.deepcopy(remote)
                prepared = sync.prepare_push_payloads(local, remote)

                self.assertEqual(prepared[0]["exceptions_list"], EXCEPTION_REFS)
                plan = sync.plan_push(prepared, remote, push_all=False)
                self.assertTrue(plan.is_empty)
                self.assertEqual(local, original_local)
                self.assertEqual(remote, original_remote)
                prepared[0]["exceptions_list"][0]["list_id"] = "changed-copy"
                self.assertEqual(remote, original_remote)

    def test_existing_rules_with_no_attachments_ignore_local_references(self):
        local = [local_rule("existing", enabled=True, exceptions_list=EXCEPTION_REFS)]
        for remote_refs in (None, []):
            with self.subTest(remote_refs=remote_refs):
                remote = {"existing": kibana_rule("existing", enabled=True)}
                if remote_refs is None:
                    remote["existing"].pop("exceptions_list")
                prepared = sync.prepare_push_payloads(local, remote)
                self.assertEqual(prepared[0]["exceptions_list"], [])
                self.assertTrue(sync.plan_push(prepared, remote, push_all=False).is_empty)

    def test_new_rules_keep_local_references_in_either_mode(self):
        local = [local_rule("new", enabled=True, exceptions_list=EXCEPTION_REFS)]
        for preserve in (True, False):
            with self.subTest(preserve=preserve):
                prepared = sync.prepare_push_payloads(local, {}, preserve_exceptions=preserve)
                self.assertEqual(prepared[0]["exceptions_list"], EXCEPTION_REFS)
                self.assertEqual(len(sync.plan_push(prepared, {}, push_all=False).create), 1)


class PlanPushTests(unittest.TestCase):
    def setUp(self):
        self.local = [
            local_rule("new-on", enabled=True),
            local_rule("new-off", enabled=False),
            local_rule("enable-me", enabled=True),
            local_rule("disable-me", enabled=False, query="changed locally"),
            local_rule("changed", enabled=True, query="new query"),
            local_rule("same"),  # no enabled key: enabled
        ]
        self.remote = {
            "enable-me": kibana_rule("enable-me", enabled=False),
            "disable-me": kibana_rule("disable-me", enabled=True),
            "changed": kibana_rule("changed", enabled=True, immutable=True),
            "same": kibana_rule("same", enabled=True),
            "kibana-only": kibana_rule("kibana-only", enabled=True),
        }

    @staticmethod
    def ids(changes):
        return [change.rule_id for change in changes]

    def test_default_pushes_rules_the_profile_enables_and_disables_the_rest(self):
        plan = sync.plan_push(self.local, self.remote, push_all=False)

        self.assertEqual(self.ids(plan.create), ["new-on"])
        self.assertEqual(self.ids(plan.update), ["changed"])
        self.assertEqual(plan.update[0].fields, ("query",))
        self.assertTrue(plan.update[0].prebuilt)
        self.assertEqual(self.ids(plan.enable), ["enable-me"])
        # Disabled rules are switched off but their content is not pushed.
        self.assertEqual(self.ids(plan.disable), ["disable-me"])
        self.assertEqual(plan.unchanged, 1)
        self.assertEqual(self.ids(plan.not_pushed), ["new-off"])
        self.assertEqual(self.ids(plan.unmanaged), ["kibana-only"])

    def test_all_pushes_disabled_rules_as_disabled(self):
        plan = sync.plan_push(self.local, self.remote, push_all=True)

        self.assertEqual([(change.rule_id, change.enabled) for change in plan.create],
                         [("new-off", False), ("new-on", True)])
        self.assertEqual(self.ids(plan.update), ["changed", "disable-me"])
        self.assertEqual(self.ids(plan.disable), ["disable-me"])
        self.assertEqual(plan.not_pushed, [])

    def test_create_missing_creates_new_rules_in_their_payload_state(self):
        plan = sync.plan_push(self.local, self.remote, push_all=False, create_missing=True)

        self.assertEqual([(change.rule_id, change.enabled) for change in plan.create],
                         [("new-off", False), ("new-on", True)])
        self.assertEqual(plan.not_pushed, [])
        # Existing rules are planned exactly as without the option.
        default = sync.plan_push(self.local, self.remote, push_all=False)
        for section in ("update", "enable", "disable", "unmanaged"):
            self.assertEqual(self.ids(getattr(plan, section)), self.ids(getattr(default, section)))
        self.assertEqual(plan.unchanged, default.unchanged)

    def test_profile_assigned_states_ignore_the_rule_files(self):
        local = [
            local_rule("linux"),
            local_rule("linux-off", enabled=False),
            local_rule("mac", tags=["OS: macOS"]),
            local_rule("mac-on", tags=["OS: macOS"], enabled=True),
            local_rule("pinned", tags=["OS: macOS"]),
        ]
        profile = {
            "match": [{"where": {"tags_contain_any": ["OS: Linux"]}, "set": {"enabled": True}}],
            "rules": {"pinned": {"enabled": True}},
        }
        self.assertEqual(sync.profile_assigned_states(local, profile),
                         {"linux": True, "linux-off": True, "mac": False, "mac-on": False, "pinned": True})
        self.assertEqual(sync.profile_assigned_states(local, {"defaults": {"enabled": True}}),
                         dict.fromkeys(("linux", "linux-off", "mac", "mac-on", "pinned"), True))
        self.assertEqual(sync.profile_assigned_states(local, None),
                         dict.fromkeys(("linux", "linux-off", "mac", "mac-on", "pinned"), False))
        self.assertEqual(local[1]["enabled"], False)  # inputs are unchanged

    def test_updates_explain_why_kibana_differs_and_what_changes(self):
        local = [
            local_rule("newer-locally", enabled=True, version=8, query="new query"),
            local_rule("edited", enabled=True, version=8),
            local_rule("newer-in-kibana", enabled=True, version=8),
            local_rule("tuned", enabled=True, version=8, severity="high"),
        ]
        # The profile raised the severity of "tuned"; its rule file says low.
        base = {rule["rule_id"]: dict(rule) for rule in local}
        base["tuned"]["severity"] = "low"
        remote = {
            "newer-locally": kibana_rule("newer-locally", enabled=True, version=7),
            "edited": kibana_rule(
                "edited", enabled=True, version=8, immutable=True, query="edited in kibana",
                rule_source={"type": "external", "is_customized": True},
            ),
            "newer-in-kibana": kibana_rule("newer-in-kibana", enabled=True, version=9, query="newer"),
            "tuned": kibana_rule("tuned", enabled=True, version=8),
        }

        plan = sync.plan_push(local, remote, push_all=False, base=base)

        self.assertEqual({change.rule_id: change.reason for change in plan.update}, {
            "newer-locally": "newer locally",
            "edited": "edited in Kibana",
            "newer-in-kibana": "newer in Kibana",
            "tuned": "profile overrides",
        })
        tuned = next(change for change in plan.update if change.rule_id == "tuned")
        self.assertEqual(tuned.changes, (sync.FieldChange("severity", "low", "high", from_profile=True),))

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            sync.print_plan(plan, push_all=False, has_profile=True, verbose=False)
        text = output.getvalue()
        self.assertIn(
            "  Update         4  existing rules push overwrites with the local version: "
            "1 edited in Kibana, 1 newer in Kibana, 1 profile overrides, 1 newer locally",
            text,
        )
        self.assertIn(
            "      Elastic prebuilt rule; same version (8) in Kibana and locally; "
            "edited in Kibana; push discards those edits\n"
            '      query  "edited in kibana" -> "process where true"\n',
            text,
        )
        self.assertIn("      custom rule; Kibana has a newer version (9) than the local rule (8)", text)
        self.assertIn("      custom rule; version 7 in Kibana, 8 locally", text)
        self.assertIn(
            "      custom rule; same version (8) in Kibana and locally; only the profile's overrides differ\n"
            "      severity  low -> high  (set by the profile)\n",
            text,
        )
        self.assertIn("Use --diff to see every changed line", text)

    def test_kibana_noise_alone_is_not_a_change(self):
        local = [local_rule("ml", enabled=True, machine_learning_job_id="job")]
        remote = {"ml": kibana_rule("ml", enabled=True, machine_learning_job_id=["job"], setup="", references=[])}
        plan = sync.plan_push(local, remote, push_all=False)
        self.assertTrue(plan.is_empty)
        self.assertEqual(plan.unchanged, 1)

    def test_overview_summarizes_and_truncates_long_lists(self):
        local = [local_rule(f"rule-{index:02}", enabled=True) for index in range(25)]
        plan = sync.plan_push(local, {}, push_all=False)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            sync.print_plan(plan, push_all=False, has_profile=True, verbose=False)
        text = output.getvalue()
        self.assertIn("  Create        25  new rules (25 enabled, 0 disabled)", text)
        self.assertIn("  [rule-19] Rule rule-19  (enabled)", text)
        self.assertNotIn("rule-20]", text)
        self.assertIn("... and 5 more (use --verbose to list all)", text)

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            sync.print_plan(plan, push_all=False, has_profile=False, verbose=True)
        self.assertIn("[rule-24]", output.getvalue())
        self.assertIn("No profile selected", output.getvalue())


class PushCommandTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        isolate_cli(self, self.root)
        (self.root / "rules").mkdir()
        self.profile = self.root / "profile.yml"
        self.profile.write_text(yaml.safe_dump({
            "defaults": {"enabled": False},
            "match": [{"where": {"tags_contain_any": ["OS: Linux"]}, "set": {"enabled": True}}],
        }), encoding="utf-8")
        patcher = patch.object(config_module, "DEFAULT_CONFIG", self.root / "absent.yml")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.changelog_dir = self.root / "changelogs"
        patcher = patch.object(sync, "DEFAULT_CHANGELOG_DIR", self.changelog_dir)
        patcher.start()
        self.addCleanup(patcher.stop)
        sources = [
            local_rule("linux-new"),
            local_rule("linux-off-in-kibana"),
            local_rule("mac-on-in-kibana", tags=["OS: macOS"]),
            local_rule("mac-new", tags=["OS: macOS"]),
        ]
        self.rules = [loaded(source) for source in sources]
        self.before = {
            "linux-off-in-kibana": kibana_rule("linux-off-in-kibana", enabled=False),
            "mac-on-in-kibana": kibana_rule("mac-on-in-kibana", enabled=True, tags=["OS: macOS"]),
        }

    def run_push(self, *arguments, after=None, interactive=False, answers=(), before_apply=None, refresh=True):
        output = io.StringIO()
        fetches = [self.before]
        if after is not None:
            if refresh:
                fetches.append(self.before if before_apply is None else before_apply)
            fetches.append(after)
        with (
            patch.dict(os.environ, {"KIBANA_URL": "https://kibana.example", "ELASTIC_API_KEY": "key"}, clear=True),
            patch.object(sync, "load_rules", return_value=self.rules),
            patch.object(sync, "kibana_client", return_value=object()),
            # After the last read listed, Kibana stays as it is, such as for the read after enabling rules.
            patch.object(sync, "fetch_rules", side_effect=lambda _kibana: fetches.pop(0) if len(fetches) > 1
                         else fetches[0]) as self.fetcher,
            patch.object(sync, "import_rules", return_value=ImportResult(imported=["linux-new"])) as importer,
            patch.object(sync, "set_enabled", return_value=BulkResult(succeeded=1)) as setter,
            patch.object(sync, "is_interactive", return_value=interactive),
            patch.object(sync, "supports_color", return_value=interactive),
            patch.object(sync, "show_changelog") as self.viewer,
            patch("builtins.input", side_effect=answers) as self.prompt,
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(output),
        ):
            code = sync.main([
                "push", "elastic", "--rules-dir", str(self.root / "rules"), "--profile", str(self.profile), *arguments,
            ])
        return code, output.getvalue(), importer, setter

    def test_redirected_output_defaults_to_a_dry_run(self):
        code, text, importer, setter = self.run_push()

        self.assertEqual(code, 0)
        importer.assert_not_called()
        setter.assert_not_called()
        self.assertIn("  Create         1  new rules (1 enabled, 0 disabled)", text)
        self.assertIn("  Enable         1  rules that are disabled in Kibana", text)
        self.assertIn("  Disable        1  rules that are enabled in Kibana", text)
        self.assertIn("  Not pushed     1  rules the profile disables", text)
        self.assertIn("Dry run: nothing was changed.", text)
        self.assertNotIn("\033[", text)
        self.viewer.assert_not_called()
        self.prompt.assert_not_called()
        self.assertFalse(self.changelog_dir.exists())

    def test_force_imports_new_rules_then_sets_enabled_states(self):
        after = {
            **self.before,
            "linux-new": kibana_rule("linux-new", enabled=False),  # imported disabled
        }
        code, text, importer, setter = self.run_push("--force", after=after)

        self.assertEqual(code, 0)
        imported = importer.call_args.args[1]
        self.assertEqual([(rule["rule_id"], rule["enabled"]) for rule in imported], [("linux-new", True)])
        calls = {call.args[2]: call.args[1] for call in setter.call_args_list}
        self.assertEqual(sorted(calls[True]), ["object-linux-new", "object-linux-off-in-kibana"])
        self.assertEqual(calls[False], ["object-mac-on-in-kibana"])
        self.assertIn("Push complete.", text)
        self.viewer.assert_not_called()
        self.prompt.assert_not_called()
        logs = list(self.changelog_dir.glob("push-*.log"))
        self.assertEqual(len(logs), 1)
        saved = logs[0].read_text(encoding="utf-8")
        self.assertIn("Target: https://kibana.example (space: default)", saved)
        self.assertIn(f"Profile: {self.profile}", saved)
        self.assertIn("[linux-new]", saved)
        self.assertIn("Enabling 2 rule(s)", saved)
        self.assertIn("Disabling 1 rule(s)", saved)
        self.assertIn("Push complete.", saved)
        self.assertNotIn("\033[", saved)

    def test_force_with_all_creates_disabled_rules_disabled(self):
        after = {
            **self.before,
            "linux-new": kibana_rule("linux-new", enabled=True),
            "mac-new": kibana_rule("mac-new", enabled=False, tags=["OS: macOS"]),
        }
        _, _, importer, _ = self.run_push("--force", "--all", after=after)
        imported = {rule["rule_id"]: rule["enabled"] for rule in importer.call_args.args[1]}
        self.assertEqual(imported, {"linux-new": True, "mac-new": False})

    def use_profile(self, data):
        self.profile.write_text(yaml.safe_dump(data), encoding="utf-8")

    def test_create_missing_creates_new_rules_disabled_unless_the_profile_enables_them(self):
        # No default: mac-new's rule file leaves enabled out, which counts as enabled.
        self.use_profile({"match": [{"where": {"tags_contain_any": ["OS: Linux"]}, "set": {"enabled": True}}]})
        _, text, _, _ = self.run_push()
        self.assertIn("  Create         2  new rules (2 enabled, 0 disabled)", text)

        after = {
            **self.before,
            "linux-new": kibana_rule("linux-new", enabled=True),
            "mac-new": kibana_rule("mac-new", enabled=False, tags=["OS: macOS"]),
        }
        code, text, importer, setter = self.run_push("--force", "--create-missing", after=after)

        self.assertEqual(code, 0)
        imported = {rule["rule_id"]: rule["enabled"] for rule in importer.call_args.args[1]}
        self.assertEqual(imported, {"linux-new": True, "mac-new": False})
        # Existing rules keep the usual handling: mac-on-in-kibana stays enabled.
        calls = {call.args[2]: call.args[1] for call in setter.call_args_list}
        self.assertEqual(calls, {True: ["object-linux-off-in-kibana"]})
        self.assertIn("  Create         2  new rules (1 enabled, 1 disabled)", text)
        self.assertIn("Creating every rule that is not in Kibana: disabled unless the profile enables it", text)

    def test_create_missing_creates_rules_the_profile_disables(self):
        _, text, _, _ = self.run_push("--create-missing")
        self.assertIn("  Create         2  new rules (1 enabled, 1 disabled)", text)
        self.assertNotIn("Not pushed", text)

    def test_config_enables_create_missing_and_the_command_line_overrides_it(self):
        self.use_profile({"match": [{"where": {"tags_contain_any": ["OS: Linux"]}, "set": {"enabled": True}}]})
        config = self.root / "acme.yml"
        config.write_text("create_missing: true\n", encoding="utf-8")

        _, text, _, _ = self.run_push("--config", str(config))
        self.assertIn("  Create         2  new rules (1 enabled, 1 disabled)", text)
        self.assertIn("Creating every rule that is not in Kibana", text)

        _, text, _, _ = self.run_push("--config", str(config), "--no-create-missing")
        self.assertIn("  Create         2  new rules (2 enabled, 0 disabled)", text)
        self.assertNotIn("Creating every rule that is not in Kibana", text)

    def test_create_missing_options_are_exclusive(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.run_push("--create-missing", "--no-create-missing")

    def test_push_reports_failures(self):
        after = {**self.before, "linux-new": kibana_rule("linux-new", enabled=True)}
        output = io.StringIO()
        with (
            patch.dict(os.environ, {"KIBANA_URL": "https://kibana.example", "ELASTIC_API_KEY": "key"}, clear=True),
            patch.object(sync, "load_rules", return_value=self.rules),
            patch.object(sync, "kibana_client", return_value=object()),
            # The plan, the attachment refresh, after importing, and after enabling.
            patch.object(sync, "fetch_rules", side_effect=[self.before, self.before, after, after]),
            patch.object(sync, "import_rules", return_value=ImportResult(errors=["[linux-new] (400) bad"])),
            patch.object(sync, "set_enabled", return_value=BulkResult(failed=1, errors=["boom"])),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(output),
        ):
            code = sync.main(["push", "elastic", "--rules-dir", str(self.root / "rules"), "--profile", str(self.profile), "--force"])
        self.assertEqual(code, 1)
        self.assertIn("[linux-new] (400) bad", output.getvalue())
        self.assertIn("Push finished with errors.", output.getvalue())
        saved = next(self.changelog_dir.glob("push-*.log")).read_text(encoding="utf-8")
        self.assertIn("[linux-new] (400) bad", saved)
        self.assertIn("boom", saved)
        self.assertIn("Push finished with errors.", saved)
        self.assertNotIn("Push complete.", saved)

    def test_interactive_review_can_be_reread_then_cancelled(self):
        code, text, importer, setter = self.run_push(interactive=True, answers=["r", "n"])

        self.assertEqual(code, 0)
        self.assertEqual(self.viewer.call_count, 2)
        first, second = [call.args[0] for call in self.viewer.call_args_list]
        self.assertEqual(first, second)
        self.assertIn("\033[32m", first)
        self.assertIn("\033[31m", first)
        self.assertNotIn("Push changelog", text)  # the plan goes to the viewer
        self.assertIn("Cancelled: nothing was changed.", text)
        importer.assert_not_called()
        setter.assert_not_called()
        self.assertFalse(self.changelog_dir.exists())

    def test_interactive_yes_applies_and_saves_the_reviewed_changes(self):
        after = {**self.before, "linux-new": kibana_rule("linux-new", enabled=True)}
        code, text, importer, _ = self.run_push(interactive=True, answers=[" Y "], after=after)

        self.assertEqual(code, 0)
        importer.assert_called_once()
        self.viewer.assert_called_once()
        saved = next(self.changelog_dir.glob("push-*.log")).read_text(encoding="utf-8")
        self.assertIn("Push complete.", saved)
        self.assertIn("Changelog written to:", text)
        self.assertNotIn("\033[", saved)

    def test_interactive_dry_run_has_no_confirmation_or_log(self):
        code, text, importer, setter = self.run_push("--dry-run", interactive=True)

        self.assertEqual(code, 0)
        self.viewer.assert_called_once()
        self.prompt.assert_not_called()
        importer.assert_not_called()
        setter.assert_not_called()
        self.assertIn("Dry run: nothing was changed.", text)
        self.assertFalse(self.changelog_dir.exists())

    def test_eof_and_invalid_answers_never_apply_changes(self):
        code, text, importer, setter = self.run_push(interactive=True, answers=["", "yes", EOFError()])

        self.assertEqual(code, 0)
        self.assertEqual(self.prompt.call_count, 3)
        self.assertIn("Choose y, n, or r.", text)
        self.assertIn("Cancelled: nothing was changed.", text)
        importer.assert_not_called()
        setter.assert_not_called()
        self.assertFalse(self.changelog_dir.exists())

    def test_every_rule_and_full_diff_is_reviewed_and_logged(self):
        before_query = 'process where\n  process.name == "cmd.exe"\n'
        after_query = 'process where\n  process.name == "pwsh.exe"\n'
        source = local_rule("linux-changed", query=after_query)
        self.rules.append(loaded(source))
        self.before["linux-changed"] = kibana_rule("linux-changed", enabled=True, query=before_query)
        for index in range(25):
            source = local_rule(f"linux-new-{index:02}")
            self.rules.append(loaded(source))
        # The log must already contain the complete plan when application starts.
        def apply(_kibana, _plan, _local, *, preserve_exceptions, rule_state=None):
            self.assertTrue(preserve_exceptions)
            saved = next(self.changelog_dir.glob("push-*.log")).read_text(encoding="utf-8")
            self.assertIn("[linux-new-24]", saved)
            self.assertIn('-   process.name == "cmd.exe"', saved)
            self.assertIn('+   process.name == "pwsh.exe"', saved)
            self.assertNotIn("\033[", saved)
            self.assertNotIn("use --verbose", saved)
            return True

        with patch.object(sync, "apply_plan", side_effect=apply):
            code, _, _, _ = self.run_push(interactive=True, answers=["y"])
        self.assertEqual(code, 0)
        reviewed = self.viewer.call_args.args[0]
        self.assertIn("[linux-new-24]", reviewed)
        self.assertIn('\033[31m-   process.name == "cmd.exe"\033[0m', reviewed)
        self.assertIn('\033[32m+   process.name == "pwsh.exe"\033[0m', reviewed)
        self.assertNotIn("use --verbose", reviewed)

    def test_changelog_directory_and_distinct_files_for_each_run(self):
        directory = self.root / "custom-logs"
        after = {**self.before, "linux-new": kibana_rule("linux-new", enabled=True)}
        for _ in range(2):
            self.run_push("--force", "--changelog-dir", str(directory), after=after)
        self.assertEqual(len(list(directory.glob("push-*.log"))), 2)
        self.assertFalse(self.changelog_dir.exists())

    def test_unwritable_changelog_prevents_application(self):
        self.changelog_dir.write_text("a file blocks the directory", encoding="utf-8")
        with patch.object(sync, "apply_plan") as apply:
            with self.assertRaisesRegex(ToolError, "could not write the push changelog"):
                self.run_push("--force")
        apply.assert_not_called()

    def test_no_changes_skips_viewer_confirmation_and_log(self):
        with patch.object(sync, "plan_push", return_value=sync.PushPlan(unchanged=4)):
            code, text, importer, setter = self.run_push(interactive=True)
        self.assertEqual(code, 0)
        self.assertIn("Kibana already matches", text)
        self.viewer.assert_not_called()
        self.prompt.assert_not_called()
        importer.assert_not_called()
        setter.assert_not_called()
        self.assertFalse(self.changelog_dir.exists())

    def test_interrupted_application_is_recorded(self):
        for error in (ToolError("read failed after import"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__), patch.object(sync, "apply_plan", side_effect=error):
                with self.assertRaises(type(error)):
                    self.run_push("--force")
        logs = [path.read_text(encoding="utf-8") for path in self.changelog_dir.glob("push-*.log")]
        self.assertEqual(len(logs), 2)
        self.assertTrue(any("ToolError" in text and "read failed after import" in text for text in logs))
        self.assertTrue(any("KeyboardInterrupt" in text for text in logs))
        self.assertTrue(all("Some changes may have been applied" in text for text in logs))

    def test_default_push_ignores_exception_only_differences(self):
        self.rules = [loaded(local_rule("existing", enabled=True))]
        self.before = {"existing": kibana_rule("existing", enabled=True, exceptions_list=EXCEPTION_REFS)}
        code, text, importer, setter = self.run_push("--force")

        self.assertEqual(code, 0)
        self.assertIn("Kibana already matches", text)
        self.assertIn("Exception attachments: preserve existing Kibana attachments", text)
        importer.assert_not_called()
        setter.assert_not_called()
        self.assertEqual(self.fetcher.call_count, 1)
        self.assertFalse(self.changelog_dir.exists())

    def test_push_preserves_refreshed_attachments_over_profile_overrides(self):
        self.rules = [loaded(local_rule("existing", enabled=True, query="new query"))]
        self.profile.write_text(yaml.safe_dump({"rules": {"existing": {"exceptions_list": []}}}), encoding="utf-8")
        self.before = {"existing": kibana_rule("existing", enabled=True, exceptions_list=EXCEPTION_REFS[:1])}
        current = {"existing": {**self.before["existing"], "exceptions_list": EXCEPTION_REFS}}
        after = {"existing": {**current["existing"], "query": "new query"}}
        code, text, importer, _ = self.run_push("--force", before_apply=current, after=after)

        self.assertEqual(code, 0)
        imported = importer.call_args.args[1]
        self.assertEqual(len(imported), 1)
        self.assertEqual(imported[0]["query"], "new query")
        self.assertEqual(imported[0]["exceptions_list"], EXCEPTION_REFS)
        self.assertEqual(self.fetcher.call_count, 3)
        self.assertNotIn("exceptions_list", text)
        saved = next(self.changelog_dir.glob("push-*.log")).read_text(encoding="utf-8")
        self.assertIn("Exception attachments: preserve existing Kibana attachments", saved)
        self.assertNotIn("exceptions_list", saved)

    def test_push_can_explicitly_replace_or_remove_exception_attachments(self):
        config_path = self.root / "config.yml"
        config_path.write_text("preserve_exceptions: false\n", encoding="utf-8")
        for local_refs in (None, [], [EXCEPTION_REFS[1]]):
            with self.subTest(local_refs=local_refs):
                source = local_rule("existing", enabled=True)
                if local_refs is not None:
                    source["exceptions_list"] = local_refs
                self.rules = [loaded(source)]
                self.before = {"existing": kibana_rule("existing", enabled=True, exceptions_list=EXCEPTION_REFS)}
                after = {"existing": {**self.before["existing"], "exceptions_list": local_refs or []}}
                code, text, importer, _ = self.run_push(
                    "--config", str(config_path), "--force", after=after, refresh=False,
                )

                self.assertEqual(code, 0)
                imported = importer.call_args.args[1]
                self.assertEqual(imported[0].get("exceptions_list", []), local_refs or [])
                self.assertEqual(self.fetcher.call_count, 2)
                self.assertIn("Exception attachments: use local definitions", text)
                self.assertIn("exceptions_list", text)
        for path in self.changelog_dir.glob("push-*.log"):
            saved = path.read_text(encoding="utf-8")
            self.assertIn("Exception attachments: use local definitions", saved)
            self.assertIn("exceptions_list", saved)

    def test_preservation_refresh_failure_prevents_import(self):
        with (
            patch.object(sync, "fetch_rules", side_effect=[self.before, ToolError("refresh failed")]),
            patch.object(sync, "load_rules", return_value=self.rules),
            patch.object(sync, "kibana_client", return_value=object()),
            patch.object(sync, "import_rules") as importer,
            patch.dict(os.environ, {"KIBANA_URL": "https://kibana.example"}, clear=True),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(ToolError, "refresh failed"):
                sync.main(["push", "elastic", "--rules-dir", str(self.root / "rules"), "--profile", str(self.profile), "--force"])
        importer.assert_not_called()


class PullDirectoryTests(unittest.TestCase):
    def test_destination_order(self):
        root = Path("/rules")
        self.assertEqual(sync.pull_directory(None, Config(pull_directory=root / "pulled")), root / "pulled")
        self.assertEqual(sync.pull_directory(None, Config(rule_dirs=(root / "one",))), root / "one" / "pulled")
        with patch.object(Path, "cwd", return_value=Path("/work")):
            self.assertEqual(sync.pull_directory("new", Config(pull_directory=root)), Path("/work/new"))
        with self.assertRaisesRegex(ToolError, "set pull_directory"):
            sync.pull_directory(None, Config(rule_dirs=(root / "one", root / "two")))


if __name__ == "__main__":
    unittest.main()
