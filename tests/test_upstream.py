import hashlib
import io
import os
import subprocess
import tarfile
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import date
from pathlib import Path
from unittest.mock import patch

import sync
from detection_tooling import ToolError, upstream
from detection_tooling.config import UpstreamConfig, load_config
from detection_tooling.upstream import publish, pull, unpack_et_open


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.archive = self.root / "et.tar.gz"

    def archive_with(self, entries):
        with tarfile.open(self.archive, "w:gz") as archive:
            for name, content, kind in entries:
                member = tarfile.TarInfo(name)
                member.type = kind
                if kind == tarfile.REGTYPE:
                    member.size = len(content)
                    archive.addfile(member, io.BytesIO(content))
                else:
                    member.linkname = "outside"
                    archive.addfile(member)
        return self.archive

    def test_preserves_category_files_support_files_and_disabled_rules(self):
        content = b'alert tcp any any -> any any (sid:1;)\n# alert tcp any any -> any any (sid:2;)\n'
        self.archive_with([
            ("rules/", b"", tarfile.DIRTYPE),
            ("rules/emerging-test.rules", content, tarfile.REGTYPE),
            ("rules/LICENSE", b"license", tarfile.REGTYPE),
            ("rules/classification.config", b"config", tarfile.REGTYPE),
        ])
        destination = self.root / "unpacked"
        self.assertEqual(unpack_et_open(self.archive, destination), 1)
        self.assertEqual((destination / "emerging-test.rules").read_bytes(), content)
        self.assertEqual((destination / "LICENSE").read_text(), "license")

    def test_rejects_unsafe_paths_links_duplicates_and_empty_rulesets(self):
        cases = [
            [("rules/../../outside", b"bad", tarfile.REGTYPE)],
            [("/rules/absolute.rules", b"bad", tarfile.REGTYPE)],
            [("rules/.git/config", b"bad", tarfile.REGTYPE)],
            [("rules/link", b"", tarfile.SYMTYPE)],
            [("rules/link", b"", tarfile.LNKTYPE)],
            [("rules/fifo", b"", tarfile.FIFOTYPE)],
            [("other/rule.rules", b"bad", tarfile.REGTYPE)],
            [("rules/a.rules", b"first", tarfile.REGTYPE), ("rules/a.rules", b"second", tarfile.REGTYPE)],
            [("rules/a.rules", b"", tarfile.REGTYPE)],
            [("rules/LICENSE", b"license", tarfile.REGTYPE)],
        ]
        for index, entries in enumerate(cases):
            with self.subTest(entries=entries):
                self.archive_with(entries)
                with self.assertRaises(ToolError):
                    unpack_et_open(self.archive, self.root / f"unpacked-{index}")
        self.assertFalse((self.root / "outside").exists())

    def test_rejects_oversized_and_corrupt_archives(self):
        self.archive_with([("rules/a.rules", b"12345", tarfile.REGTYPE)])
        with patch.object(upstream, "MAX_EXTRACTED", 4), self.assertRaisesRegex(ToolError, "expanded limit"):
            unpack_et_open(self.archive, self.root / "unpacked")
        self.archive.write_bytes(b"not a gzip tar archive")
        with self.assertRaisesRegex(ToolError, "invalid ET Open"):
            unpack_et_open(self.archive, self.root / "unpacked")


class UpstreamConfigTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / "config.yml"

    def config(self, content):
        self.path.write_text("upstream:\n" + textwrap.indent(content, "  "))
        return load_config(str(self.path)).upstream

    def test_defaults_and_config_relative_paths(self):
        config = self.config("suricata: {}\nelastic: {}\npublish: {}\n")
        self.assertEqual(config.suricata_directory, self.root / "rules/suricata/et-open")
        self.assertEqual(config.elastic_submodule, self.root / "external/elastic/detection-rules")
        self.assertIsNone(config.repository)
        self.assertIsNone(config.branch)
        self.assertTrue(config.suricata_enabled)
        self.assertFalse(self.config("suricata: {enabled: false}").suricata_enabled)
        self.assertEqual(self.config("publish: {branch: rules/configured}").branch, "rules/configured")
        self.assertEqual(self.config("publish:\n  repository: ../rules.git\n").repository,
                         str((self.root.parent / "rules.git").resolve()))
        for url in ("git@example.org:rules.git", "https://example.org/rules.git"):
            self.assertEqual(self.config(f"publish:\n  repository: {url}\n").repository, url)

    def test_rejects_invalid_or_overlapping_settings(self):
        cases = [
            "[]", "unknown: true", "publish: []", "publish: {repository: false}",
            "suricata: {unknown: 1}", "suricata: {url: 'http://example.org/et.tar.gz'}",
            "publish: {suricata_directory: ../outside}",
            "publish: {suricata_directory: /outside}",
            "publish: {suricata_directory: .}",
            "publish: {suricata_directory: .git/objects}",
            "publish: {suricata_directory: rules, elastic_directory: rules/elastic}",
            "publish: {suricata_directory: rules/et, elastic_directory: rules}",
            "publish: {suricata_directory: rules, elastic_directory: rules}",
            "publish: {base_branch: 123}", "publish: {repository: ''}", "[invalid",
            "suricata: {enabled: 'false'}", "suricata: {enabled: null}", "suricata: {enabled: 0}",
            "publish: {branch: false}", "publish: {branch: ''}",
            "suricata: {enabled: false}\npublish: {suricata_directory: elastic/suricata}",
        ]
        for content in cases:
            with self.subTest(content=content), self.assertRaises(ToolError):
                self.config(content)

    def test_cli_requires_publish_for_publish_options(self):
        for option in ("--no-push", "--dry-run", "--branch=update/test"):
            with redirect_stdout(io.StringIO()), patch("sys.stderr", io.StringIO()):
                with self.assertRaises(SystemExit):
                    sync.parse_args(["update", option])
        self.assertTrue(sync.parse_args(["update", "--publish", "--dry-run"]).dry_run)
        self.assertEqual(sync.parse_args(["pull", "--yes"]).command, "pull")
        self.assertTrue(sync.parse_args(["push", "--dry-run"]).dry_run)


class GitWorkflowTests(unittest.TestCase):
    """Exercise real commits, submodule fetches and pushes against disposable Git repositories."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        environment = patch.dict(os.environ, {
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "file",
            "GIT_AUTHOR_NAME": "Rule updater test", "GIT_AUTHOR_EMAIL": "updater@example.test",
            "GIT_COMMITTER_NAME": "Rule updater test", "GIT_COMMITTER_EMAIL": "updater@example.test",
        })
        environment.start()
        self.addCleanup(environment.stop)
        self.tooling, self.elastic, self.target = (self.root / name for name in ("tooling", "elastic", "target"))
        for repository in (self.tooling, self.elastic, self.target):
            repository.mkdir()
            self.git(repository, "init", "-b", "main")
        (self.tooling / ".gitignore").write_text("/rules/\n/.cache/\n")
        (self.tooling / "README.md").write_text("tooling")
        (self.target / "README.md").write_text("deployment repo")
        custom = self.target / "suricata/custom.rules"
        custom.parent.mkdir()
        custom.write_text("custom rule")
        for name in upstream.ELASTIC_RULE_DIRS:
            directory = self.elastic / name
            directory.mkdir()
            (directory / "test.toml").write_text(f"# {name}: old revision\n")
        (self.elastic / "LICENSE.txt").write_text("Elastic license")
        (self.elastic / "NOTICE.txt").write_text("Elastic notice")
        self.commit(self.elastic)
        self.git(self.tooling, "submodule", "add", str(self.elastic), "external/elastic/detection-rules")
        self.commit(self.tooling)
        self.git(self.tooling, "remote", "add", "origin", "git@example.test:tooling.git")
        self.commit(self.target)
        self.remote = self.root / "rules.git"
        self.git(self.root, "clone", "--bare", str(self.target), str(self.remote))
        self.submodule = self.tooling / "external/elastic/detection-rules"
        self.config = UpstreamConfig(
            suricata_directory=self.tooling / "rules/suricata/et-open",
            elastic_submodule=self.submodule, repository=str(self.remote),
        )
        patcher = patch.object(upstream, "TOOL_ROOT", self.tooling)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.output = io.StringIO()
        capture = redirect_stdout(self.output)
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)
        self.tooling_head = self.git(self.tooling, "rev-parse", "HEAD")
        self.main_head = self.git(self.remote, "rev-parse", "main")

    @staticmethod
    def git(repository, *args):
        return subprocess.run(["git", "-C", str(repository), *args], check=True,
                              text=True, capture_output=True).stdout.strip()

    def commit(self, repository):
        self.git(repository, "add", "-A")
        self.git(repository, "commit", "-m", "Fixture")

    def seed_local_rules(self):
        self.config.suricata_directory.mkdir(parents=True)
        (self.config.suricata_directory / "emerging-test.rules").write_text("upstream rule\n")

    def fake_download(self, url, target):
        with tarfile.open(target, "w:gz") as archive:
            content = b"new ET rules\n"
            member = tarfile.TarInfo("rules/emerging-test.rules")
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
        return hashlib.sha256(target.read_bytes()).hexdigest()

    def write_config(self):
        path = self.tooling / "config.yml"
        path.write_text(
            "# These Kibana rule dirs are not needed by upstream commands.\n"
            "rule_dirs: [missing-custom-rules]\n"
            "upstream:\n"
            f"  suricata:\n    enabled: {str(self.config.suricata_enabled).lower()}\n"
            "    directory: rules/suricata/et-open\n"
            "  elastic:\n    submodule: external/elastic/detection-rules\n"
            f"  publish:\n    repository: {self.remote}\n"
            f"    branch: {self.config.branch or 'null'}\n"
        )
        return path

    def test_pull_refreshes_et_open_and_submodule_without_committing_tooling(self):
        self.seed_local_rules()
        (self.config.suricata_directory / "retired.rules").write_text("retired")
        (self.elastic / "rules/new.toml").write_text("# new rule\n")
        self.commit(self.elastic)
        with patch.object(upstream, "download_archive", side_effect=self.fake_download):
            pull(self.config)
        self.assertEqual((self.config.suricata_directory / "emerging-test.rules").read_text(), "new ET rules\n")
        self.assertFalse((self.config.suricata_directory / "retired.rules").exists())
        self.assertEqual(self.git(self.submodule, "rev-parse", "HEAD"), self.git(self.elastic, "rev-parse", "HEAD"))
        self.assertEqual(self.git(self.tooling, "rev-parse", "HEAD"), self.tooling_head)
        self.assertEqual(self.git(self.tooling, "ls-files", "rules"), "")

    def test_pull_aborts_for_dirty_submodule_without_downloading(self):
        (self.submodule / "rules/test.toml").write_text("local edit")
        with patch.object(upstream, "download_archive") as download, self.assertRaisesRegex(ToolError, "local changes"):
            pull(self.config)
        download.assert_not_called()

    def test_invalid_archive_preserves_existing_rules(self):
        self.seed_local_rules()
        def invalid(url, target):
            target.write_bytes(b"invalid download")
            return "checksum"
        with patch.object(upstream, "download_archive", side_effect=invalid), self.assertRaises(ToolError):
            pull(self.config)
        self.assertEqual((self.config.suricata_directory / "emerging-test.rules").read_text(), "upstream rule\n")

    def test_download_directory_must_be_ignored_and_cannot_be_symlinked(self):
        with self.assertRaisesRegex(ToolError, "gitignored"):
            pull(replace(self.config, suricata_directory=self.tooling / "downloads"))
        (self.tooling / "rules").symlink_to(self.target, target_is_directory=True)
        with self.assertRaisesRegex(ToolError, "symlink"):
            pull(self.config)

    def test_publish_creates_verified_branch_with_both_sources_and_preserves_custom_rules(self):
        self.seed_local_rules()
        publish(self.config, branch="rules/test")
        self.assertEqual(self.git(self.remote, "rev-parse", "main"), self.main_head)
        files = self.git(self.remote, "ls-tree", "-r", "--name-only", "rules/test").splitlines()
        self.assertIn("suricata/et-open/emerging-test.rules", files)
        self.assertIn("elastic/rules/test.toml", files)
        self.assertIn("elastic/rules_building_block/test.toml", files)
        self.assertIn("elastic/LICENSE.txt", files)
        self.assertIn("elastic/NOTICE.txt", files)
        self.assertEqual(self.git(self.remote, "show", "rules/test:suricata/custom.rules"), "custom rule")
        self.assertEqual(self.git(self.tooling, "rev-parse", "HEAD"), self.tooling_head)
        self.assertEqual(self.git(self.tooling, "branch", "--show-current"), "main")
        self.assertIn("Pushed and verified rules/test", self.output.getvalue())
        self.assertFalse(list((self.tooling / ".cache/rule-updates").iterdir()))

    def test_repeat_update_creates_no_empty_commit_or_branch(self):
        self.seed_local_rules()
        publish(self.config, branch="rules/first")
        self.git(self.remote, "update-ref", "refs/heads/main", "refs/heads/rules/first")
        publish(self.config, branch="rules/unchanged")
        publish(self.config, branch="rules/first")
        self.assertEqual(self.git(self.remote, "for-each-ref", "--format=%(refname)", "refs/heads/rules/unchanged"), "")
        self.assertIn("already current", self.output.getvalue())

    def test_dry_run_creates_no_branch_or_commit_and_no_push_retains_checkout(self):
        self.seed_local_rules()
        publish(self.config, branch="rules/dry-run", dry_run=True)
        self.assertEqual(self.git(self.remote, "for-each-ref", "--format=%(refname)", "refs/heads/rules/"), "")
        self.assertFalse(list((self.tooling / ".cache/rule-updates").iterdir()))
        publish(self.config, branch="rules/local", no_push=True)
        checkouts = list((self.tooling / ".cache/rule-updates").glob("*/repository"))
        self.assertEqual(len(checkouts), 1)
        self.assertEqual(self.git(checkouts[0], "branch", "--show-current"), "rules/local")
        self.assertEqual(self.git(self.remote, "for-each-ref", "--format=%(refname)", "refs/heads/rules/"), "")

    def test_removes_retired_upstream_files_but_not_custom_rules(self):
        self.seed_local_rules()
        publish(self.config, branch="rules/first")
        self.git(self.remote, "update-ref", "refs/heads/main", "refs/heads/rules/first")
        (self.config.suricata_directory / "emerging-test.rules").unlink()
        (self.config.suricata_directory / "replacement.rules").write_text("replacement")
        publish(self.config, branch="rules/second")
        files = self.git(self.remote, "ls-tree", "-r", "--name-only", "rules/second").splitlines()
        self.assertNotIn("suricata/et-open/emerging-test.rules", files)
        self.assertIn("suricata/et-open/replacement.rules", files)
        self.assertIn("suricata/custom.rules", files)

    def test_refuses_existing_branch_and_retains_checkout_on_push_failure(self):
        self.seed_local_rules()
        publish(self.config, branch="rules/existing")
        head = self.git(self.remote, "rev-parse", "rules/existing")
        with self.assertRaisesRegex(ToolError, "already exists"):
            publish(self.config, branch="rules/existing")
        self.assertEqual(self.git(self.remote, "rev-parse", "rules/existing"), head)
        hook = self.remote / "hooks/pre-receive"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        with self.assertRaisesRegex(ToolError, "failed"):
            publish(self.config, branch="rules/rejected")
        retained = list((self.tooling / ".cache/rule-updates").glob("*/repository"))
        self.assertTrue(any(self.git(path, "branch", "--show-current") == "rules/rejected" for path in retained))
        self.assertEqual(self.git(self.remote, "for-each-ref", "--format=%(refname)", "refs/heads/rules/rejected"), "")

    def test_rejects_tooling_destination_placeholder_and_base_branch(self):
        for repository in (None, str(self.tooling), str(self.tooling / ".git"),
                           "git@example.test:tooling.git", "https://example.test/tooling.git"):
            with self.subTest(repository=repository), self.assertRaises(ToolError):
                publish(replace(self.config, repository=repository))
        self.seed_local_rules()
        with self.assertRaisesRegex(ToolError, "must differ"):
            publish(self.config, branch="main")

    def test_branch_created_during_push_is_never_overwritten(self):
        self.seed_local_rules()
        original_git = upstream.git
        def create_branch_before_push(repository, *args, **kwargs):
            if args[0] == "push":
                self.git(self.remote, "update-ref", "refs/heads/rules/race", self.main_head)
            return original_git(repository, *args, **kwargs)
        with patch.object(upstream, "git", side_effect=create_branch_before_push):
            with self.assertRaisesRegex(ToolError, "failed"):
                publish(self.config, branch="rules/race")
        self.assertEqual(self.git(self.remote, "rev-parse", "rules/race"), self.main_head)

    def test_full_pull_publish_workflow(self):
        config = self.write_config()
        with patch.object(upstream, "download_archive", side_effect=self.fake_download), \
                patch.object(sync, "kibana_client") as kibana:
            self.assertEqual(sync.main([
                "update", "--config", str(config), "--publish", "--branch", "rules/combined",
            ]), 0)
        kibana.assert_not_called()
        self.assertEqual(self.git(self.remote, "show", "rules/combined:suricata/et-open/emerging-test.rules"), "new ET rules")

    def test_suricata_disabled_skips_download_and_preserves_remote_suricata_with_or_without_cache(self):
        existing = self.target / "suricata/et-open/deployed.rules"
        existing.parent.mkdir()
        existing.write_text("keep these deployed Suricata rules")
        self.commit(self.target)
        self.git(self.target, "push", str(self.remote), "main")
        self.config = replace(self.config, suricata_enabled=False)
        (self.elastic / "rules/new.toml").write_text("# newer Elastic rule\n")
        self.commit(self.elastic)
        path = self.write_config()
        with patch.object(upstream, "download_archive") as download:
            self.assertEqual(sync.main(["update", "--config", str(path)]), 0)
        download.assert_not_called()
        self.assertFalse(self.config.suricata_directory.exists())
        self.assertEqual(self.git(self.submodule, "rev-parse", "HEAD"), self.git(self.elastic, "rev-parse", "HEAD"))
        for state in ("missing", "cached"):
            if state == "cached":
                self.seed_local_rules()
                local = self.config.suricata_directory / "emerging-test.rules"
                before = local.read_bytes()
                with patch.object(upstream, "download_archive") as download:
                    pull(self.config)
                download.assert_not_called()
                self.assertEqual(local.read_bytes(), before)
            publish(self.config, branch=f"rules/disabled-{state}")
            self.assertEqual(self.git(self.remote, "rev-parse", f"rules/disabled-{state}:suricata"),
                             self.git(self.remote, "rev-parse", "main:suricata"))
            self.assertEqual(self.git(self.remote, "show", f"rules/disabled-{state}:elastic/rules/new.toml"),
                             "# newer Elastic rule")
            message = self.git(self.remote, "log", "-1", "--format=%B", f"rules/disabled-{state}")
            self.assertIn("Update Elastic rules", message)
            self.assertNotIn("ET Open source", message)

    def test_branch_name_uses_cli_then_config_then_local_calendar_date(self):
        self.seed_local_rules()
        self.config = replace(self.config, branch="rules/configured")
        path = self.write_config()
        self.assertEqual(sync.main(["publish", "--config", str(path)]), 0)
        self.assertEqual(sync.main(["publish", "--config", str(path), "--branch", "rules/cli"]), 0)
        with patch.object(upstream, "date") as calendar:
            calendar.today.return_value = date(2026, 11, 9)
            publish(replace(self.config, branch=None))
        for branch in ("rules/configured", "rules/cli", "update-2026-11-09"):
            self.assertTrue(self.git(self.remote, "rev-parse", f"refs/heads/{branch}"))

    def test_environment_config_resolves_parent_paths_inside_tooling(self):
        directory = self.tooling / "environments"
        directory.mkdir()
        path = directory / "lab.yml"
        path.write_text(
            "upstream:\n"
            "  suricata:\n    directory: ../rules/suricata/et-open\n"
            "  elastic:\n    submodule: ../external/elastic/detection-rules\n"
        )
        with patch.object(upstream, "download_archive", side_effect=self.fake_download):
            self.assertEqual(sync.main(["update", "--config", str(path)]), 0)
        self.assertEqual((self.config.suricata_directory / "emerging-test.rules").read_text(), "new ET rules\n")


if __name__ == "__main__":
    unittest.main()
