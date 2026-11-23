import base64
import io
import json
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import date
from pathlib import Path
from unittest.mock import patch

import sync
from detection_tooling import ELASTIC_ROOT, UPSTREAM_LOCK, ToolError, cli, upstream
from detection_tooling import config as config_module
from detection_tooling.config import UpstreamConfig, load_config
from detection_tooling.upstream import publish, pull
from detection_tooling.workspace import Workspace


class UpstreamConfigTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / "config.yml"

    def config(self, content):
        self.path.write_text("upstream:\n" + textwrap.indent(content, "  "))
        return load_config(str(self.path), workspace=Workspace(self.root)).upstream

    def test_ignore_ssl_errors_follows_the_config_file_then_the_environment(self):
        def ignored(text, environment):
            self.path.write_text(text)
            with patch.dict(os.environ, {"IGNORE_SSL_ERRORS": environment}):
                return load_config(str(self.path), validate_rule_dirs=False).upstream.ignore_ssl_errors
        self.assertFalse(ignored("upstream: {}\n", ""))
        self.assertTrue(ignored("upstream: {}\n", "true"))
        self.assertTrue(ignored("ignore_ssl_errors: true\n", ""))
        self.assertFalse(ignored("ignore_ssl_errors: false\n", "true"))  # the config file wins, as everywhere else

    def test_defaults_and_config_relative_paths(self):
        config = self.config("elastic: {}\npublish: {}\n")
        # The checkouts and the lock are fixed: one checkout per Elastic version, named after its branch.
        self.assertEqual((config.elastic_root, config.elastic_lock), (self.root / "external/elastic", self.root / "upstream.lock"))
        self.assertEqual(self.config("elastic: {version: '9.5'}").elastic_directory,
                         self.root / "external/elastic/detection-rules-9.5")
        with patch.object(config_module, "DEFAULT_ELASTIC_BRANCH", "main"):
            self.assertEqual(config.elastic_branch, "main")  # no version: upstream's default branch
            self.assertEqual(config.elastic_directory, self.root / "external/elastic/detection-rules-main")
        self.assertEqual(config.elastic_repository, "https://github.com/elastic/detection-rules.git")
        self.assertEqual(self.config("elastic:\n  repository: ../mirror/detection-rules.git\n").elastic_repository,
                         str((self.root.parent / "mirror/detection-rules.git").resolve()))
        for url in ("git@gitlab.example.org:mirror/detection-rules.git", "https://gitlab.example.org/mirror/dr.git"):
            self.assertEqual(self.config(f"elastic:\n  repository: {url}\n").elastic_repository, url)
        self.assertIsNone(config.repository)
        self.assertIsNone(config.branch)
        self.assertIsNone(config.elastic_version)
        self.assertEqual((config.token_env, config.username), ("GIT_PAT", "x-access-token"))
        custom = self.config("publish: {token_env: ACME_GIT_PAT, username: svc-rules}")
        self.assertEqual((custom.token_env, custom.username), ("ACME_GIT_PAT", "svc-rules"))
        self.assertEqual(self.config("elastic: {version: '9.5'}").elastic_version, "9.5")
        self.assertEqual(self.config("elastic: {version: ' 8.19 '}").elastic_version, "8.19")
        self.assertEqual(self.config("publish: {branch: rules/configured}").branch, "rules/configured")
        self.assertEqual(self.config("publish:\n  repository: ../rules.git\n").repository,
                         str((self.root.parent / "rules.git").resolve()))
        for url in ("git@example.org:rules.git", "https://example.org/rules.git"):
            self.assertEqual(self.config(f"publish:\n  repository: {url}\n").repository, url)

    def test_rejects_invalid_and_removed_settings(self):
        cases = [
            "[]", "unknown: true", "publish: []", "publish: {repository: false}",
            "suricata: {}", "suricata: {enabled: false}",
            "publish: {suricata_directory: old/path}",
            "publish: {elastic_directory: ../outside}", "publish: {elastic_directory: /outside}",
            "publish: {elastic_directory: .}", "publish: {elastic_directory: .git/objects}",
            "publish: {elastic_directory: 'rules\\elastic'}",
            "publish: {base_branch: 123}", "publish: {repository: ''}", "[invalid",
            "publish: {branch: false}", "publish: {branch: ''}",
            # Unquoted versions are YAML numbers (9.10 would become 9.1); only MAJOR.MINOR text is a branch.
            "elastic: {version: 9.5}", "elastic: {version: 9.10}", "elastic: {version: '9'}",
            "elastic: {version: '9.5.1'}", "elastic: {version: main}", "elastic: {version: ''}",
            "elastic: {version: false}", "elastic: {unknown: 1}",
            # The checkout location is fixed now; the old submodule setting is refused with a pointer.
            "elastic: {submodule: external/elastic/detection-rules}",
            # The checkout holds code the scripts run, so unauthenticated transports are refused.
            "elastic: {repository: 'http://example.org/detection-rules.git'}",
            "elastic: {repository: 'git://example.org/detection-rules.git'}", "elastic: {repository: ''}",
            # token_env names the variable; pasting the token itself there must be refused.
            "publish: {token_env: ''}", "publish: {token_env: 'has space'}", "publish: {token_env: 9TOKEN}",
            "publish: {token_env: ghp_abc123-token}", "publish: {token_env: 5}", "publish: {token: abc}",
            "publish: {token_env: ghp_0123456789abcdefghijABCDEFGHIJ012345}",
            "publish: {token_env: github_pat_11AAAAAAA0abcdef}", "publish: {token_env: glpat-abcdefghij}",
            "publish: {username: 'a:b'}", "publish: {username: 'a b'}", "publish: {username: ''}",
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
        self.assertTrue(sync.parse_args(["push", "elastic", "--dry-run"]).dry_run)

    def test_the_old_submodule_setting_explains_what_to_do(self):
        with self.assertRaisesRegex(ToolError, "upstream.elastic.submodule is no longer used.*remove the setting"):
            self.config("elastic: {submodule: external/elastic/detection-rules}")

    def parse_error(self, *argv):
        """Run the parser expecting an exit; returns the exit code and what it printed to stderr."""
        errors = io.StringIO()
        with redirect_stdout(io.StringIO()), patch("sys.stderr", errors), self.assertRaises(SystemExit) as raised:
            sync.parse_args(list(argv))
        return raised.exception.code, errors.getvalue()

    def test_update_and_push_default_to_elastic_and_keep_the_explicit_elastic_target(self):
        for command in ("update", "push"):
            self.assertEqual(sync.parse_args([command]).command, command)
            self.assertEqual(sync.parse_args([command, "elastic"]).target, "elastic")
            for target in ("suricata", "all", "kibana"):
                code, text = self.parse_error(command, target)
                self.assertEqual(code, 2)
                self.assertIn(f"invalid choice: {target!r}", text)

    def test_commands_accept_options_without_a_target(self):
        self.assertTrue(sync.parse_args(["push", "--dry-run"]).dry_run)
        self.assertTrue(sync.parse_args(["update", "--publish"]).publish)
        self.assertEqual(sync.parse_args(["publish"]).command, "publish")

    def test_push_rejects_git_publication_options(self):
        for option in (["--branch", "rules/test"], ["--no-push"]):
            code, text = self.parse_error("push", "elastic", *option)
            self.assertEqual(code, 2)
            self.assertIn("unrecognized arguments", text)


class LockFileTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "upstream.lock"

    def test_one_pin_per_branch_in_version_order(self):
        self.assertEqual(upstream.read_lock(self.path), {})
        self.assertTrue(upstream.write_lock(self.path, "9.5", "a" * 40))
        self.assertTrue(upstream.write_lock(self.path, "main", "c" * 64))  # SHA-256 repositories too
        self.assertTrue(upstream.write_lock(self.path, "9.10", "b" * 40))
        self.assertFalse(upstream.write_lock(self.path, "9.5", "a" * 40))  # nothing to change
        self.assertEqual(upstream.read_lock(self.path), {"9.5": "a" * 40, "9.10": "b" * 40, "main": "c" * 64})
        self.assertEqual(list(json.loads(self.path.read_text())["elastic"]), ["9.5", "9.10", "main"])
        upstream.write_lock(self.path, "9.5", "d" * 40)  # moving one pin keeps the others
        self.assertEqual(upstream.read_lock(self.path)["9.10"], "b" * 40)

    def test_rejects_malformed_lock_files(self):
        commit = "a" * 40
        for text in ("", "not json", "[]", "{}", '{"elastic": []}', '{"elastic": {"9.5": "abc123"}}',
                     f'{{"elastic": {{"9.5": "{commit.upper()}"}}}}', f'{{"elastic": {{"": "{commit}"}}}}',
                     f'{{"elastic": {{"9.5": {{"commit": "{commit}"}}}}}}'):
            with self.subTest(text=text):
                self.path.write_text(text)
                with self.assertRaises(ToolError):
                    upstream.read_lock(self.path)

    def test_the_lock_file_is_valid(self):
        if not UPSTREAM_LOCK.is_file():
            self.skipTest("this checkout has no upstream.lock; the first command that needs Elastic pins one")
        self.assertTrue(upstream.read_lock(UPSTREAM_LOCK))


class RequirementsTests(unittest.TestCase):
    def test_reports_missing_and_mismatched_packages_only(self):
        problems = upstream.unmet_requirements([
            "PyYAML", "packaging>=1", "PyYAML<1", "surely-not-an-installed-package==1.0",
            "pywin32 ; platform_system=='Windows' and platform_system=='Plan9'",
        ])
        self.assertEqual(len(problems), 2)
        self.assertRegex(problems[0], r"^PyYAML \S+ is installed, needs <1$")
        self.assertEqual(problems[1], "surely-not-an-installed-package isn't installed (needs ==1.0)")


class RemoteAccessTests(unittest.TestCase):
    """The token and the TLS setting for the rules repository: scoped to its URL, in Git's environment only."""

    TOKEN = "ghp_exampleTokenValue1234567890"
    URL = "https://git.example.test/org/rules.git"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        # Real Git URL-match probes must not inherit the checkout's local
        # HTTP settings, including a developer's unrelated TLS preference.
        self.git_directory = directory.name

    def config(self, repository=URL, **settings):
        return UpstreamConfig(repository=repository, **settings)

    def access(self, config=None, token=TOKEN, **environment):
        variables = {"GIT_PAT": token, "GIT_CONFIG_COUNT": "", **environment}
        with patch.dict(os.environ, variables):
            return upstream.remote_access(config or self.config())

    def test_no_token_means_no_credentials(self):
        for token in ("", "   "):
            self.assertIsNone(self.access(token=token))
        self.assertIsNone(upstream.remote_access(UpstreamConfig(repository=None)))

    def test_https_repository_gets_a_basic_authorization_header_scoped_to_its_url(self):
        access = self.access()
        encoded = base64.b64encode(f"x-access-token:{self.TOKEN}".encode()).decode()
        self.assertEqual(access.env, {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.https://git.example.test/org/rules.git.extraHeader",
            "GIT_CONFIG_VALUE_0": f"Authorization: Basic {encoded}",
        })
        self.assertEqual(access.host, "git.example.test")
        self.assertEqual(set(access.secrets), {self.TOKEN, encoded})

    def test_user_name_setting_and_url_details(self):
        access = self.access(self.config("https://someone@git.example.test:8443/org/rules", username="svc"))
        self.assertEqual(access.env["GIT_CONFIG_KEY_0"], "http.https://git.example.test:8443/org/rules.extraHeader")
        self.assertTrue(access.env["GIT_CONFIG_VALUE_0"].endswith(
            base64.b64encode(f"svc:{self.TOKEN}".encode()).decode()))
        self.assertEqual(access.host, "git.example.test:8443")  # user info is never part of the scope

    def test_existing_git_environment_configuration_is_kept(self):
        access = self.access(GIT_CONFIG_COUNT="2")
        self.assertEqual(access.env["GIT_CONFIG_COUNT"], "3")
        self.assertEqual(set(access.env), {"GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_2", "GIT_CONFIG_VALUE_2"})

    def test_token_variable_name_comes_from_the_config(self):
        config = self.config(token_env="ACME_GIT_PAT")
        with patch.dict(os.environ, {"GIT_PAT": "other", "ACME_GIT_PAT": self.TOKEN, "GIT_CONFIG_COUNT": ""}):
            self.assertIn(self.TOKEN, upstream.remote_access(config).secrets)

    def test_only_https_repositories_use_the_token(self):
        for repository in ("git@git.example.test:org/rules.git", "ssh://git@git.example.test/org/rules.git",
                           "http://git.example.test/org/rules.git", "/srv/git/rules.git", "file:///srv/git/rules.git"):
            with self.subTest(repository=repository):
                self.assertIsNone(self.access(self.config(repository)))

    def test_a_token_with_whitespace_is_refused_without_echoing_it(self):
        with self.assertRaises(ToolError) as raised:
            self.access(token="part-one part-two")
        self.assertIn("GIT_PAT", str(raised.exception))
        self.assertNotIn("part-one", str(raised.exception))

    def test_git_scopes_the_header_to_the_repository_url_only(self):
        """Ask real Git which URLs the configured header applies to."""
        access = self.access()
        environment = {**os.environ, **access.env, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

        def header_for(url):
            result = subprocess.run(["git", "config", "--get-urlmatch", "http.extraHeader", url],
                                    env=environment, cwd=self.git_directory, capture_output=True, text=True)
            return result.stdout.strip() if result.returncode == 0 else None

        expected = access.env["GIT_CONFIG_VALUE_0"]
        self.assertEqual(header_for(self.URL), expected)
        self.assertEqual(header_for(self.URL + "/info/refs"), expected)
        self.assertIsNone(header_for("https://git.example.test/org/other.git"))
        self.assertIsNone(header_for("https://elsewhere.example.test/org/rules.git"))
        self.assertIsNone(header_for("https://github.com/elastic/detection-rules.git"))

    def test_ignoring_ssl_errors_turns_verification_off_for_the_repository_only(self):
        access = self.access(self.config(ignore_ssl_errors=True), token="")
        self.assertEqual(access.env, {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.https://git.example.test/org/rules.git.sslVerify",
            "GIT_CONFIG_VALUE_0": "false",
        })
        self.assertFalse(access.verify_tls)
        self.assertFalse(access.token)
        self.assertEqual(access.secrets, ())
        self.assertIsNone(self.access(self.config(ignore_ssl_errors=False), token=""))  # verifying is the default

    def test_a_token_and_ignored_ssl_errors_combine_after_existing_git_configuration(self):
        access = self.access(self.config(ignore_ssl_errors=True), GIT_CONFIG_COUNT="1")
        self.assertEqual(access.env["GIT_CONFIG_COUNT"], "3")
        scope = "http.https://git.example.test/org/rules.git"
        self.assertEqual({access.env["GIT_CONFIG_KEY_1"], access.env["GIT_CONFIG_KEY_2"]},
                         {f"{scope}.extraHeader", f"{scope}.sslVerify"})
        self.assertTrue(access.token)
        self.assertFalse(access.verify_tls)

    def test_ssl_errors_are_only_ignored_for_https_repositories(self):
        for repository in ("git@git.example.test:org/rules.git", "ssh://git@git.example.test/org/rules.git",
                           "http://git.example.test/org/rules.git", "/srv/git/rules.git"):
            with self.subTest(repository=repository):
                self.assertIsNone(self.access(self.config(repository, ignore_ssl_errors=True), token=""))

    def test_git_scopes_tls_verification_to_the_repository_url_only(self):
        access = self.access(self.config(ignore_ssl_errors=True), token="")
        environment = {**os.environ, **access.env, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

        def verify_for(url):
            result = subprocess.run(["git", "config", "--get-urlmatch", "http.sslVerify", url],
                                    env=environment, cwd=self.git_directory, capture_output=True, text=True)
            return result.stdout.strip() if result.returncode == 0 else None

        self.assertEqual(verify_for(self.URL), "false")
        self.assertEqual(verify_for(self.URL + "/info/refs"), "false")
        self.assertIsNone(verify_for("https://git.example.test/org/other.git"))
        self.assertIsNone(verify_for("https://github.com/elastic/detection-rules.git"))

    def test_git_passes_credentials_in_the_environment_and_scrubs_them_from_errors(self):
        access = self.access()
        failure = subprocess.CompletedProcess(
            [], 128, stdout="", stderr=f"fatal: bad {access.secrets[0]} / {access.secrets[1]} for the remote")
        with patch.object(upstream.subprocess, "run", return_value=failure) as run:
            with self.assertRaises(ToolError) as raised:
                upstream.git(Path("/tmp"), "push", "origin", access=access)
        sent = run.call_args.kwargs["env"]
        self.assertEqual(sent["GIT_CONFIG_VALUE_0"], access.env["GIT_CONFIG_VALUE_0"])
        self.assertEqual(sent["GIT_TERMINAL_PROMPT"], "0")
        command = " ".join(run.call_args.args[0])
        for secret in access.secrets:
            self.assertNotIn(secret, command)  # never on the command line
            self.assertNotIn(secret, str(raised.exception))
        self.assertIn("***", str(raised.exception))
        # Without access nothing extra is added to the environment.
        with patch.dict(os.environ, {"GIT_CONFIG_COUNT": "", "GIT_CONFIG_KEY_0": "", "GIT_CONFIG_VALUE_0": ""}):
            for name in ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"):
                del os.environ[name]
            with patch.object(upstream.subprocess, "run", return_value=failure) as run, self.assertRaises(ToolError):
                upstream.git(Path("/tmp"), "push", "origin")
        self.assertNotIn("GIT_CONFIG_VALUE_0", run.call_args.kwargs["env"])

    def test_certificate_hints_offer_trusting_the_ca_before_skipping_verification(self):
        config = self.config()
        url = "fatal: unable to access 'https://git.example.test/org/rules.git/': "
        tls = url + "SSL certificate OpenSSL verify result: self-signed certificate (18)"  # as printed by current Git
        for access in (None, self.access()):
            hint = upstream.remote_hint(config, access, tls)
            self.assertIn("GIT_SSL_CAINFO", hint)
            self.assertIn("IGNORE_SSL_ERRORS=true", hint)
        for wording in (url + "SSL certificate problem: unable to get local issuer certificate",
                        "server certificate verification failed. CAfile: /etc/ssl/certs/ca-certificates.crt",
                        url + "OpenSSL: certificate verify failed"):
            with self.subTest(wording=wording):
                self.assertIn("IGNORE_SSL_ERRORS=true", upstream.remote_hint(config, None, wording))
        # An unrelated TLS failure (a dropped connection) is not a certificate problem.
        self.assertEqual(upstream.remote_hint(config, None, url + "OpenSSL SSL_read: unexpected eof while reading"), "")
        # Nothing to suggest when verification is already off, or when TLS isn't involved.
        ignoring = self.config(ignore_ssl_errors=True)
        self.assertEqual(upstream.remote_hint(ignoring, self.access(ignoring, token=""), tls), "")
        self.assertEqual(upstream.remote_hint(self.config("git@git.example.test:org/rules.git"), None, tls), "")

    def test_authentication_hints(self):
        config = self.config()
        access = self.access()
        needs = "fatal: could not read Username for 'https://git.example.test': terminal prompts disabled"
        self.assertIn("GIT_PAT in .env", upstream.remote_hint(config, None, needs))
        self.assertIn("rejected or can't write", upstream.remote_hint(config, access, "fatal: Authentication failed"))
        self.assertIn("rejected or can't write", upstream.remote_hint(config, access, "The requested URL returned error: 403"))
        # No hint for unrelated failures, or for repositories where a token could not apply anyway.
        self.assertEqual(upstream.remote_hint(config, access, "fatal: Could not resolve host"), "")
        self.assertEqual(upstream.remote_hint(config, None, "fatal: Could not resolve host"), "")
        self.assertEqual(upstream.remote_hint(self.config("git@git.example.test:org/rules.git"), None, needs), "")


class GitWorkflowTests(unittest.TestCase):
    """Exercise real commits, Elastic fetches and pushes against disposable Git repositories."""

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
        (self.tooling / ".gitignore").write_text("/rules/\n/.cache/\n/external/\n")
        (self.tooling / "README.md").write_text("tooling")
        (self.tooling / "requirements.txt").write_text("PyYAML\n")
        (self.target / "README.md").write_text("deployment repo")
        custom = self.target / "custom/test.toml"
        custom.parent.mkdir()
        custom.write_text("custom rule")
        for name in upstream.ELASTIC_RULE_DIRS:
            directory = self.elastic / name
            directory.mkdir()
            (directory / "test.toml").write_text(f"# {name}: old revision\n")
        (self.elastic / "detection_rules").mkdir()
        (self.elastic / "detection_rules/__init__.py").write_text("")
        self.write_elastic_dependencies(['"PyYAML"'])
        (self.elastic / "LICENSE.txt").write_text("Elastic license")
        (self.elastic / "NOTICE.txt").write_text("Elastic notice")
        self.commit(self.elastic)
        self.commit(self.tooling)
        self.git(self.tooling, "remote", "add", "origin", "git@example.test:tooling.git")
        self.commit(self.target)
        self.remote = self.root / "rules.git"
        self.git(self.root, "clone", "--bare", str(self.target), str(self.remote))
        self.elastic_root = self.tooling / "external/elastic"
        self.lock = self.tooling / "upstream.lock"
        self.config = UpstreamConfig(
            elastic_root=self.elastic_root, elastic_lock=self.lock,
            elastic_repository=str(self.elastic), repository=str(self.remote),
        )
        # Configs read from files (sync.main) get the same checkouts and lock. The library itself is
        # never loaded from these fixtures: the tests already use the real one.
        for module, name, value in ((upstream, "TOOL_ROOT", self.tooling),
                                    (config_module, "ELASTIC_ROOT", self.elastic_root),
                                    (config_module, "UPSTREAM_LOCK", self.lock),
                                    (config_module, "DEFAULT_ELASTIC_BRANCH", "main"),
                                    (cli, "use_elastic_library", lambda checkout: None),
                                    (cli, "workspace_for", lambda args: Workspace(self.tooling)),
                                    (sync, "workspace_for", lambda args: Workspace(self.tooling))):
            patcher = patch.object(module, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.checkout = self.config.elastic_directory  # for upstream's default branch, main
        self.output = io.StringIO()
        capture = redirect_stdout(self.output)
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)
        # Start as a working checkout does: the Elastic rules fetched and pinned.
        pull(self.config)
        self.reset_output()
        self.first_elastic = self.git(self.elastic, "rev-parse", "HEAD")
        self.tooling_head = self.git(self.tooling, "rev-parse", "HEAD")
        self.main_head = self.git(self.remote, "rev-parse", "main")

    @staticmethod
    def git(repository, *args):
        return subprocess.run(["git", "-C", str(repository), *args], check=True,
                              text=True, capture_output=True).stdout.strip()

    def commit(self, repository):
        self.git(repository, "add", "-A")
        self.git(repository, "commit", "-m", "Fixture")

    def write_elastic_dependencies(self, root):
        """pyproject.toml files as Elastic ships them, with KQL and Kibana referenced by Git URL."""
        for project, dependencies in (("", [*root, '"detection-rules-kql @ git+https://example.test/dr.git#subdirectory=lib/kql"',
                                            '"detection-rules-kibana @ git+https://example.test/dr.git#subdirectory=lib/kibana"']),
                                      ("lib/kql", ['"PyYAML>=5"']), ("lib/kibana", [])):
            path = self.elastic / project / "pyproject.toml"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f'[project]\nname = "x"\ndependencies = [{", ".join(dependencies)}]\n')

    def reset_output(self):
        self.output.seek(0)
        self.output.truncate()

    def checked_out(self, checkout=None):
        return self.git(checkout or self.checkout, "rev-parse", "HEAD")

    def pinned(self):
        return upstream.read_lock(self.lock)

    def new_elastic_commit(self):
        (self.elastic / "rules/new.toml").write_text("# newer Elastic rule\n")
        self.commit(self.elastic)
        return self.git(self.elastic, "rev-parse", "HEAD")

    def assert_no_staging_left(self):
        self.assertFalse([path.name for path in self.elastic_root.iterdir() if path.name.startswith(".")])


    def write_config(self, name="config.yml", version=None, rule_dirs=("missing-custom-rules",)):
        path = self.tooling / name
        version = version or self.config.elastic_version
        path.write_text(
            "# These Kibana rule dirs are not needed by upstream commands.\n"
            f"rule_dirs: {json.dumps(list(rule_dirs))}\n"
            "upstream:\n"
            f"  elastic:\n    repository: {self.elastic}\n"
            + (f'    version: "{version}"\n' if version else "") +
            f"  publish:\n    repository: {self.remote}\n"
            f"    branch: {self.config.branch or 'null'}\n"
        )
        return path

    def test_pull_refreshes_the_elastic_checkout_without_committing_tooling(self):
        newest = self.new_elastic_commit()
        pull(self.config)
        self.assertEqual(self.checkout, self.elastic_root / "detection-rules-main")
        self.assertEqual(self.checked_out(), newest)
        self.assertEqual((self.checkout / "rules/new.toml").read_text(), "# newer Elastic rule\n")
        self.assertEqual(self.git(self.checkout, "rev-parse", "--is-shallow-repository"), "true")
        self.assertEqual(self.pinned(), {"main": newest})
        self.assertIn("Pinned in upstream.lock. Commit upstream.lock so other checkouts use the same rules.",
                      self.output.getvalue())
        self.assertEqual(self.git(self.tooling, "rev-parse", "HEAD"), self.tooling_head)
        self.assertEqual(self.git(self.tooling, "status", "--porcelain"), "?? upstream.lock")
        self.assert_no_staging_left()

    def test_pull_aborts_for_a_modified_elastic_checkout_without_downloading(self):
        for change in ("rules/test.toml", "untracked.txt"):
            with self.subTest(change=change):
                (self.checkout / change).write_text("local edit")
                with patch.object(upstream, "fetch_elastic") as fetch, \
                        self.assertRaisesRegex(ToolError, "local changes; an update would discard them"):
                    pull(self.config)
                fetch.assert_not_called()
                self.git(self.checkout, "checkout", "--", ".")
                (self.checkout / "untracked.txt").unlink(missing_ok=True)

    def test_update_downloads_nothing_when_the_checkout_already_has_the_newest_commit(self):
        with patch.object(upstream, "fetch_elastic") as fetch:
            pull(self.config)
        fetch.assert_not_called()
        self.assertIn("already has the newest commit", self.output.getvalue())
        self.assertIn("upstream.lock already pins it.", self.output.getvalue())


    def test_the_elastic_checkout_must_be_ignored(self):
        (self.tooling / ".gitignore").write_text("/rules/\n/.cache/\n")
        with self.assertRaisesRegex(ToolError, "Elastic checkout must be gitignored"):
            pull(self.config)
        upstream.write_lock(self.lock, "main", self.new_elastic_commit())
        with self.assertRaisesRegex(ToolError, "Elastic checkout must be gitignored"):
            upstream.ensure_checkout(self.config)

    def add_elastic_branch(self, name):
        """Add a version branch whose rule differs from main, then a newer commit on main."""
        self.git(self.elastic, "switch", "-c", name)
        (self.elastic / "rules/test.toml").write_text(f"# {name} rule\n")
        self.commit(self.elastic)
        self.git(self.elastic, "switch", "main")
        (self.elastic / "rules/test.toml").write_text("# main rule\n")
        self.commit(self.elastic)

    def test_each_elastic_version_gets_its_own_checkout_and_pin(self):
        self.add_elastic_branch("9.5")
        main_head, version_head = (self.git(self.elastic, "rev-parse", name) for name in ("main", "9.5"))
        version = replace(self.config, elastic_version="9.5")
        pull(version)
        self.assertEqual(version.elastic_directory, self.elastic_root / "detection-rules-9.5")
        self.assertEqual(self.checked_out(version.elastic_directory), version_head)
        self.assertEqual((version.elastic_directory / "rules/test.toml").read_text(), "# 9.5 rule\n")
        self.assertIn("(branch 9.5)", self.output.getvalue())
        # The checkout and pin of upstream's default branch stay as they were.
        self.assertEqual(self.checked_out(), self.first_elastic)
        self.assertEqual(self.pinned(), {"9.5": version_head, "main": self.first_elastic})
        pull(self.config)
        self.assertEqual(self.checked_out(), main_head)
        self.assertEqual((self.checkout / "rules/test.toml").read_text(), "# main rule\n")
        self.assertEqual(self.pinned(), {"9.5": version_head, "main": main_head})
        self.assertEqual(self.git(self.tooling, "rev-parse", "HEAD"), self.tooling_head)

    def test_configs_with_different_versions_update_only_their_own(self):
        self.add_elastic_branch("9.5")
        lab, prod = self.write_config("lab.yml", version="9.5"), self.write_config("prod.yml")
        self.assertEqual(sync.main(["update", "elastic", "--config", str(lab)]), 0)
        version_checkout = self.elastic_root / "detection-rules-9.5"
        self.assertEqual(self.checked_out(version_checkout), self.git(self.elastic, "rev-parse", "9.5"))
        self.assertEqual(self.checked_out(), self.first_elastic)  # prod's rules didn't move
        self.assertEqual(sync.main(["update", "elastic", "--config", str(prod)]), 0)
        self.assertEqual(self.checked_out(), self.git(self.elastic, "rev-parse", "main"))
        self.assertEqual(self.pinned(), {"9.5": self.git(self.elastic, "rev-parse", "9.5"),
                                         "main": self.git(self.elastic, "rev-parse", "main")})

    def test_pull_follows_new_commits_on_the_configured_version_branch(self):
        self.add_elastic_branch("9.5")
        config = replace(self.config, elastic_version="9.5")
        pull(config)
        self.git(self.elastic, "switch", "9.5")
        (self.elastic / "rules/test.toml").write_text("# 9.5 rule, tuned\n")
        self.commit(self.elastic)
        self.git(self.elastic, "switch", "main")
        pull(config)
        self.assertEqual(self.checked_out(config.elastic_directory), self.git(self.elastic, "rev-parse", "9.5"))
        self.assertEqual(self.pinned()["9.5"], self.git(self.elastic, "rev-parse", "9.5"))

    def test_unknown_elastic_version_fails_and_keeps_the_previous_snapshot(self):
        lock = self.lock.read_text()
        with self.assertRaisesRegex(ToolError, "cannot find Elastic version 9.9"):
            pull(replace(self.config, elastic_version="9.9"))
        self.assertFalse((self.elastic_root / "detection-rules-9.9").exists())
        self.assertEqual(self.lock.read_text(), lock)
        self.assertEqual(self.checked_out(), self.first_elastic)
        self.assert_no_staging_left()

    def test_update_command_uses_the_version_from_the_config_file(self):
        self.add_elastic_branch("9.5")
        self.config = replace(self.config, elastic_version="9.5")
        path = self.write_config()
        self.assertEqual(sync.main(["update", "--config", str(path)]), 0)
        self.assertEqual(self.checked_out(self.config.elastic_directory), self.git(self.elastic, "rev-parse", "9.5"))
        self.assertIn("(branch 9.5)", self.output.getvalue())

    def test_the_pinned_commit_is_fetched_when_the_checkout_lacks_it(self):
        newest = self.new_elastic_commit()
        # Someone else pinned a newer commit; this checkout still has the old rules.
        upstream.write_lock(self.lock, "main", newest)
        self.assertEqual(upstream.ensure_checkout(self.config), self.checkout)
        self.assertEqual(self.checked_out(), newest)
        self.assertTrue((self.checkout / "rules/new.toml").is_file())
        self.assertIn(f"Fetching Elastic main at {newest}", self.output.getvalue())
        # An older pin is fetched by its commit ID, though it is no longer the tip of any branch.
        upstream.write_lock(self.lock, "main", self.first_elastic)
        upstream.ensure_checkout(self.config)
        self.assertEqual(self.checked_out(), self.first_elastic)
        self.assertFalse((self.checkout / "rules/new.toml").exists())
        self.assertEqual(self.pinned(), {"main": self.first_elastic})  # fetching never moves a pin
        self.assert_no_staging_left()
        with patch.object(upstream, "fetch_elastic") as fetch:
            upstream.ensure_checkout(self.config)
        fetch.assert_not_called()

    def test_a_missing_checkout_is_fetched_and_a_bundled_copy_is_trusted(self):
        shutil.rmtree(self.checkout)
        upstream.ensure_checkout(self.config)
        self.assertEqual(self.checked_out(), self.first_elastic)
        # An airgap.py bundle carries no Git metadata; it was checked against the lock when it was packed.
        shutil.rmtree(self.checkout / ".git")
        upstream.write_lock(self.lock, "main", self.new_elastic_commit())
        with patch.object(upstream, "fetch_elastic") as fetch:
            upstream.ensure_checkout(self.config)
            self.lock.unlink()  # a bundle needs no pin either
            upstream.ensure_checkout(self.config)
        fetch.assert_not_called()
        self.assertFalse(self.lock.exists())

    def test_fetching_keeps_local_changes(self):
        upstream.write_lock(self.lock, "main", self.new_elastic_commit())
        (self.checkout / "notes.txt").write_text("my notes")
        with self.assertRaisesRegex(ToolError, "local changes; fetching the pinned commit would discard them"):
            upstream.ensure_checkout(self.config)
        self.assertEqual(self.checked_out(), self.first_elastic)
        self.assertEqual((self.checkout / "notes.txt").read_text(), "my notes")

    def test_without_a_pin_the_checkout_on_disk_is_pinned_without_a_download(self):
        self.new_elastic_commit()  # Elastic moved on; the rules on disk stay
        self.lock.unlink()
        with patch.object(upstream, "fetch_elastic") as fetch:
            self.assertEqual(upstream.ensure_checkout(self.config), self.checkout)
        fetch.assert_not_called()
        self.assertEqual(self.pinned(), {"main": self.first_elastic})
        self.assertIn(f"upstream.lock had no pin for Elastic main; pinned the commit already checked out, "
                      f"{self.first_elastic}. Commit upstream.lock", self.output.getvalue())

    def test_without_a_pin_or_checkout_the_newest_rules_are_fetched_and_pinned(self):
        self.add_elastic_branch("9.5")
        version = replace(self.config, elastic_version="9.5")
        self.assertFalse(version.elastic_directory.exists())
        with (self.tooling / ".gitignore").open("a") as gitignore:
            gitignore.write("/upstream.lock\n")
        self.assertEqual(upstream.ensure_checkout(version), version.elastic_directory)
        newest = self.git(self.elastic, "rev-parse", "9.5")
        self.assertEqual(self.checked_out(version.elastic_directory), newest)
        self.assertEqual(self.pinned(), {"main": self.first_elastic, "9.5": newest})
        output = self.output.getvalue()
        self.assertIn("upstream.lock pins no Elastic 9.5 rules yet, so the newest are fetched and pinned.", output)
        # The tooling repository ignores the lock, so there's nothing to commit.
        self.assertIn("Pinned in upstream.lock. Other checkouts pin their own", output)
        self.assert_no_staging_left()

    def test_without_a_pin_a_failed_fetch_points_to_a_bundle(self):
        version = replace(self.config, elastic_version="9.9")
        with self.assertRaisesRegex(ToolError, r"(?s)cannot find Elastic version 9\.9.*airgap\.py bundle"):
            upstream.ensure_checkout(version)
        self.assertNotIn("9.9", self.pinned())
        self.assertFalse(version.elastic_directory.exists())

    def test_a_failed_fetch_keeps_the_previous_checkout(self):
        upstream.write_lock(self.lock, "main", "0" * 40)
        with self.assertRaisesRegex(ToolError, r"(?s)fetching a commit by its ID.*airgap\.py bundle"):
            upstream.ensure_checkout(self.config)
        self.assertEqual(self.checked_out(), self.first_elastic)
        self.assert_no_staging_left()

    def test_elastic_downloads_ignore_the_tooling_repository_git_config(self):
        # Inherited, this setting would send every Elastic request to a repository that doesn't exist.
        self.git(self.tooling, "config", f"url.{self.root / 'nowhere'}.insteadOf", str(self.elastic))
        newest = self.new_elastic_commit()
        pull(self.config)
        self.assertEqual(self.checked_out(), newest)
        upstream.write_lock(self.lock, "main", self.first_elastic)
        upstream.ensure_checkout(self.config)
        self.assertEqual(self.checked_out(), self.first_elastic)

    def test_an_old_submodule_checkout_is_replaced(self):
        modules = self.root / "modules/detection-rules"
        modules.parent.mkdir()
        for action in (upstream.ensure_checkout, pull):
            with self.subTest(action=action):
                # A submodule's checkout keeps its history in the tooling repository's .git/modules.
                shutil.rmtree(self.checkout)
                self.git(self.root, "clone", "--quiet", "--separate-git-dir", str(modules),
                         str(self.elastic), str(self.checkout))
                self.assertTrue((self.checkout / ".git").is_file())
                action(self.config)
                self.assertTrue((self.checkout / ".git").is_dir())
                self.assertEqual(self.checked_out(), self.first_elastic)
                shutil.rmtree(modules)  # the migration's last step: the checkout no longer needs it
                upstream.ensure_checkout(self.config)

    def test_rule_commands_fetch_the_pinned_rules_of_their_version(self):
        self.add_elastic_branch("9.5")
        self.config = replace(self.config, elastic_version="9.5")
        pull(self.config)
        checkout = self.config.elastic_directory
        shutil.rmtree(checkout)  # a new clone of the tooling: only the lock knows the rules
        path = self.write_config(rule_dirs=["{elastic}/rules", str(self.target)])
        with patch.object(sync, "push", return_value=0) as kibana:
            self.assertEqual(sync.main(["push", "elastic", "--config", str(path)]), 0)
        config = kibana.call_args.args[0]
        self.assertEqual(config.rule_dirs, (checkout / "rules", self.target))
        self.assertEqual(self.checked_out(checkout), self.git(self.elastic, "rev-parse", "9.5"))

    def test_rule_dirs_must_use_the_checkout_of_the_config_version(self):
        self.add_elastic_branch("9.5")
        pull(replace(self.config, elastic_version="9.5"))
        for rule_dirs in ([str(self.checkout / "rules")],  # main's rules for a 9.5 config
                          [str(self.elastic_root / "detection-rules/rules")]):  # the old submodule path
            path = self.write_config(version="9.5", rule_dirs=rule_dirs)
            with self.subTest(rule_dirs=rule_dirs), patch.object(sync, "push") as kibana, \
                    self.assertRaisesRegex(ToolError, r"isn't in the checkout of this config's Elastic version \(9.5\)"):
                sync.main(["push", "elastic", "--config", str(path)])
            kibana.assert_not_called()

    def test_rule_commands_need_the_packages_of_their_elastic_version(self):
        self.write_elastic_dependencies(['"PyYAML"', '"surely-not-an-installed-package==1.0"'])
        upstream.write_lock(self.lock, "main", self.new_elastic_commit())
        self.assertEqual(upstream.elastic_requirements(self.checkout), ["PyYAML", "PyYAML>=5"])
        path = self.write_config(rule_dirs=[str(self.target)])
        with patch.object(sync, "push") as kibana, self.assertRaises(ToolError) as raised:
            sync.main(["push", "elastic", "--config", str(path)])
        kibana.assert_not_called()
        message = str(raised.exception)
        self.assertIn("doesn't have the packages Elastic main needs", message)
        self.assertIn("surely-not-an-installed-package isn't installed (needs ==1.0)", message)
        self.assertIn("python -m pip install -r", message)
        # The file it names installs the tooling's packages and this version's, without KQL and Kibana.
        lines = (self.elastic_root / "requirements-main.txt").read_text().splitlines()
        self.assertEqual([line for line in lines if not line.startswith("#")],
                         ["-r ../../requirements.txt", "PyYAML", "surely-not-an-installed-package==1.0", "PyYAML>=5"])

    def branch_files(self, branch):
        return self.git(self.remote, "ls-tree", "-r", "--name-only", branch).splitlines()

    def branch_message(self, branch):
        return self.git(self.remote, "log", "-1", "--format=%B", branch)


    def test_update_defaults_to_refreshing_elastic_without_touching_other_local_rules(self):
        local = self.tooling / "rules/custom.toml"
        local.parent.mkdir()
        local.write_text("custom rule\n")
        newest = self.new_elastic_commit()
        path = self.write_config()
        self.assertEqual(sync.main(["update", "--config", str(path)]), 0)
        self.assertEqual(self.checked_out(), newest)
        self.assertEqual(local.read_text(), "custom rule\n")


    def test_update_publish_copies_elastic_and_preserves_unmanaged_destinations(self):
        path = self.write_config()
        self.assertEqual(sync.main(["update", "--config", str(path), "--publish",
                                    "--branch", "rules/elastic-only"]), 0)
        files = self.branch_files("rules/elastic-only")
        self.assertIn("elastic/rules/test.toml", files)
        self.assertEqual(self.branch_message("rules/elastic-only").splitlines()[0], "Update Elastic rules")
        self.assertIn("custom/test.toml", files)
        self.assertEqual(self.git(self.remote, "rev-parse", "rules/elastic-only:custom"),
                         self.git(self.remote, "rev-parse", "main:custom"))


    def test_push_elastic_is_the_kibana_push_only(self):
        path = self.write_config()
        with patch.object(sync, "load", return_value=object()), \
                patch.object(sync, "push", return_value=0) as kibana, \
                patch.object(sync.upstream, "publish") as publish:
            self.assertEqual(sync.main(["push", "elastic", "--config", str(path)]), 0)
        kibana.assert_called_once()
        publish.assert_not_called()
        self.assertNotIn("===", self.output.getvalue())

    def publish_with_access(self, branch, **settings):
        """Publish while a stand-in RemoteAccess (a harmless git setting) is in place; returns which commands got it."""
        fake = upstream.RemoteAccess(
            host="git.example.test", secrets=("s3cret",),
            env={"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "test.marker", "GIT_CONFIG_VALUE_0": "1"}, **settings)
        errors = io.StringIO()
        with patch.object(upstream, "remote_access", return_value=fake), \
                patch.object(upstream, "git", wraps=upstream.git) as spy, patch("sys.stderr", errors):
            publish(self.config, branch=branch)
        used = {call.args[1] for call in spy.call_args_list if call.kwargs.get("access") is fake}
        unused = {call.args[1] for call in spy.call_args_list if call.kwargs.get("access") is None}
        self.assertTrue(self.git(self.remote, "rev-parse", branch))
        return used, unused, errors.getvalue()

    def test_publish_gives_the_token_only_to_commands_that_contact_the_remote(self):
        used, unused, errors = self.publish_with_access("rules/with-token", token=True)
        self.assertEqual(used, {"clone", "ls-remote", "push"})
        self.assertFalse(used & unused)
        self.assertTrue({"add", "commit", "switch", "diff"} <= unused)
        self.assertIn("Using the token in GIT_PAT for git.example.test.", self.output.getvalue())
        self.assertEqual(errors, "")  # nothing alarming when TLS is verified

    def test_the_elastic_download_never_gets_the_publish_token(self):
        fake = upstream.RemoteAccess(host="git.example.test", env={"GIT_CONFIG_COUNT": "1"}, token=True)
        newest = self.new_elastic_commit()
        with patch.object(upstream, "remote_access", return_value=fake), \
                patch.object(upstream, "git", wraps=upstream.git) as spy:
            pull(self.config)
            upstream.write_lock(self.lock, "main", self.first_elastic)
            upstream.ensure_checkout(self.config)
        self.assertTrue({"ls-remote", "fetch"} <= {call.args[1] for call in spy.call_args_list})
        self.assertTrue(all(call.kwargs.get("access") is None for call in spy.call_args_list))
        self.assertNotEqual(newest, self.first_elastic)

    def test_ignored_ssl_errors_reach_only_the_remote_commands_and_are_announced(self):
        used, unused, errors = self.publish_with_access("rules/no-tls-check", verify_tls=False)
        self.assertEqual(used, {"clone", "ls-remote", "push"})
        self.assertTrue({"add", "commit", "switch", "diff"} <= unused)
        self.assertEqual(errors.count("WARNING: TLS certificate verification is disabled for git.example.test"), 1)
        self.assertNotIn("Using the token", self.output.getvalue())  # no token was involved

    def test_a_token_is_ignored_with_a_note_when_the_repository_is_not_https(self):
        with patch.dict(os.environ, {"GIT_PAT": "s3cret-token"}), \
                patch.object(upstream, "git", wraps=upstream.git) as spy:
            publish(self.config, branch="rules/ignored")
        self.assertIn("GIT_PAT is set, but upstream.publish.repository isn't an HTTPS URL", self.output.getvalue())
        self.assertNotIn("s3cret-token", self.output.getvalue())
        self.assertTrue(all(call.kwargs.get("access") is None for call in spy.call_args_list))
        self.assertTrue(self.git(self.remote, "rev-parse", "rules/ignored"))

    def test_publish_explains_authentication_failures_without_leaking_the_token(self):
        config = replace(self.config, repository="https://git.example.test/org/rules.git")
        original = upstream.git
        for token, failure, expected in (
            ("", "could not read Username for 'https://git.example.test': terminal prompts disabled",
             "Set a personal access token as GIT_PAT"),
            ("tok-12345", "Authentication failed for 'https://git.example.test/org/rules.git/' using tok-12345",
             "rejected or can't write"),
        ):
            def rejected(repository, *args, **kwargs):
                if args[0] == "clone":
                    secrets = kwargs["access"].secrets if kwargs.get("access") else ()
                    message = failure
                    for secret in secrets:  # mimic what the real git() does with Git's own output
                        message = message.replace(secret, "***")
                    raise ToolError(f"git clone failed in {repository}: fatal: {message}")
                return original(repository, *args, **kwargs)
            with self.subTest(token=token), patch.dict(os.environ, {"GIT_PAT": token}), \
                    patch.object(upstream, "git", side_effect=rejected), self.assertRaises(ToolError) as raised:
                publish(config, branch="rules/auth")
            self.assertIn(expected, str(raised.exception))
            self.assertNotIn("tok-12345", str(raised.exception))

    def test_a_malformed_token_fails_before_any_download_or_clone(self):
        config = replace(self.config, repository="https://git.example.test/org/rules.git")
        with patch.dict(os.environ, {"GIT_PAT": "two words"}), \
                self.assertRaisesRegex(ToolError, "GIT_PAT contains whitespace"):
            upstream.check_publish_repository(config)

    def test_publish_creates_verified_branch_with_elastic_rules_and_preserves_custom_rules(self):
        publish(self.config, branch="rules/test")
        self.assertEqual(self.git(self.remote, "rev-parse", "main"), self.main_head)
        files = self.git(self.remote, "ls-tree", "-r", "--name-only", "rules/test").splitlines()
        self.assertIn("elastic/rules/test.toml", files)
        self.assertIn("elastic/rules_building_block/test.toml", files)
        self.assertIn("elastic/LICENSE.txt", files)
        self.assertIn("elastic/NOTICE.txt", files)
        self.assertFalse([name for name in files if name.startswith("elastic/detection_rules")])
        self.assertIn(f"Elastic source revision: {self.first_elastic} (branch main)", self.branch_message("rules/test"))
        self.assertEqual(self.git(self.remote, "show", "rules/test:custom/test.toml"), "custom rule")
        self.assertEqual(self.git(self.tooling, "rev-parse", "HEAD"), self.tooling_head)
        self.assertEqual(self.git(self.tooling, "branch", "--show-current"), "main")
        self.assertIn("Pushed and verified rules/test", self.output.getvalue())
        self.assertFalse(list((self.tooling / ".cache/rule-updates").iterdir()))

    def test_publish_uses_the_pinned_unmodified_elastic_checkout(self):
        heads = self.git(self.remote, "for-each-ref", "refs/heads")
        # A pin someone else moved is fetched first, so the snapshot is exactly the pinned commit.
        newest = self.new_elastic_commit()
        upstream.write_lock(self.lock, "main", newest)
        publish(self.config, branch="rules/fetched")
        self.assertIn(f"Elastic source revision: {newest}", self.branch_message("rules/fetched"))
        self.assertIn("elastic/rules/new.toml", self.branch_files("rules/fetched"))
        heads = self.git(self.remote, "for-each-ref", "refs/heads")
        (self.checkout / "rules/test.toml").write_text("local edit")
        with self.assertRaisesRegex(ToolError, "refusing to publish an untracked snapshot"):
            publish(self.config, branch="rules/edited")
        shutil.rmtree(self.checkout / ".git")  # a bundled copy: its revision can't be checked
        with self.assertRaisesRegex(ToolError, "has no Git metadata"):
            publish(self.config, branch="rules/bundled")
        self.assertEqual(self.git(self.remote, "for-each-ref", "refs/heads"), heads)

    def test_repeat_update_creates_no_empty_commit_or_branch(self):
        publish(self.config, branch="rules/first")
        self.git(self.remote, "update-ref", "refs/heads/main", "refs/heads/rules/first")
        publish(self.config, branch="rules/unchanged")
        publish(self.config, branch="rules/first")
        self.assertEqual(self.git(self.remote, "for-each-ref", "--format=%(refname)", "refs/heads/rules/unchanged"), "")
        self.assertIn("already current", self.output.getvalue())

    def test_dry_run_creates_no_branch_or_commit_and_no_push_retains_checkout(self):
        publish(self.config, branch="rules/dry-run", dry_run=True)
        self.assertEqual(self.git(self.remote, "for-each-ref", "--format=%(refname)", "refs/heads/rules/"), "")
        self.assertFalse(list((self.tooling / ".cache/rule-updates").iterdir()))
        publish(self.config, branch="rules/local", no_push=True)
        checkouts = list((self.tooling / ".cache/rule-updates").glob("*/repository"))
        self.assertEqual(len(checkouts), 1)
        self.assertEqual(self.git(checkouts[0], "branch", "--show-current"), "rules/local")
        self.assertEqual(self.git(self.remote, "for-each-ref", "--format=%(refname)", "refs/heads/rules/"), "")

    def test_removes_retired_upstream_files_but_not_custom_rules(self):
        publish(self.config, branch="rules/first")
        self.git(self.remote, "update-ref", "refs/heads/main", "refs/heads/rules/first")
        (self.elastic / "rules/test.toml").unlink()
        newest = self.new_elastic_commit()
        pull(self.config)
        publish(self.config, branch="rules/second")
        files = self.branch_files("rules/second")
        self.assertNotIn("elastic/rules/test.toml", files)
        self.assertIn("elastic/rules/new.toml", files)
        self.assertIn("custom/test.toml", files)
        self.assertIn(f"Elastic source revision: {newest}", self.branch_message("rules/second"))

    def test_refuses_existing_branch_and_retains_checkout_on_push_failure(self):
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
        with self.assertRaisesRegex(ToolError, "must differ"):
            publish(self.config, branch="main")

    def test_branch_created_during_push_is_never_overwritten(self):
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
        newest = self.new_elastic_commit()
        config = self.write_config()
        with patch.object(sync, "kibana_client") as kibana:
            self.assertEqual(sync.main([
                "update", "--config", str(config), "--publish", "--branch", "rules/combined",
            ]), 0)
        kibana.assert_not_called()
        self.assertEqual(self.git(self.remote, "show", "rules/combined:elastic/rules/new.toml"), "# newer Elastic rule")
        self.assertIn(f"Elastic source revision: {newest}", self.branch_message("rules/combined"))


    def test_branch_name_uses_cli_then_config_then_local_calendar_date(self):
        self.config = replace(self.config, branch="rules/configured")
        path = self.write_config()
        self.assertEqual(sync.main(["publish", "--config", str(path)]), 0)
        self.assertEqual(sync.main(["publish", "--config", str(path), "--branch", "rules/cli"]), 0)
        with patch.object(upstream, "date") as calendar:
            calendar.today.return_value = date(2026, 11, 9)
            publish(replace(self.config, branch=None))
        for branch in ("rules/configured", "rules/cli", "update-2026-11-09"):
            self.assertTrue(self.git(self.remote, "rev-parse", f"refs/heads/{branch}"))

    def test_environment_config_resolves_the_elastic_mirror_relative_to_itself(self):
        directory = self.tooling / "environments"
        directory.mkdir()
        path = directory / "lab.yml"
        path.write_text("upstream:\n  elastic:\n    repository: ../../elastic\n")
        newest = self.new_elastic_commit()
        self.assertEqual(sync.main(["update", "--config", str(path)]), 0)
        self.assertEqual(self.checked_out(), newest)


if __name__ == "__main__":
    unittest.main()
