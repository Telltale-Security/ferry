"""Environment config: where rules live and how to reach Elastic.

One config file describes one environment. Paths in it are relative to the
config file. Values in the file win over environment variables (including
.env), which only fill in what the file leaves out. That way switching
--config can never reuse another environment's Kibana by accident. API keys
are only read from the environment.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

import yaml

from . import ELASTIC_ROOT, TOOL_ROOT, UPSTREAM_LOCK, ToolError
from .workspace import Workspace

DEFAULT_CONFIG = TOOL_ROOT / "config.yml"
ELASTIC_REPOSITORY = "https://github.com/elastic/detection-rules.git"
# The Elastic branch for configs that name no version: upstream's default branch, its development version.
DEFAULT_ELASTIC_BRANCH = "main"
# In rule_dirs and --rules-dir: the Elastic checkout of the config's version.
ELASTIC_PLACEHOLDER = "{elastic}"
DEFAULT_GIT_TOKEN_ENV = "GIT_PAT"
# GitHub and GitLab accept any non-blank user name with a personal access token.
DEFAULT_GIT_USERNAME = "x-access-token"

SECTIONS = {
    "kibana": ("url", "space"),
    "elasticsearch": ("url",),
    "browser": ("executable", "timeout"),
    "upstream": ("elastic", "publish"),
    "telemetry": (
        "fallback_index_patterns", "lookback", "timestamp_field", "workers",
        "msearch_batch_size", "mapping_cache_ttl", "enabled_only",
    ),
}
TOP_LEVEL_KEYS = (
    "rule_dirs", "pull_directory", "profile", "cloud_id", "api_key_env", "ignore_ssl_errors",
    "preserve_exceptions", "sync_exceptions", "pull_exceptions", "push_exceptions", "exceptions_directory",
    "recreate_exceptions",
    "sync_fleet", "fleet_profile", "install_integrations", "create_missing", "start_ml_jobs",
    *SECTIONS,
)


@dataclass(frozen=True)
class BrowserConfig:
    executable: Path | None = None
    timeout: int = 300


@dataclass(frozen=True)
class Telemetry:
    fallback_index_patterns: tuple[str, ...] = ()
    lookback: str = "24h"
    timestamp_field: str = "@timestamp"
    workers: int = 4
    msearch_batch_size: int = 20
    mapping_cache_ttl: int = 300
    enabled_only: bool = False


@dataclass(frozen=True)
class UpstreamConfig:
    workspace: Workspace | None = None
    # Fixed locations rather than settings: one checkout per Elastic version under elastic_root, whose
    # commits upstream.lock pins. The scripts load the Elastic library from the config's checkout.
    elastic_root: Path = field(default_factory=lambda: Path.cwd() / "external" / "elastic")
    elastic_lock: Path = field(default_factory=lambda: Path.cwd() / "upstream.lock")
    elastic_repository: str = ELASTIC_REPOSITORY
    elastic_version: str | None = None  # Elastic Stack version, e.g. "9.5"; None follows upstream's default branch
    repository: str | None = None
    base_branch: str = "main"
    branch: str | None = None
    elastic_target: str = "elastic"
    # Name of the environment variable holding a personal access token for an HTTPS
    # rules repository. The token itself is only ever read from the environment.
    token_env: str = DEFAULT_GIT_TOKEN_ENV
    username: str = DEFAULT_GIT_USERNAME
    # The top-level ignore_ssl_errors setting (config file, else IGNORE_SSL_ERRORS), which
    # here skips certificate verification for the rules repository.
    ignore_ssl_errors: bool = False
    # The --config value that selects this config, for advice in messages; None for the default config.
    config_argument: str | None = None

    @property
    def git_token(self) -> str | None:
        return os.environ.get(self.token_env, "").strip() or None

    @property
    def elastic_branch(self) -> str:
        """The Elastic branch this config follows: its version, or upstream's default branch."""
        return self.elastic_version or DEFAULT_ELASTIC_BRANCH

    @property
    def elastic_directory(self) -> Path:
        """The checkout of this config's Elastic version."""
        return self.elastic_root / f"detection-rules-{self.elastic_branch}"


@dataclass(frozen=True)
class Config:
    workspace: Workspace = field(default_factory=lambda: Workspace(Path.cwd()))
    path: Path | None = None
    rule_dirs: tuple[Path, ...] = ()
    pull_directory: Path | None = None
    profile: Path | None = None
    kibana_url: str | None = None
    kibana_space: str | None = None
    elasticsearch_url: str | None = None
    cloud_id: str | None = None
    api_key_env: str = "ELASTIC_API_KEY"
    ignore_ssl_errors: bool = False
    preserve_exceptions: bool = True
    # sync_exceptions sets both directions; pull_/push_exceptions override it.
    sync_exceptions: bool = True
    pull_exceptions: bool = True
    push_exceptions: bool = True
    exceptions_directory: Path | None = None  # None: exceptions/<Kibana host>/<space>
    # Push recreates exception lists and items deleted in Kibana since the last sync.
    recreate_exceptions: bool = False
    sync_fleet: bool = False
    fleet_profile: Path | None = None  # None: fleet-profiles/<Kibana host>/<space>.yml
    # Push installs integration packages its Fleet policies need that the destination lacks.
    install_integrations: bool = True
    # Push creates every local rule missing from Kibana, enabled only where the profile says so.
    create_missing: bool = False
    # Push sets up and starts the anomaly detection jobs of enabled machine learning rules.
    start_ml_jobs: bool = False
    browser: BrowserConfig = field(default_factory=BrowserConfig)
    telemetry: Telemetry = field(default_factory=Telemetry)
    upstream: UpstreamConfig = field(default_factory=UpstreamConfig)

    @property
    def api_key(self) -> str | None:
        return os.environ.get(self.api_key_env, "").strip() or None

    def require_rule_dirs(self) -> tuple[Path, ...]:
        if not self.rule_dirs:
            raise ToolError("no rule directories configured; set rule_dirs in the config file or pass --rules-dir")
        return self.rule_dirs

    def require_api_key(self) -> str:
        if not self.api_key:
            raise ToolError(f"no API key; set {self.api_key_env} in .env or the environment")
        return self.api_key


def _resolve(value: str, base: Path) -> Path:
    path = Path(value).expanduser()
    return (path if path.is_absolute() else base / path).resolve()


def _bundled_elastic_version(workspace: Workspace) -> str | None:
    """Use the version prep packed even after config.yml has been replaced."""
    path = workspace.bundle_manifest
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise ToolError(f"cannot read bundle manifest {path}: {exc}") from None
    elastic = data.get("elastic") if isinstance(data, dict) else None
    if (not isinstance(data, dict) or type(data.get("schema_version")) is not int
            or data["schema_version"] != 1 or not isinstance(elastic, dict)
            or not isinstance(elastic.get("branch"), str)
            or not re.fullmatch(r"main|\d+\.\d+", elastic["branch"])
            or not isinstance(elastic.get("commit"), str)
            or not re.fullmatch(r"[0-9a-f]{40}", elastic["commit"])):
        raise ToolError(f"invalid bundle manifest {path}; extract a fresh airgap.py prep bundle")
    return None if elastic["branch"] == "main" else elastic["branch"]


def _string(data: dict[str, Any], key: str, where: str) -> str | None:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ToolError(f"{where}{key} must be a non-empty string")
    return value.strip()


def _integer(data: dict[str, Any], key: str, where: str, default: int, minimum: int = 1) -> int:
    value = data.get(key, default)
    if type(value) is not int or value < minimum:
        raise ToolError(f"{where}{key} must be an integer >= {minimum}")
    return value


def _read_file(path: Path) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as stream:
            data = yaml.safe_load(stream)
    except yaml.YAMLError as exc:
        raise ToolError(f"{path}: invalid YAML: {exc}") from None
    data = {} if data is None else data
    if not isinstance(data, dict):
        raise ToolError(f"{path}: the config file must be a mapping")
    unknown = set(data) - set(TOP_LEVEL_KEYS)
    if unknown:
        raise ToolError(f"{path}: unknown config key(s): {', '.join(sorted(map(str, unknown)))}")
    for section, keys in SECTIONS.items():
        value = data.get(section)
        if value is None:
            continue
        if not isinstance(value, dict):
            raise ToolError(f"{path}: {section} must be a mapping")
        unknown = set(value) - set(keys)
        if unknown:
            raise ToolError(f"{path}: unknown {section} key(s): {', '.join(sorted(map(str, unknown)))}")
    return data


def _upstream_config(data: dict[str, Any], base: Path, where: str) -> UpstreamConfig:
    settings = data.get("upstream") or {}
    allowed = {
        "elastic": {"repository", "version"},
        "publish": {"repository", "base_branch", "branch", "elastic_directory",
                    "token_env", "username"},
    }
    sections = {}
    for name, keys in allowed.items():
        value = settings.get(name)
        value = {} if value is None else value
        if not isinstance(value, dict):
            raise ToolError(f"{where}upstream.{name} must be a mapping")
        if name == "elastic" and "submodule" in value:
            raise ToolError(f"{where}upstream.elastic.submodule is no longer used: each Elastic version is now "
                            "downloaded to external/elastic/detection-rules-<version>; remove the setting")
        unknown = set(value) - keys
        if unknown:
            raise ToolError(f"{where}unknown upstream.{name} key(s): {', '.join(sorted(map(str, unknown)))}")
        sections[name] = value

    def string(section: str, key: str) -> str | None:
        return _string(sections[section], key, f"{where}upstream.{section}.")

    def target(key: str, default: str) -> str:
        value = string("publish", key) or default
        path = PurePosixPath(value)
        if (path.is_absolute() or path == PurePosixPath(".")
                or any(part in ("..", ".git") for part in path.parts) or "\\" in value):
            raise ToolError(f"{where}upstream.publish.{key} must be a relative subdirectory")
        return str(path)

    version = sections["elastic"].get("version")
    # Elastic names its branches after the Stack version. An unquoted 9.5 is a YAML
    # number (and 9.10 would silently become 9.1), so only quoted text is accepted.
    if version is not None and (not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+", version.strip())):
        raise ToolError(f'{where}upstream.elastic.version must be a quoted MAJOR.MINOR Elastic Stack version, such as "9.5"')

    token_env = string("publish", "token_env") or DEFAULT_GIT_TOKEN_ENV
    if (not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token_env)
            or re.match(r"(?:gh[pousr]|github_pat|glpat)[_-]", token_env)):  # a pasted GitHub or GitLab token
        raise ToolError(f"{where}upstream.publish.token_env must be the name of an environment variable "
                        "that holds the token, not the token itself")
    username = string("publish", "username") or DEFAULT_GIT_USERNAME
    if re.search(r"[:\s\x00-\x1f\x7f]", username):
        raise ToolError(f"{where}upstream.publish.username must not contain ':', whitespace or control characters")

    def repository(section: str) -> str | None:
        """A clone URL as given, or a local repository path resolved against the config file."""
        value = string(section, "repository")
        if value and not urlsplit(value).scheme and not re.match(r"[^/]+@[^:]+:", value):
            value = str(_resolve(value, base))
        return value

    elastic_repository = repository("elastic") or ELASTIC_REPOSITORY
    # The checkout holds code the scripts run, so it must not arrive over an unauthenticated transport.
    if urlsplit(elastic_repository).scheme in ("http", "git"):
        raise ToolError(f"{where}upstream.elastic.repository must use HTTPS, SSH or a local path, not "
                        f"{urlsplit(elastic_repository).scheme}://")
    config = UpstreamConfig(
        elastic_repository=elastic_repository,
        elastic_version=version.strip() if version is not None else None,
        repository=repository("publish"),
        base_branch=string("publish", "base_branch") or "main",
        branch=string("publish", "branch"),
        elastic_target=target("elastic_directory", "elastic"),
        token_env=token_env,
        username=username,
    )
    return config


def load_config(
    config_path: str | None = None,
    *,
    rule_dirs: list[str] | None = None,
    profile: str | None = None,
    validate_rule_dirs: bool = True,
    workspace: Workspace | None = None,
) -> Config:
    """Build the effective config from the file, the environment and CLI paths.

    An explicit config path must exist. Without one, config.yml in the explicit
    workspace (or current directory for library callers) is used when present. CLI paths are relative to the working
    directory and replace the file's values. Upstream-only commands skip
    rule-directory existence checks because they do not load Kibana rules.
    In rule directories, {elastic} stands for the checkout of the config's
    Elastic version.
    """
    effective_workspace = workspace or Workspace(Path.cwd())
    if config_path:
        path: Path | None = _resolve(config_path, Path.cwd())
        if not path.is_file():
            raise ToolError(f"config file not found: {path}")
    else:
        # DEFAULT_CONFIG remains a compatibility hook; normal defaults belong to the explicit workspace.
        default = (DEFAULT_CONFIG if workspace is None and DEFAULT_CONFIG != TOOL_ROOT / "config.yml"
                   else effective_workspace.config)
        path = default if default.is_file() else None
    data = _read_file(path) if path else {}
    base = path.parent if path else Path.cwd()
    where = f"{path}: " if path else ""

    ignore_ssl = data.get("ignore_ssl_errors")
    if ignore_ssl is None:
        ignore_ssl = os.environ.get("IGNORE_SSL_ERRORS", "").strip().lower() in ("1", "true", "yes")
    elif not isinstance(ignore_ssl, bool):
        raise ToolError(f"{where}ignore_ssl_errors must be true or false")
    upstream = _upstream_config(data, base, where)
    if upstream.elastic_version is None:
        upstream = replace(upstream, elastic_version=_bundled_elastic_version(effective_workspace))
    upstream = replace(upstream, ignore_ssl_errors=ignore_ssl,
                       config_argument=config_path or None, workspace=effective_workspace,
                       elastic_root=effective_workspace.elastic_root, elastic_lock=effective_workspace.upstream_lock)

    configured_dirs = data.get("rule_dirs") or []
    if not isinstance(configured_dirs, list) or not all(
        isinstance(value, str) and value.strip() for value in configured_dirs
    ):
        raise ToolError(f"{where}rule_dirs must be a list of paths")

    def rule_dir(value: str, relative_to: Path) -> Path:
        return _resolve(value.replace(ELASTIC_PLACEHOLDER, str(upstream.elastic_directory)), relative_to)

    if rule_dirs:
        dirs = [rule_dir(value, Path.cwd()) for value in rule_dirs]
    else:
        dirs = [rule_dir(value, base) for value in configured_dirs]
    dirs = list(dict.fromkeys(dirs))

    pull_directory = _string(data, "pull_directory", where)
    profile_value = _string(data, "profile", where)
    if profile:
        profile_path: Path | None = _resolve(profile, Path.cwd())
    else:
        profile_path = _resolve(profile_value, base) if profile_value else None

    kibana = data.get("kibana") or {}
    elasticsearch = data.get("elasticsearch") or {}
    telemetry = data.get("telemetry") or {}
    browser = data.get("browser") or {}
    browser_executable = _string(browser, "executable", f"{where}browser.")

    patterns = telemetry.get("fallback_index_patterns") or []
    if not isinstance(patterns, list) or not all(isinstance(value, str) and value.strip() for value in patterns):
        raise ToolError(f"{where}telemetry.fallback_index_patterns must be a list of index patterns")

    preserve_exceptions = data.get("preserve_exceptions", True)
    if not isinstance(preserve_exceptions, bool):
        raise ToolError(f"{where}preserve_exceptions must be true or false")

    def boolean(key: str, default: bool) -> bool:
        value = data.get(key, default)
        if not isinstance(value, bool):
            raise ToolError(f"{where}{key} must be true or false")
        return value

    def override(key: str, default: bool) -> bool:
        """A switch whose default is another setting: null, like leaving it out, follows that setting."""
        return default if data.get(key) is None else boolean(key, default)

    sync_exceptions = boolean("sync_exceptions", True)
    pull_exceptions = override("pull_exceptions", sync_exceptions)
    push_exceptions = override("push_exceptions", sync_exceptions)
    exceptions_directory = _string(data, "exceptions_directory", where)
    recreate_exceptions = boolean("recreate_exceptions", False)
    sync_fleet = boolean("sync_fleet", False)
    fleet_profile = _string(data, "fleet_profile", where)
    install_integrations = boolean("install_integrations", True)
    create_missing = boolean("create_missing", False)
    start_ml_jobs = boolean("start_ml_jobs", False)

    enabled_only = telemetry.get("enabled_only", False)
    if not isinstance(enabled_only, bool):
        raise ToolError(f"{where}telemetry.enabled_only must be true or false")

    def env(name: str) -> str | None:
        return os.environ.get(name, "").strip() or None

    config = Config(
        workspace=effective_workspace,
        path=path,
        rule_dirs=tuple(dirs),
        pull_directory=_resolve(pull_directory, base) if pull_directory else None,
        profile=profile_path,
        kibana_url=_string(kibana, "url", f"{where}kibana.") or env("KIBANA_URL"),
        kibana_space=_string(kibana, "space", f"{where}kibana.") or env("KIBANA_SPACE"),
        elasticsearch_url=_string(elasticsearch, "url", f"{where}elasticsearch.") or env("ELASTICSEARCH_URL"),
        cloud_id=_string(data, "cloud_id", where) or env("ELASTIC_CLOUD_ID"),
        api_key_env=_string(data, "api_key_env", where) or "ELASTIC_API_KEY",
        ignore_ssl_errors=ignore_ssl,
        preserve_exceptions=preserve_exceptions,
        sync_exceptions=sync_exceptions,
        pull_exceptions=pull_exceptions,
        push_exceptions=push_exceptions,
        exceptions_directory=_resolve(exceptions_directory, base) if exceptions_directory else None,
        recreate_exceptions=recreate_exceptions,
        sync_fleet=sync_fleet,
        fleet_profile=_resolve(fleet_profile, base) if fleet_profile else None,
        install_integrations=install_integrations,
        create_missing=create_missing,
        start_ml_jobs=start_ml_jobs,
        browser=BrowserConfig(
            executable=_resolve(browser_executable, base) if browser_executable else None,
            timeout=_integer(browser, "timeout", f"{where}browser.", 300),
        ),
        telemetry=Telemetry(
            fallback_index_patterns=tuple(value.strip() for value in patterns),
            lookback=_string(telemetry, "lookback", f"{where}telemetry.") or "24h",
            timestamp_field=_string(telemetry, "timestamp_field", f"{where}telemetry.") or "@timestamp",
            workers=_integer(telemetry, "workers", f"{where}telemetry.", 4),
            msearch_batch_size=_integer(telemetry, "msearch_batch_size", f"{where}telemetry.", 20),
            mapping_cache_ttl=_integer(telemetry, "mapping_cache_ttl", f"{where}telemetry.", 300, 0),
            enabled_only=enabled_only,
        ),
        upstream=upstream,
    )
    if validate_rule_dirs:
        check_rule_dirs(config)
    return config


def check_rule_dirs(config: Config) -> None:
    """The rule directories must exist, and Elastic's rules must come from the config's own version."""
    upstream = config.upstream
    for directory in config.rule_dirs:
        if directory.is_relative_to(upstream.elastic_root) and not directory.is_relative_to(upstream.elastic_directory):
            raise ToolError(f"rule directory {directory} isn't in the checkout of this config's Elastic version "
                            f"({upstream.elastic_branch}); write it as {ELASTIC_PLACEHOLDER}/rules so it follows "
                            "upstream.elastic.version")
    missing = [str(directory) for directory in config.rule_dirs if not directory.is_dir()]
    if missing:
        raise ToolError("rule directories do not exist:\n  " + "\n  ".join(missing))
