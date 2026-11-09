"""Environment config: where rules live and how to reach Elastic.

One config file describes one environment. Paths in it are relative to the
config file. Values in the file win over environment variables (including
.env), which only fill in what the file leaves out. That way switching
--config can never reuse another environment's Kibana by accident. API keys
are only read from the environment.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

import yaml

from . import TOOL_ROOT, ToolError

DEFAULT_CONFIG = TOOL_ROOT / "config.yml"
ET_OPEN_URL = "https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz"

SECTIONS = {
    "kibana": ("url", "space"),
    "elasticsearch": ("url",),
    "upstream": ("suricata", "elastic", "publish"),
    "telemetry": (
        "fallback_index_patterns", "lookback", "timestamp_field", "workers",
        "msearch_batch_size", "mapping_cache_ttl", "enabled_only",
    ),
}
TOP_LEVEL_KEYS = (
    "rule_dirs", "pull_directory", "profile", "cloud_id", "api_key_env", "ignore_ssl_errors",
    "preserve_exceptions", "sync_exceptions", "pull_exceptions", "push_exceptions", "exceptions_directory",
    *SECTIONS,
)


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
    suricata_directory: Path = TOOL_ROOT / "rules" / "suricata" / "et-open"
    elastic_submodule: Path = TOOL_ROOT / "external" / "elastic" / "detection-rules"
    suricata_enabled: bool = True
    suricata_url: str = ET_OPEN_URL
    repository: str | None = None
    base_branch: str = "main"
    branch: str | None = None
    suricata_target: str = "suricata/et-open"
    elastic_target: str = "elastic"


@dataclass(frozen=True)
class Config:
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
        "suricata": {"enabled", "url", "directory"},
        "elastic": {"submodule"},
        "publish": {"repository", "base_branch", "branch", "suricata_directory", "elastic_directory"},
    }
    sections = {}
    for name, keys in allowed.items():
        value = settings.get(name)
        value = {} if value is None else value
        if not isinstance(value, dict):
            raise ToolError(f"{where}upstream.{name} must be a mapping")
        unknown = set(value) - keys
        if unknown:
            raise ToolError(f"{where}unknown upstream.{name} key(s): {', '.join(sorted(map(str, unknown)))}")
        sections[name] = value
    suricata = sections["suricata"]
    enabled = suricata.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ToolError(f"{where}upstream.suricata.enabled must be true or false")

    def string(section: str, key: str) -> str | None:
        return _string(sections[section], key, f"{where}upstream.{section}.")

    def local_path(value: str) -> Path:
        # Retain symlinks and parent components for the updater's safety checks.
        return (base / Path(value).expanduser()).absolute()

    def target(key: str, default: str) -> str:
        value = string("publish", key) or default
        path = PurePosixPath(value)
        if (path.is_absolute() or path == PurePosixPath(".")
                or any(part in ("..", ".git") for part in path.parts) or "\\" in value):
            raise ToolError(f"{where}upstream.publish.{key} must be a relative subdirectory")
        return str(path)

    repository = string("publish", "repository")
    if repository and not urlsplit(repository).scheme and not re.match(r"[^/]+@[^:]+:", repository):
        repository = str(_resolve(repository, base))
    config = UpstreamConfig(
        suricata_directory=local_path(string("suricata", "directory") or "rules/suricata/et-open"),
        elastic_submodule=local_path(string("elastic", "submodule") or "external/elastic/detection-rules"),
        suricata_enabled=enabled,
        suricata_url=string("suricata", "url") or ET_OPEN_URL,
        repository=repository,
        base_branch=string("publish", "base_branch") or "main",
        branch=string("publish", "branch"),
        suricata_target=target("suricata_directory", "suricata/et-open"),
        elastic_target=target("elastic_directory", "elastic"),
    )
    first, second = PurePosixPath(config.suricata_target), PurePosixPath(config.elastic_target)
    if first == second or first in second.parents or second in first.parents:
        raise ToolError(f"{where}upstream publish directories must not overlap")
    if enabled and urlsplit(config.suricata_url).scheme != "https":
        raise ToolError(f"{where}upstream.suricata.url must use HTTPS")
    return config


def load_config(
    config_path: str | None = None,
    *,
    rule_dirs: list[str] | None = None,
    profile: str | None = None,
    validate_rule_dirs: bool = True,
) -> Config:
    """Build the effective config from the file, the environment and CLI paths.

    An explicit config path must exist. Without one, config.yml next to the
    scripts is used when present. CLI paths are relative to the working
    directory and replace the file's values. Upstream-only commands skip
    rule-directory existence checks because they do not load Kibana rules.
    """
    if config_path:
        path: Path | None = _resolve(config_path, Path.cwd())
        if not path.is_file():
            raise ToolError(f"config file not found: {path}")
    else:
        path = DEFAULT_CONFIG if DEFAULT_CONFIG.is_file() else None
    data = _read_file(path) if path else {}
    base = path.parent if path else Path.cwd()
    where = f"{path}: " if path else ""

    configured_dirs = data.get("rule_dirs") or []
    if not isinstance(configured_dirs, list) or not all(
        isinstance(value, str) and value.strip() for value in configured_dirs
    ):
        raise ToolError(f"{where}rule_dirs must be a list of paths")
    if rule_dirs:
        dirs = [_resolve(value, Path.cwd()) for value in rule_dirs]
    else:
        dirs = [_resolve(value, base) for value in configured_dirs]
    dirs = list(dict.fromkeys(dirs))
    missing = [str(directory) for directory in dirs if not directory.is_dir()]
    if validate_rule_dirs and missing:
        raise ToolError("rule directories do not exist:\n  " + "\n  ".join(missing))

    pull_directory = _string(data, "pull_directory", where)
    profile_value = _string(data, "profile", where)
    if profile:
        profile_path: Path | None = _resolve(profile, Path.cwd())
    else:
        profile_path = _resolve(profile_value, base) if profile_value else None

    kibana = data.get("kibana") or {}
    elasticsearch = data.get("elasticsearch") or {}
    telemetry = data.get("telemetry") or {}

    patterns = telemetry.get("fallback_index_patterns") or []
    if not isinstance(patterns, list) or not all(isinstance(value, str) and value.strip() for value in patterns):
        raise ToolError(f"{where}telemetry.fallback_index_patterns must be a list of index patterns")

    ignore_ssl = data.get("ignore_ssl_errors")
    if ignore_ssl is None:
        ignore_ssl = os.environ.get("IGNORE_SSL_ERRORS", "").strip().lower() in ("1", "true", "yes")
    elif not isinstance(ignore_ssl, bool):
        raise ToolError(f"{where}ignore_ssl_errors must be true or false")

    preserve_exceptions = data.get("preserve_exceptions", True)
    if not isinstance(preserve_exceptions, bool):
        raise ToolError(f"{where}preserve_exceptions must be true or false")

    def boolean(key: str, default: bool) -> bool:
        value = data.get(key, default)
        if not isinstance(value, bool):
            raise ToolError(f"{where}{key} must be true or false")
        return value

    sync_exceptions = boolean("sync_exceptions", True)
    pull_exceptions = boolean("pull_exceptions", sync_exceptions)
    push_exceptions = boolean("push_exceptions", sync_exceptions)
    exceptions_directory = _string(data, "exceptions_directory", where)

    enabled_only = telemetry.get("enabled_only", False)
    if not isinstance(enabled_only, bool):
        raise ToolError(f"{where}telemetry.enabled_only must be true or false")

    def env(name: str) -> str | None:
        return os.environ.get(name, "").strip() or None

    return Config(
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
        telemetry=Telemetry(
            fallback_index_patterns=tuple(value.strip() for value in patterns),
            lookback=_string(telemetry, "lookback", f"{where}telemetry.") or "24h",
            timestamp_field=_string(telemetry, "timestamp_field", f"{where}telemetry.") or "@timestamp",
            workers=_integer(telemetry, "workers", f"{where}telemetry.", 4),
            msearch_batch_size=_integer(telemetry, "msearch_batch_size", f"{where}telemetry.", 20),
            mapping_cache_ttl=_integer(telemetry, "mapping_cache_ttl", f"{where}telemetry.", 300, 0),
            enabled_only=enabled_only,
        ),
        upstream=_upstream_config(data, base, where),
    )
