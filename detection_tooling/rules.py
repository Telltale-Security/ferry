"""Local rule loading and rule content comparison.

Loading a rule parses and validates its query, which is slow for ES|QL. Two
things keep it fast:

* Loaded rules are cached in .cache/rules/, keyed by each file's content.
  A cache file belongs to one exact version of the Elastic library (its
  files, installed packages and DR_* settings), so a library change starts
  a fresh cache. Only new or changed rule files are parsed again.
* Uncached files are parsed in parallel worker processes.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import sys
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import TOOL_ROOT, ToolError, elastic_library, use_elastic_library

_LOG = logging.getLogger("detection_tooling")

CACHE_DIR = TOOL_ROOT / ".cache" / "rules"
CACHE_FORMAT = 1
KEEP_CACHES = 3  # cache files kept for older library versions
# Each worker holds Elastic's schemas and query parsers (about 0.9 GB), and
# each one warms up its ES|QL parser separately, so more than 8 rarely helps.
MAX_WORKERS = 8
WORKER_MEMORY = 1 << 30
SERIAL_LIMIT = 40  # fewer uncached files than this are parsed in-process
SHOWN_FAILURES = 10


@dataclass(frozen=True)
class LocalRule:
    """One loaded rule file: its identity and its Kibana API payload."""

    id: str
    name: str
    path: Path
    payload: dict[str, Any]


@dataclass
class LoadResult:
    rules: list[LocalRule] = field(default_factory=list)
    failures: list[tuple[Path, str]] = field(default_factory=list)
    cached: int = 0  # rules taken from the cache
    parsed: int = 0  # rule files parsed and validated in this run
    seconds: float = 0.0


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------
def _library_fingerprint() -> str:
    """Identify everything besides the rule file that shapes a loaded rule."""
    from importlib import metadata

    digest = hashlib.sha256(f"{CACHE_FORMAT}|{sys.version_info[:2]}".encode())
    for distribution in sorted(f"{d.metadata['Name']}=={d.version}" for d in metadata.distributions()):
        digest.update(distribution.encode())
    for name, value in sorted(os.environ.items()):
        if name.startswith("DR_") or name == "CUSTOM_RULES_DIR":
            digest.update(f"{name}={value}".encode())
    # A custom rules directory holds rules (cached by content) next to config.
    custom = os.environ.get("CUSTOM_RULES_DIR")
    library = elastic_library()
    roots = [(library / "detection_rules", False), (library / "lib", False)]
    if custom:
        roots.append((Path(custom), True))
    for root, skip_rules in roots:
        for directory, subdirectories, files in os.walk(root):
            subdirectories[:] = sorted(name for name in subdirectories if name != "__pycache__")
            for name in sorted(files):
                if name.endswith(".pyc") or (skip_rules and name.endswith(".toml")):
                    continue
                path = Path(directory) / name
                stat = path.stat()
                digest.update(f"{path.relative_to(root)}|{stat.st_size}|{stat.st_mtime_ns}".encode())
    return digest.hexdigest()


class _Cache:
    """Loaded rules keyed by the SHA-256 of their file's content."""

    def __init__(self, enabled: bool, directory: Path | None = None):
        self.directory = directory
        self.enabled = enabled = enabled and directory is not None
        self.path: Path | None = None
        self.entries: dict[str, Any] = {}
        self.added = 0
        if not enabled:
            return
        self.path = directory / f"{_library_fingerprint()[:32]}.json"
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if isinstance(data, dict) and data.get("format") == CACHE_FORMAT and isinstance(data.get("entries"), dict):
            self.entries = data["entries"]

    def get(self, key: str) -> Any:
        return self.entries.get(key) if self.enabled else None

    def put(self, key: str, entry: Any) -> None:
        if self.enabled:
            self.entries[key] = entry
            self.added += 1

    def save(self) -> None:
        if not self.enabled or not self.added or self.path is None:
            return
        temporary: Path | None = None
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=self.directory, prefix=".rules-", suffix=".tmp", delete=False,
            ) as stream:
                temporary = Path(stream.name)
                json.dump({"format": CACHE_FORMAT, "entries": self.entries}, stream)
            os.replace(temporary, self.path)
            temporary = None
            older = sorted(
                (path for path in self.directory.glob("*.json") if path != self.path),
                key=lambda path: path.stat().st_mtime, reverse=True,
            )
            for path in older[KEEP_CACHES:]:
                path.unlink(missing_ok=True)
        except OSError as exc:
            # The cache only saves time; a run never fails because of it.
            _LOG.warning("could not update the rule cache in %s: %s", self.directory, exc)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------
def _format_messages(messages: Any) -> str:
    if isinstance(messages, dict):
        return "; ".join(
            f"{key}: {' '.join(map(str, value)) if isinstance(value, list) else _format_messages(value)}"
            for key, value in messages.items()
        )
    return str(messages)


def schema_error(exc: Exception) -> str:
    """Describe a rule loading error readably.

    A rule is checked against every rule type's schema, so a single mistake
    comes back once per type. Report only the type that matches the rule.
    """
    messages = getattr(exc, "messages", None)
    candidates = messages.get("rule") if isinstance(messages, dict) else None
    if isinstance(candidates, list):
        for candidate in candidates:
            candidate_messages = getattr(candidate, "messages", candidate)
            if isinstance(candidate_messages, dict) and "type" not in candidate_messages:
                return _format_messages(candidate_messages)
    return _format_messages(messages) if messages else str(exc)


def parse_rule_files(paths: list[str]) -> list[tuple[str, str, Any]]:
    """Parse and validate rule files in this process.

    Returns (path, kind, value) per file, where kind is "rule" with
    (id, name, payload), "deprecated", or "error" with a message.
    """
    from detection_rules.rule_loader import RuleCollection

    collection = RuleCollection()
    results: list[tuple[str, str, Any]] = []
    for path in paths:
        try:
            data = collection.deserialize_toml_string(Path(path).read_text(encoding="utf-8"))
            rule = collection.load_dict(data, path=Path(path))
            if (data.get("metadata") or {}).get("maturity") == "deprecated":
                results.append((path, "deprecated", None))
                continue
            # A JSON round trip gives cached and fresh payloads the same types.
            payload = json.loads(json.dumps(rule.contents.to_api_format()))
            results.append((path, "rule", (rule.id, rule.name, payload)))
        except Exception as exc:
            results.append((path, "error", schema_error(exc)))
    return results


def _available_memory() -> int | None:
    try:
        with open("/proc/meminfo", encoding="ascii") as stream:
            for line in stream:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def worker_count(files: int) -> int:
    cpus = (os.process_cpu_count() if hasattr(os, "process_cpu_count") else os.cpu_count()) or 1
    count = min(MAX_WORKERS, cpus, max(1, files // 20))
    memory = _available_memory()
    if memory:
        count = min(count, max(1, memory // WORKER_MEMORY))
    return count


def _balanced_chunks(files: list[tuple[str, bool]], count: int) -> list[list[str]]:
    """Deal files out round-robin, slow ES|QL rules first, so workers finish together."""
    ordered = [path for path, slow in files if slow] + [path for path, slow in files if not slow]
    return [chunk for chunk in (ordered[index::count] for index in range(count)) if chunk]


def _parse(files: list[tuple[str, bool]], workers: int, progress: Callable[[str], None] | None = None) -> dict[str, tuple[str, Any]]:
    paths = [path for path, _slow in files]
    if workers <= 1 or len(files) < SERIAL_LIMIT:
        return {path: (kind, value) for path, kind, value in parse_rule_files(paths)}

    emit = progress or _LOG.info
    emit(f"Parsing {len(files)} rule files with {workers} workers ...")
    results: dict[str, tuple[str, Any]] = {}
    interactive = progress is not None and sys.stdout.isatty()
    try:
        # Workers load the same Elastic version as this process.
        with ProcessPoolExecutor(max_workers=workers, initializer=use_elastic_library,
                                 initargs=(elastic_library(),)) as pool:
            futures = [pool.submit(parse_rule_files, chunk) for chunk in _balanced_chunks(files, workers * 4)]
            for future in as_completed(futures):
                for path, kind, value in future.result():
                    results[path] = (kind, value)
                if interactive:
                    print(f"\r  {len(results)}/{len(files)} parsed", end="", flush=True)
    except (OSError, RuntimeError) as exc:  # e.g. no permission to start processes
        _LOG.warning("parallel parsing failed (%s); parsing in this process", exc)
        return {path: (kind, value) for path, kind, value in parse_rule_files(paths)}
    if interactive:
        print()
    return results


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------
def rule_files(dirs: tuple[Path, ...] | list[Path]) -> list[Path]:
    """Every TOML file under the directories, in load order."""
    files: list[Path] = []
    for directory in dirs:
        files.extend(sorted(directory.rglob("*.toml")))
    return list(dict.fromkeys(path.resolve() for path in files))


def load_rule_files(dirs: tuple[Path, ...] | list[Path], *, use_cache: bool = True,
                    cache_dir: Path | None = None, progress: Callable[[str], None] | None = None) -> LoadResult:
    """Load every rule under the directories, collecting failures instead of stopping."""
    started = time.perf_counter()
    cache = _Cache(use_cache, cache_dir)
    result = LoadResult()
    files = rule_files(dirs)
    keys: dict[Path, str] = {}
    entries: dict[Path, Any] = {}
    to_parse: list[tuple[str, bool]] = []
    for path in files:
        try:
            content = path.read_bytes()
        except OSError as exc:
            result.failures.append((path, f"could not read the file: {exc}"))
            continue
        keys[path] = hashlib.sha256(content).hexdigest()
        cached = cache.get(keys[path])
        if cached is not None:
            entries[path] = cached
            result.cached += 1 if cached.get("id") else 0
        else:
            to_parse.append((str(path), b'language = "esql"' in content))

    if to_parse:
        parsed = _parse(to_parse, worker_count(len(to_parse)), progress=progress)
        for path_text, _slow in to_parse:
            path = Path(path_text)
            kind, value = parsed[path_text]
            if kind == "error":
                result.failures.append((path, value))
                continue
            entry = {"deprecated": True} if kind == "deprecated" else dict(zip(("id", "name", "payload"), value))
            entries[path] = entry
            cache.put(keys[path], entry)
            result.parsed += 1 if kind == "rule" else 0
    cache.save()

    # Rule IDs and names must be unique across every directory, as in the
    # Elastic library; the later file in load order is reported.
    ids: dict[str, LocalRule] = {}
    names: dict[str, LocalRule] = {}
    for path in files:
        entry = entries.get(path)
        if not entry or entry.get("deprecated"):
            continue
        rule = LocalRule(entry["id"], entry["name"], path, entry["payload"])
        if rule.id in ids:
            result.failures.append((path, f"rule ID {rule.id} collides with {ids[rule.id].path}"))
        elif rule.name in names:
            result.failures.append((path, f"rule name {rule.name!r} collides with {names[rule.name].path}"))
        else:
            ids[rule.id] = names[rule.name] = rule
            result.rules.append(rule)
    result.seconds = time.perf_counter() - started
    return result


def describe_load(result: LoadResult) -> str:
    sources = []
    if result.cached:
        sources.append(f"{result.cached} from cache")
    if result.parsed:
        sources.append(f"{result.parsed} parsed")
    detail = f" ({', '.join(sources)})" if sources else ""
    return f"Loaded {len(result.rules)} rules{detail} in {result.seconds:.1f}s"


def print_sources(dirs: tuple[Path, ...] | list[Path]) -> None:
    print(f"Loading rules from {len(dirs)} director{'y' if len(dirs) == 1 else 'ies'} ...")
    for directory in dirs:
        print(f"  - {directory}")


def load_rules(dirs: tuple[Path, ...] | list[Path], *, use_cache: bool = True,
               cache_dir: Path | None = None, progress: Callable[[str], None] | None = None) -> list[LocalRule]:
    """Load every rule under the directories; fail if any rule file is invalid."""
    emit = progress or _LOG.info
    emit(f"Loading rules from {len(dirs)} director{'y' if len(dirs) == 1 else 'ies'} ...")
    for directory in dirs:
        emit(f"  - {directory}")
    result = load_rule_files(dirs, use_cache=use_cache, cache_dir=cache_dir, progress=progress)
    if result.failures:
        lines = [f"  {path}: {message}" for path, message in result.failures[:SHOWN_FAILURES]]
        if len(result.failures) > SHOWN_FAILURES:
            lines.append(f"  ... and {len(result.failures) - SHOWN_FAILURES} more")
        raise ToolError(
            f"{len(result.failures)} rule file(s) could not be loaded; "
            "run validate.py rules for details:\n" + "\n".join(lines)
        )
    emit(describe_load(result) + "\n")
    return result.rules


def payloads(rules: list[LocalRule]) -> list[dict[str, Any]]:
    """Fresh copies of the rules' Kibana payloads, safe to modify."""
    return [copy.deepcopy(rule.payload) for rule in rules]

# Kibana bookkeeping that is not rule content. Enablement is compared
# separately because push changes it without importing the rule.
IGNORED_FIELDS = frozenset({
    "created_at", "created_by", "enabled", "execution_summary", "id", "immutable",
    "output_index", "revision", "rule_source", "updated_at", "updated_by", "version",
})

# Values Kibana fills in when a rule leaves them out.
KIBANA_DEFAULTS: dict[str, Any] = {
    "actions": [],
    "author": [],
    "exceptions_list": [],
    "false_positives": [],
    "from": "now-6m",
    "interval": "5m",
    "max_signals": 100,
    "references": [],
    "related_integrations": [],
    "required_fields": [],
    "risk_score_mapping": [],
    "setup": "",
    "severity_mapping": [],
    "threat": [],
    "to": "now",
}


def comparable(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize a rule so local and Kibana copies compare by content only."""
    result = {key: copy.deepcopy(value) for key, value in payload.items() if key not in IGNORED_FIELDS}
    for key, default in KIBANA_DEFAULTS.items():
        if result.get(key) is None:
            result[key] = copy.deepcopy(default)
    # Kibana computes the ECS flag itself and stores ML job ids as a list.
    if isinstance(result.get("required_fields"), list):
        result["required_fields"] = [
            {"name": field.get("name"), "type": field.get("type")} if isinstance(field, dict) else field
            for field in result["required_fields"]
        ]
    if isinstance(result.get("machine_learning_job_id"), str):
        result["machine_learning_job_id"] = [result["machine_learning_job_id"]]
    # An exception reference's id is the list's Kibana object id, which differs
    # between Kibana instances; list_id and namespace identify the list.
    if isinstance(result.get("exceptions_list"), list):
        references = [
            {key: reference.get(key) for key in ("list_id", "namespace_type", "type")}
            for reference in result["exceptions_list"] if isinstance(reference, dict)
        ]
        result["exceptions_list"] = sorted(
            references, key=lambda reference: (str(reference["list_id"]), str(reference["namespace_type"])),
        )
    return {key: value for key, value in result.items() if value is not None}


def differences(local: dict[str, Any], remote: dict[str, Any]) -> list[tuple[str, Any, Any]]:
    """Return (field, remote value, local value) for each content field that differs.

    Values are normalized; None means the field is not set on that side.
    """
    left, right = comparable(local), comparable(remote)
    return [
        (key, right.get(key), left.get(key))
        for key in sorted(left.keys() | right.keys())
        if left.get(key) != right.get(key)
    ]


def changed_fields(local: dict[str, Any], remote: dict[str, Any]) -> list[str]:
    """List the content fields that differ between two API-format rules."""
    return [key for key, _remote, _local in differences(local, remote)]
