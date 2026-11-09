"""Fetch upstream rule sources and publish snapshots to a separate Git repository."""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
from datetime import date
from pathlib import Path, PurePosixPath
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import urlopen

from . import TOOL_ROOT, ToolError
from .config import UpstreamConfig

ELASTIC_RULE_DIRS = ("rules", "rules_building_block")
MAX_DOWNLOAD = 64 * 1024 * 1024
MAX_EXTRACTED = 256 * 1024 * 1024


def git(repository: Path, *args: str, allowed: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            ["git", "-C", str(repository), *args], capture_output=True, text=True,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0",
                 "GIT_LITERAL_PATHSPECS": "0" if args[0] == "check-ignore" else "1"},
        )
    except OSError as exc:
        raise ToolError(f"cannot run git: {exc}") from None
    if result.returncode not in allowed:
        raise ToolError(f"git {' '.join(args[:2])} failed in {repository}: {result.stderr.strip() or result.stdout.strip()}")
    return result


def reject_symlinks(path: Path, root: Path) -> None:
    """Check before resolving so a symlink cannot hide an unmanaged destination."""
    try:
        relative = path.absolute().relative_to(root.resolve())
    except ValueError:
        raise ToolError(f"directory must be inside {root}: {path}") from None
    current = root
    for part in relative.parts:
        if part == ".git":
            raise ToolError(f"unsafe managed directory: {path}")
        current = current.parent if part == ".." else current / part
        if not current.is_relative_to(root):
            raise ToolError(f"directory must stay inside {root}: {path}")
        if current.is_symlink():
            raise ToolError(f"refusing symlink in managed directory: {current}")
    if current == root or path.is_file():
        raise ToolError(f"expected a managed subdirectory: {path}")


def check_local_paths(config: UpstreamConfig) -> str:
    if config.suricata_enabled:
        reject_symlinks(config.suricata_directory, TOOL_ROOT)
        relative = config.suricata_directory.resolve().relative_to(TOOL_ROOT).as_posix()
        # The downloaded source must never be staged into the tooling repository.
        if git(TOOL_ROOT, "check-ignore", "-q", "--", relative, allowed=(0, 1)).returncode:
            raise ToolError(f"download directory must be gitignored in the tooling repository: {relative}")
        if git(TOOL_ROOT, "ls-files", "--", relative).stdout:
            raise ToolError(f"download directory contains tracked tooling files: {relative}")
    reject_symlinks(config.elastic_submodule, TOOL_ROOT)
    elastic_relative = config.elastic_submodule.resolve().relative_to(TOOL_ROOT).as_posix()
    entry = git(TOOL_ROOT, "ls-files", "--stage", "--", elastic_relative).stdout
    if not entry.startswith("160000 ") or entry.count("\n") != 1:
        raise ToolError(f"not a registered Elastic submodule: {elastic_relative}")
    if config.suricata_enabled:
        suricata, elastic = config.suricata_directory.resolve(), config.elastic_submodule.resolve()
        if suricata == elastic or suricata in elastic.parents or elastic in suricata.parents:
            raise ToolError("local Suricata and Elastic directories must not overlap")
    return elastic_relative


def download_archive(url: str, target: Path) -> str:
    digest = hashlib.sha256()
    try:
        with urlopen(url, timeout=60) as response, target.open("wb") as output:
            if urlsplit(response.geturl()).scheme != "https":
                raise ToolError("ET Open download redirected away from HTTPS")
            size = 0
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_DOWNLOAD:
                    raise ToolError("ET Open archive exceeds the 64 MiB download limit")
                digest.update(chunk)
                output.write(chunk)
    except (OSError, URLError) as exc:
        raise ToolError(f"ET Open download failed: {exc}") from None
    return digest.hexdigest()


def unpack_et_open(archive: Path, target: Path) -> int:
    """Copy regular files under rules/ without trusting tar paths or link entries."""
    total = 0
    names: set[str] = set()
    rule_count = 0
    try:
        with tarfile.open(archive, "r:gz") as source:
            for index, member in enumerate(source):
                if index >= 10000:
                    raise ToolError("ET Open archive contains too many entries")
                path = PurePosixPath(member.name)
                if path.is_absolute() or ".." in path.parts or ".git" in path.parts or "\\" in member.name:
                    raise ToolError(f"unsafe archive path: {member.name}")
                if not path.parts or path.parts[0] != "rules" or not (member.isfile() or member.isdir()):
                    raise ToolError(f"unexpected archive entry: {member.name}")
                if member.isdir():
                    continue
                relative = path.relative_to("rules")
                if relative == PurePosixPath(".") or str(relative) in names:
                    raise ToolError(f"duplicate or invalid archive entry: {member.name}")
                names.add(str(relative))
                total += member.size
                if total > MAX_EXTRACTED:
                    raise ToolError("ET Open archive exceeds the 256 MiB expanded limit")
                destination = target / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                stream = source.extractfile(member)
                if stream is None:
                    raise ToolError(f"cannot read archive entry: {member.name}")
                with stream, destination.open("wb") as output:
                    shutil.copyfileobj(stream, output)
                if relative.suffix == ".rules" and member.size:
                    rule_count += 1
    except (OSError, tarfile.TarError, EOFError) as exc:
        raise ToolError(f"invalid ET Open archive: {exc}") from None
    if not rule_count:
        raise ToolError("ET Open archive contains no non-empty .rules files")
    return rule_count


def mirror_directory(source: Path, target: Path) -> None:
    """Replace a directory snapshot, including files retired upstream."""
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(source, target)


def replace_download(source: Path, target: Path) -> None:
    """Prepare a complete replacement before moving the previous download aside."""
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f".{target.name}-", dir=target.parent) as temporary:
        staging = Path(temporary)
        replacement, previous = staging / "new", staging / "previous"
        shutil.copytree(source, replacement)
        if target.exists():
            target.rename(previous)
        try:
            replacement.rename(target)
        except OSError:
            if previous.exists():
                previous.rename(target)
            raise


def pull(config: UpstreamConfig) -> None:
    elastic_relative = check_local_paths(config)
    # An advanced gitlink from a previous pull is fine; edits inside it are not.
    if (config.elastic_submodule / ".git").exists():
        status = git(config.elastic_submodule, "status", "--porcelain", "--untracked-files=all").stdout
        if status:
            raise ToolError("Elastic submodule has local changes; commit or stash them before pulling")
    with tempfile.TemporaryDirectory(prefix="et-open-") as temporary:
        staging = Path(temporary)
        archive, extracted = staging / "rules.tar.gz", staging / "rules"
        if config.suricata_enabled:
            print(f"Downloading ET Open from {config.suricata_url} ...", flush=True)
            checksum = download_archive(config.suricata_url, archive)
            count = unpack_et_open(archive, extracted)
        else:
            print("Suricata updates are disabled; skipping ET Open.")
        print("Updating the Elastic submodule from upstream ...", flush=True)
        git(TOOL_ROOT, "submodule", "update", "--init", "--remote", "--checkout", "--", elastic_relative)
        if config.suricata_enabled:
            replace_download(extracted, config.suricata_directory)
            print(f"ET Open: {count} category files -> {config.suricata_directory}\nArchive SHA-256: {checksum}")
    revision = git(config.elastic_submodule, "rev-parse", "HEAD").stdout.strip()
    print(f"Elastic: {revision}\nThe Elastic gitlink is updated locally; no tooling commit was created.")


def repository_identity(value: str) -> str:
    """Compare local paths and common SSH/HTTPS spellings of the same remote."""
    scp = re.match(r"[^/]+@([^:]+):(.+)", value)
    parsed = urlsplit(value)
    if scp:
        identity = f"{scp[1].lower()}/{scp[2]}"
    elif parsed.hostname:
        identity = f"{parsed.hostname.lower()}/{parsed.path.lstrip('/')}"
    else:
        identity = str(Path(parsed.path if parsed.scheme == "file" else value).expanduser().resolve())
    return identity.rstrip("/").removesuffix(".git").rstrip("/")


def check_publish_repository(config: UpstreamConfig) -> None:
    if not config.repository or "REPLACE_ME" in config.repository:
        raise ToolError("set upstream.publish.repository in config.yml to your rules repository before publishing")
    identity = repository_identity(config.repository)
    tooling = {repository_identity(str(TOOL_ROOT))}
    for remote in git(TOOL_ROOT, "remote").stdout.splitlines():
        for direction in ((), ("--push",)):
            urls = git(TOOL_ROOT, "remote", "get-url", *direction, "--all", remote).stdout.splitlines()
            tooling.update(map(repository_identity, urls))
    if identity in tooling:
        raise ToolError("upstream.publish.repository must be a separate rules repository, not detection-tooling")


def check_sources(config: UpstreamConfig) -> str:
    check_local_paths(config)
    if config.suricata_enabled and (not config.suricata_directory.is_dir()
                                    or not any(config.suricata_directory.rglob("*.rules"))):
        raise ToolError("ET Open rules are missing; run sync.py update first")
    for name in ELASTIC_RULE_DIRS:
        directory = config.elastic_submodule / name
        if not directory.is_dir() or not any(directory.rglob("*.toml")):
            raise ToolError(f"Elastic rules are missing in {directory}; run sync.py update first")
    if git(config.elastic_submodule, "status", "--porcelain", "--untracked-files=all").stdout:
        raise ToolError("Elastic submodule has local changes; refusing to publish an untracked snapshot")
    sources = [config.elastic_submodule / name for name in ELASTIC_RULE_DIRS]
    if config.suricata_enabled:
        sources.append(config.suricata_directory)
    for source in sources:
        if any(path.is_symlink() for path in source.rglob("*")):
            raise ToolError(f"refusing symlinks in source rules: {source}")
    return git(config.elastic_submodule, "rev-parse", "HEAD").stdout.strip()


def publish(config: UpstreamConfig, *, branch: str | None = None, no_push: bool = False,
            dry_run: bool = False) -> None:
    check_publish_repository(config)
    revision = check_sources(config)
    branch = branch or config.branch or f"update-{date.today().isoformat()}"
    git(TOOL_ROOT, "check-ref-format", f"refs/heads/{branch}")
    git(TOOL_ROOT, "check-ref-format", "--branch", branch)
    git(TOOL_ROOT, "check-ref-format", f"refs/heads/{config.base_branch}")
    if branch == config.base_branch:
        raise ToolError("update branch must differ from upstream.publish.base_branch")
    cache = TOOL_ROOT / ".cache" / "rule-updates"
    cache.mkdir(parents=True, exist_ok=True)
    workspace = Path(tempfile.mkdtemp(prefix="publish-", dir=cache))
    checkout = workspace / "repository"
    keep = False
    try:
        print(f"Cloning rules repository ({config.base_branch}) ...", flush=True)
        git(workspace, "clone", "--single-branch", "--branch", config.base_branch,
            "--no-recurse-submodules", "--", str(config.repository), str(checkout))
        managed = [config.elastic_target]
        elastic_target = checkout / config.elastic_target
        reject_symlinks(elastic_target, checkout)
        if config.suricata_enabled:
            suricata_target = checkout / config.suricata_target
            reject_symlinks(suricata_target, checkout)
            mirror_directory(config.suricata_directory, suricata_target)
            managed.append(config.suricata_target)
        # The entire Elastic target is managed, including removal of retired files.
        if elastic_target.exists():
            shutil.rmtree(elastic_target)
        elastic_target.mkdir(parents=True)
        for name in ELASTIC_RULE_DIRS:
            shutil.copytree(config.elastic_submodule / name, elastic_target / name)
        for name in ("LICENSE.txt", "NOTICE.txt"):
            source = config.elastic_submodule / name
            if source.is_file():
                shutil.copyfile(source, elastic_target / name)
        git(checkout, "add", "-A", "--", *managed)
        if git(checkout, "diff", "--cached", "--quiet", allowed=(0, 1)).returncode == 0:
            print("Rules are already current; no branch, commit or push needed.")
            return
        print(git(checkout, "diff", "--cached", "--stat").stdout, end="")
        if dry_run:
            print("Dry run complete; no branch, commit or push created.")
            return
        existing = git(checkout, "ls-remote", "--exit-code", "--heads", "origin",
                       f"refs/heads/{branch}", allowed=(0, 2))
        if existing.returncode == 0:
            raise ToolError(f"remote branch already exists: {branch}; set --branch or upstream.publish.branch to a new name")
        git(checkout, "switch", "-c", branch)
        keep = True
        subject = "Update Suricata and Elastic rules" if config.suricata_enabled else "Update Elastic rules"
        provenance = f"Elastic source revision: {revision}"
        if config.suricata_enabled:
            provenance = f"ET Open source: {config.suricata_url}\n{provenance}"
        git(checkout, "commit", "-m", subject, "-m", provenance)
        commit = git(checkout, "rev-parse", "HEAD").stdout.strip()
        print(f"Created branch {branch}\nCommit: {commit}")
        if no_push:
            command = shlex.join(["git", "-C", str(checkout), "push", "-u", "origin", branch])
            print(f"Checkout retained at: {checkout}\nPush when ready: {command}")
            return
        # An empty lease requires the remote branch to be absent, even if it races
        # the earlier existence check. This cannot replace an existing branch.
        git(checkout, "push", "--set-upstream", f"--force-with-lease=refs/heads/{branch}:",
            "origin", f"HEAD:refs/heads/{branch}")
        remote = git(checkout, "ls-remote", "--heads", "origin", f"refs/heads/{branch}").stdout.split()
        if not remote or remote[0] != commit:
            raise ToolError(f"could not verify the pushed branch {branch}")
        keep = False
        print(f"Pushed and verified {branch}; ready to merge in your rules repository.")
    except (ToolError, OSError, KeyboardInterrupt):
        keep = checkout.exists()
        if keep:
            print(f"Publication stopped. Checkout retained at: {checkout}")
        raise
    finally:
        if not keep:
            shutil.rmtree(workspace)
