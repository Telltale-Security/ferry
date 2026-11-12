"""Fetch upstream rule sources and publish snapshots to a separate Git repository."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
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
TARGETS = ("suricata", "elastic", "all")
COMMIT_ID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")  # SHA-1, or SHA-256 repositories
# Shipped inside the Elastic checkout and loaded from it, so never installed.
BUNDLED_PACKAGES = {"detection-rules-kql", "detection-rules-kibana"}


@dataclass(frozen=True)
class Sources:
    """The upstream rule sets one run covers."""

    suricata: bool = True
    elastic: bool = True
    # Suricata is switched off in the config and the run did not ask for it by name.
    skipped_suricata: bool = False


def resolve_sources(config: UpstreamConfig, target: str | None = None) -> Sources:
    """Turn a command-line target into the sources to process.

    ``all`` (and no target, used by ``publish``) covers every enabled source.
    Naming ``suricata`` while the config disables it is an error rather than a
    silent no-op.
    """
    if target not in (None, *TARGETS):
        raise ToolError(f"unknown target {target!r}; choose from {', '.join(TARGETS)}")
    if target == "suricata" and not config.suricata_enabled:
        raise ToolError("Suricata updates are disabled (upstream.suricata.enabled: false); "
                        "enable them in the config to use the suricata target")
    wants_suricata = target in (None, "suricata", "all")
    suricata = wants_suricata and config.suricata_enabled
    return Sources(suricata=suricata, elastic=target in (None, "elastic", "all"),
                   skipped_suricata=wants_suricata and not suricata)


@dataclass(frozen=True)
class RemoteAccess:
    """How Git reaches the rules repository: a token and/or relaxed certificate checking.

    Everything here is handed to Git through its environment and limited to the repository's URL.
    """

    host: str
    env: dict[str, str]
    secrets: tuple[str, ...] = ()  # scrubbed from any text shown to the user
    token: bool = False  # a personal access token is sent
    verify_tls: bool = True  # False: certificate errors are ignored for this repository


# Git's wording depends on its TLS library: "SSL certificate problem: ..." (older curl) and
# "SSL certificate OpenSSL verify result: ..." (current) both start with "SSL certificate".
TLS_ERRORS = ("SSL certificate", "server certificate verification failed", "certificate verify failed",
              "no alternative certificate subject name", "unable to get local issuer certificate")
AUTH_REQUIRED_ERRORS = ("terminal prompts disabled", "could not read Username", "Authentication failed",
                        "Invalid username or password")
AUTH_REJECTED_ERRORS = ("Authentication failed", "error: 401", "error: 403", "Permission to")


def git(repository: Path, *args: str, allowed: tuple[int, ...] = (0,),
        options: tuple[str, ...] = (), access: RemoteAccess | None = None) -> subprocess.CompletedProcess[str]:
    """Run git in ``repository``; ``options`` are global options such as ``-c key=value``.

    ``access`` is only passed for commands that contact the rules repository.
    """
    try:
        result = subprocess.run(
            ["git", "-C", str(repository), *options, *args], capture_output=True, text=True,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0",
                 "GIT_LITERAL_PATHSPECS": "0" if args[0] == "check-ignore" else "1",
                 **(access.env if access else {})},
        )
    except OSError as exc:
        raise ToolError(f"cannot run git: {exc}") from None
    if result.returncode not in allowed:
        message = result.stderr.strip() or result.stdout.strip()
        for secret in access.secrets if access else ():
            message = message.replace(secret, "***")
        raise ToolError(f"git {' '.join(args[:2])} failed in {repository}: {message}")
    return result


def remote_access(config: UpstreamConfig) -> RemoteAccess | None:
    """The token and TLS settings for the rules repository, or None when neither applies.

    Both are set through ``GIT_CONFIG_*`` environment variables and scoped to the repository's
    own URL, so they never reach other remotes, a command line, the URL or the checkout's
    .git/config. The token becomes an HTTP Basic ``Authorization`` header. Ignoring TLS errors
    (``ignore_ssl_errors``, or IGNORE_SSL_ERRORS) turns certificate verification off for this
    repository only. Both apply to HTTPS repositories; SSH, local and plain-HTTP ones ignore them.
    """
    if not config.repository:
        return None
    parsed = urlsplit(config.repository)
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    token = config.git_token
    if token and re.search(r"[\s\x00-\x1f\x7f]", token):
        raise ToolError(f"{config.token_env} contains whitespace or control characters; "
                        "it should hold the token and nothing else")
    host = parsed.netloc.rpartition("@")[2]  # any user info is dropped from the scope
    scope = f"http.https://{host}{parsed.path}"
    settings: list[tuple[str, str]] = []
    secrets: tuple[str, ...] = ()
    if token:
        encoded = base64.b64encode(f"{config.username}:{token}".encode()).decode()
        settings.append((f"{scope}.extraHeader", f"Authorization: Basic {encoded}"))
        secrets = (token, encoded)
    if config.ignore_ssl_errors:
        settings.append((f"{scope}.sslVerify", "false"))
    if not settings:
        return None
    try:
        count = int(os.environ.get("GIT_CONFIG_COUNT") or 0)
    except ValueError:
        count = 0
    env = {"GIT_CONFIG_COUNT": str(count + len(settings))}  # keep any configuration already passed this way
    for offset, (key, value) in enumerate(settings, start=count):
        env[f"GIT_CONFIG_KEY_{offset}"] = key
        env[f"GIT_CONFIG_VALUE_{offset}"] = value
    return RemoteAccess(host=host, env=env, secrets=secrets, token=bool(token),
                        verify_tls=not config.ignore_ssl_errors)


def remote_hint(config: UpstreamConfig, access: RemoteAccess | None, message: str) -> str:
    """Say what to try when a failed remote Git command looks like a certificate or authentication problem."""
    if not config.repository or urlsplit(config.repository).scheme != "https":
        return ""
    if (access is None or access.verify_tls) and any(text in message for text in TLS_ERRORS):
        return ("\nGit could not verify the rules repository's TLS certificate. Make Git trust your certificate "
                "authority (http.sslCAInfo or GIT_SSL_CAINFO) or, if you accept the risk, set IGNORE_SSL_ERRORS=true "
                "in .env (or ignore_ssl_errors: true in the config) to skip verification for this repository.")
    if access is None or not access.token:
        if any(text in message for text in AUTH_REQUIRED_ERRORS):
            return (f"\nThe rules repository needs credentials. Set a personal access token as {config.token_env} "
                    "in .env, or configure a Git credential helper.")
    elif any(text in message for text in AUTH_REJECTED_ERRORS):
        return (f"\nThe token in {config.token_env} was rejected or can't write to the repository. "
                "Check that it hasn't expired and has write access to it.")
    return ""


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


def check_download_directory(path: Path, label: str) -> None:
    """A downloaded source must never be staged into the tooling repository."""
    reject_symlinks(path, TOOL_ROOT)
    relative = path.resolve().relative_to(TOOL_ROOT).as_posix()
    if git(TOOL_ROOT, "check-ignore", "-q", "--", relative, allowed=(0, 1)).returncode:
        raise ToolError(f"{label} must be gitignored in the tooling repository: {relative}")
    if git(TOOL_ROOT, "ls-files", "--", relative).stdout:
        raise ToolError(f"{label} contains tracked tooling files: {relative}")


def check_local_paths(config: UpstreamConfig, sources: Sources) -> None:
    """Check the local directories this run uses."""
    if sources.suricata:
        check_download_directory(config.suricata_directory, "download directory")
    if sources.elastic:
        check_download_directory(config.elastic_directory, "Elastic checkout")
    if sources.suricata:
        suricata, elastic = config.suricata_directory.resolve(), config.elastic_directory.resolve()
        if suricata == elastic or suricata in elastic.parents or elastic in suricata.parents:
            raise ToolError("local Suricata and Elastic directories must not overlap")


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


@contextlib.contextmanager
def staging_beside(target: Path) -> Iterator[Path]:
    """A temporary directory next to ``target``, so a replacement moves into place with one rename."""
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f".{target.name}-", dir=target.parent) as temporary:
        yield Path(temporary)


def swap_in(replacement: Path, target: Path) -> None:
    """Move ``replacement`` to ``target``. The previous contents wait beside it and go with its staging directory."""
    previous = replacement.with_name(f"{replacement.name}-previous")
    if target.exists():
        target.rename(previous)
    try:
        replacement.rename(target)
    except OSError:
        if previous.exists():
            previous.rename(target)
        raise


def replace_download(source: Path, target: Path) -> None:
    """Prepare a complete replacement before moving the previous download aside."""
    with staging_beside(target) as staging:
        replacement = staging / "new"
        shutil.copytree(source, replacement)
        swap_in(replacement, target)


def branch_order(branch: str) -> tuple[int, int, int, str]:
    """Sorts version branches numerically (9.10 after 9.9), followed by other branches such as main."""
    match = re.fullmatch(r"(\d+)\.(\d+)", branch)
    return (0, int(match[1]), int(match[2]), "") if match else (1, 0, 0, branch)


def read_lock(path: Path) -> dict[str, str]:
    """The pinned commit per Elastic branch; empty when there is no lock file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise ToolError(f"cannot read {path}: {exc}") from None
    pins = data.get("elastic") if isinstance(data, dict) else None
    if not isinstance(pins, dict) or not all(
            isinstance(branch, str) and branch.strip() and isinstance(commit, str) and COMMIT_ID.fullmatch(commit)
            for branch, commit in pins.items()):
        raise ToolError(f'{path} must map each Elastic branch to a full commit ID under "elastic"; '
                        "restore it from Git or run sync.py update elastic")
    return pins


def write_lock(path: Path, branch: str, commit: str) -> bool:
    """Pin one branch and keep the others; returns whether the lock file changed."""
    pins = {**read_lock(path), branch: commit}
    ordered = dict(sorted(pins.items(), key=lambda item: branch_order(item[0])))
    text = json.dumps({"elastic": ordered}, indent=2) + "\n"
    if path.is_file() and path.read_text(encoding="utf-8") == text:
        return False
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)
    return True


def config_option(config: UpstreamConfig) -> str:
    """The --config option that selects this config again, for advice in messages."""
    return f" --config {shlex.quote(config.config_argument)}" if config.config_argument else ""


def checkout_revision(config: UpstreamConfig) -> str | None:
    """The commit checked out for the config's Elastic version, or None when it has no Git metadata.

    A prep.py bundle has none; prep.py made sure it was the pinned commit before packing it.
    """
    directory = config.elastic_directory
    # Without its own .git, Git would answer for the tooling repository instead.
    if not (directory / ".git").exists():
        return None
    try:
        return git(directory, "rev-parse", "HEAD").stdout.strip()
    except ToolError as exc:
        raise ToolError(f"{exc}\nThe Elastic checkout is damaged; delete {directory} and run the command again.") from None


def reusable_revision(config: UpstreamConfig) -> str | None:
    """The checkout's commit when it may stay as it is rather than be downloaded again.

    A .git file instead of a directory marks an old submodule checkout, whose history lives in the
    tooling repository's .git/modules; it is always replaced by a self-contained one.
    """
    return None if (config.elastic_directory / ".git").is_file() else checkout_revision(config)


def check_unmodified(config: UpstreamConfig, consequence: str) -> None:
    """Stop when files in the Elastic checkout differ from its commit."""
    directory = config.elastic_directory
    if checkout_revision(config) and git(directory, "status", "--porcelain", "--untracked-files=all").stdout:
        raise ToolError(f"the Elastic {config.elastic_branch} checkout has local changes; {consequence} "
                        f"(git -C {directory} status lists them)")


def elastic_ref(config: UpstreamConfig) -> str:
    return f"refs/heads/{config.elastic_branch}"


def new_checkout(destination: Path) -> Path:
    """An empty repository for an Elastic download.

    Every command that contacts the Elastic repository runs in it, so none picks up settings from the
    tooling repository's own .git/config, such as a relaxed http.sslVerify.
    """
    destination.mkdir()
    git(destination, "init", "--quiet")
    return destination


def newest_elastic_commit(config: UpstreamConfig, checkout: Path) -> str:
    """Ask the Elastic repository for the newest commit of the config's branch."""
    ref = elastic_ref(config)
    result = git(checkout, "ls-remote", "--exit-code", "--", config.elastic_repository, ref, allowed=(0, 2))
    commits = [line.split()[0] for line in result.stdout.splitlines() if line.split()[1:] == [ref]]
    if commits:
        return commits[0]
    if config.elastic_version:
        raise ToolError(f"cannot find Elastic version {config.elastic_version} in {config.elastic_repository}; "
                        "check that upstream.elastic.version names an Elastic branch, such as 9.5")
    raise ToolError(f"{config.elastic_repository} has no {config.elastic_branch} branch; "
                    "set upstream.elastic.version to your Elastic version")


def fetch_elastic(config: UpstreamConfig, destination: Path, ref: str) -> str:
    """Fetch one commit (by ID, or a branch's newest) into a shallow checkout from new_checkout; returns the commit."""
    try:
        git(destination, "fetch", "--quiet", "--depth", "1", "--no-tags", "--", config.elastic_repository, ref)
    except ToolError as exc:
        hint = ("\nThe repository must allow fetching a commit by its ID, as GitHub and GitLab do."
                if COMMIT_ID.fullmatch(ref) else "")
        raise ToolError(f"cannot fetch the Elastic rules: {exc}{hint}") from None
    git(destination, "checkout", "--quiet", "--detach", "FETCH_HEAD")
    commit = git(destination, "rev-parse", "HEAD").stdout.strip()
    if COMMIT_ID.fullmatch(ref) and commit != ref:
        raise ToolError(f"{config.elastic_repository} returned {commit} instead of {ref}")
    return commit


def ensure_checkout(config: UpstreamConfig) -> Path:
    """The checkout of the config's Elastic version at its pinned commit, fetching that commit when needed.

    This is what makes a new clone, or a pin someone else moved, work without a separate download step.
    """
    branch, directory = config.elastic_branch, config.elastic_directory
    commit = read_lock(config.elastic_lock).get(branch)
    if commit is None:
        raise ToolError(f"{config.elastic_lock.name} pins no Elastic {branch} rules yet; run "
                        f"python sync.py update elastic{config_option(config)} to pin the newest ones")
    if (directory / "detection_rules").is_dir() and not (directory / ".git").exists():
        return directory  # a prep.py bundle, checked against the lock when it was packed
    if reusable_revision(config) == commit:
        return directory
    check_local_paths(config, Sources(suricata=False, elastic=True))
    check_unmodified(config, "fetching the pinned commit would discard them")
    print(f"Fetching Elastic {branch} at {commit}, as {config.elastic_lock.name} pins ...", flush=True)
    try:
        with staging_beside(directory) as checkouts:
            checkout = new_checkout(checkouts / "checkout")
            fetch_elastic(config, checkout, commit)
            swap_in(checkout, directory)
    except ToolError as exc:
        raise ToolError(f"{exc}\nOn a machine without network access, use a prep.py bundle made with this "
                        "config: it carries this Elastic version.") from None
    return directory


def elastic_requirements(checkout: Path) -> list[str]:
    """The Python packages the checkout's library needs: detection-rules', lib/kql's and lib/kibana's."""
    requirements: list[str] = []
    for project in (checkout, checkout / "lib" / "kql", checkout / "lib" / "kibana"):
        path = project / "pyproject.toml"
        try:
            dependencies = tomllib.loads(path.read_text(encoding="utf-8"))["project"]["dependencies"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise ToolError(f"cannot read the dependencies in {path}: {exc}") from None
        for requirement in dependencies:
            name = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", requirement)
            # The bundled packages load from the checkout; upstream refers to them by an unpinned Git URL.
            if name and re.sub(r"[-_.]+", "-", name[0]).lower() in BUNDLED_PACKAGES:
                continue
            if requirement not in requirements:
                requirements.append(requirement)
    return requirements


def requirements_file(config: UpstreamConfig) -> Path:
    """Write the requirements file for the config's Elastic version: the tooling's own plus Elastic's."""
    path = config.elastic_root / f"requirements-{config.elastic_branch}.txt"
    tooling = os.path.relpath(TOOL_ROOT / "requirements.txt", path.parent)
    lines = [f"# Python packages for Elastic {config.elastic_branch}, read from the pyproject.toml files in",
             f"# {config.elastic_directory.name}. Install them in a virtualenv for this version only.",
             f"-r {tooling}", *elastic_requirements(config.elastic_directory)]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def unmet_requirements(requirements: list[str]) -> list[str]:
    """What the running Python environment lacks of these requirements."""
    from importlib import metadata

    try:
        from packaging.requirements import InvalidRequirement, Requirement
    except ImportError:
        raise ToolError("the packaging module is missing; run python -m pip install -r requirements.txt") from None
    problems = []
    for line in requirements:
        try:
            requirement = Requirement(line)
        except InvalidRequirement as exc:
            raise ToolError(f"cannot check the Elastic requirement {line!r}: {exc}") from None
        if requirement.marker and not requirement.marker.evaluate():
            continue
        try:
            installed = metadata.version(requirement.name)
        except metadata.PackageNotFoundError:
            problems.append(f"{requirement.name} isn't installed (needs {requirement.specifier or 'any version'})")
            continue
        if not requirement.specifier.contains(installed, prereleases=True):
            problems.append(f"{requirement.name} {installed} is installed, needs {requirement.specifier}")
    return problems


def check_requirements(config: UpstreamConfig) -> None:
    """Stop unless this Python environment has the packages the config's Elastic version needs."""
    problems = unmet_requirements(elastic_requirements(config.elastic_directory))
    if problems:
        path = os.path.relpath(requirements_file(config))
        raise ToolError(f"this Python environment doesn't have the packages Elastic {config.elastic_branch} needs:\n  "
                        + "\n  ".join(problems)
                        + f"\nInstall them with: python -m pip install -r {path}\n"
                        "Elastic versions need different packages, so use a separate virtualenv per version.")


def pull(config: UpstreamConfig, sources: Sources | None = None) -> None:
    """Refresh the given sources (default: every enabled one). Elastic moves to its newest commit, pinned in the lock."""
    sources = sources or resolve_sources(config)
    check_local_paths(config, sources)
    if sources.elastic:
        check_unmodified(config, "an update would discard them")
    elastic_staging = staging_beside(config.elastic_directory) if sources.elastic else contextlib.nullcontext()
    with tempfile.TemporaryDirectory(prefix="et-open-") as temporary, elastic_staging as checkouts:
        staging = Path(temporary)
        archive, extracted = staging / "rules.tar.gz", staging / "rules"
        if sources.suricata:
            print(f"Downloading ET Open from {config.suricata_url} ...", flush=True)
            checksum = download_archive(config.suricata_url, archive)
            count = unpack_et_open(archive, extracted)
        elif sources.skipped_suricata:
            print("Suricata updates are disabled; skipping ET Open.")
        if sources.elastic:
            print(f"Updating the Elastic rules (branch {config.elastic_branch}) from {config.elastic_repository} ...",
                  flush=True)
            checkout = new_checkout(checkouts / "checkout")
            commit = newest_elastic_commit(config, checkout)
            if commit == reusable_revision(config):
                print("The Elastic checkout already has the newest commit.")
            else:
                commit = fetch_elastic(config, checkout, elastic_ref(config))
                swap_in(checkout, config.elastic_directory)
            pinned = write_lock(config.elastic_lock, config.elastic_branch, commit)
        if sources.suricata:
            replace_download(extracted, config.suricata_directory)
            print(f"ET Open: {count} category files -> {config.suricata_directory}\nArchive SHA-256: {checksum}")
    if sources.elastic:
        lock = config.elastic_lock.name
        note = f"Pinned in {lock}; commit it so other checkouts use the same rules." if pinned else f"{lock} already pins it."
        print(f"Elastic {config.elastic_branch}: {commit} -> {config.elastic_directory}\n{note}")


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
    remote_access(config)  # fail before any download when the token itself is unusable


def check_sources(config: UpstreamConfig, sources: Sources) -> str:
    """Check the downloaded rules the run publishes; returns the Elastic revision ("" when unused)."""
    check_local_paths(config, sources)
    if sources.suricata and (not config.suricata_directory.is_dir()
                             or not any(config.suricata_directory.rglob("*.rules"))):
        raise ToolError("ET Open rules are missing; run sync.py update suricata first")
    revision = ""
    if sources.elastic:
        ensure_checkout(config)  # the pinned commit, fetched if this checkout doesn't have it yet
        for name in ELASTIC_RULE_DIRS:
            directory = config.elastic_directory / name
            if not directory.is_dir() or not any(directory.rglob("*.toml")):
                raise ToolError(f"Elastic rules are missing in {directory}")
        # The commit message names the revision, so it must be known and the files must match it.
        revision = checkout_revision(config) or ""
        if not revision:
            raise ToolError(f"the Elastic checkout {config.elastic_directory} has no Git metadata (a prep.py "
                            "bundle?), so its revision is unknown; publish from the machine that made the bundle")
        check_unmodified(config, "refusing to publish an untracked snapshot")
    directories = [config.elastic_directory / name for name in ELASTIC_RULE_DIRS] if sources.elastic else []
    if sources.suricata:
        directories.append(config.suricata_directory)
    for source in directories:
        if any(path.is_symlink() for path in source.rglob("*")):
            raise ToolError(f"refusing symlinks in source rules: {source}")
    return revision


def publish(config: UpstreamConfig, *, sources: Sources | None = None, branch: str | None = None,
            no_push: bool = False, dry_run: bool = False) -> None:
    """Publish the given sources (default: every enabled one) to a new review branch."""
    sources = sources or resolve_sources(config)
    check_publish_repository(config)
    revision = check_sources(config, sources)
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
    access = remote_access(config)

    def remote_git(repository: Path, *args: str, **kwargs) -> subprocess.CompletedProcess[str]:
        """Commands that contact the rules repository: the only ones that get the token and TLS settings."""
        try:
            return git(repository, *args, access=access, **kwargs)
        except ToolError as exc:
            raise ToolError(f"{exc}{remote_hint(config, access, str(exc))}") from None

    try:
        if access and not access.verify_tls:
            print(f"WARNING: TLS certificate verification is disabled for {access.host} "
                  "(ignore_ssl_errors=true).", file=sys.stderr)
        if access and access.token:
            print(f"Using the token in {config.token_env} for {access.host}.")
        elif config.git_token:
            print(f"{config.token_env} is set, but upstream.publish.repository isn't an HTTPS URL; "
                  "the token is not used.")
        print(f"Cloning rules repository ({config.base_branch}) ...", flush=True)
        remote_git(workspace, "clone", "--single-branch", "--branch", config.base_branch,
                   "--no-recurse-submodules", "--", str(config.repository), str(checkout))
        # Only the directories of the published sources are touched and staged.
        managed = []
        elastic_target = checkout / config.elastic_target
        if sources.elastic:
            reject_symlinks(elastic_target, checkout)
            managed.append(config.elastic_target)
        if sources.suricata:
            suricata_target = checkout / config.suricata_target
            reject_symlinks(suricata_target, checkout)
            mirror_directory(config.suricata_directory, suricata_target)
            managed.append(config.suricata_target)
        if sources.elastic:
            # The entire Elastic target is managed, including removal of retired files.
            if elastic_target.exists():
                shutil.rmtree(elastic_target)
            elastic_target.mkdir(parents=True)
            for name in ELASTIC_RULE_DIRS:
                shutil.copytree(config.elastic_directory / name, elastic_target / name)
            for name in ("LICENSE.txt", "NOTICE.txt"):
                source = config.elastic_directory / name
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
        existing = remote_git(checkout, "ls-remote", "--exit-code", "--heads", "origin",
                              f"refs/heads/{branch}", allowed=(0, 2))
        if existing.returncode == 0:
            raise ToolError(f"remote branch already exists: {branch}; set --branch or upstream.publish.branch to a new name")
        git(checkout, "switch", "-c", branch)
        keep = True
        names = [name for name, used in (("Suricata", sources.suricata), ("Elastic", sources.elastic)) if used]
        provenance = []
        if sources.suricata:
            provenance.append(f"ET Open source: {config.suricata_url}")
        if sources.elastic:
            provenance.append(f"Elastic source revision: {revision} (branch {config.elastic_branch})")
        git(checkout, "commit", "-m", f"Update {' and '.join(names)} rules", "-m", "\n".join(provenance))
        commit = git(checkout, "rev-parse", "HEAD").stdout.strip()
        print(f"Created branch {branch}\nCommit: {commit}")
        if no_push:
            command = shlex.join(["git", "-C", str(checkout), "push", "-u", "origin", branch])
            print(f"Checkout retained at: {checkout}\nPush when ready: {command}")
            if access:
                print("The token and TLS settings from this run are not stored in the checkout; "
                      "push with your own Git configuration.")
            return
        # An empty lease requires the remote branch to be absent, even if it races
        # the earlier existence check. This cannot replace an existing branch.
        remote_git(checkout, "push", "--set-upstream", f"--force-with-lease=refs/heads/{branch}:",
                   "origin", f"HEAD:refs/heads/{branch}")
        remote = remote_git(checkout, "ls-remote", "--heads", "origin", f"refs/heads/{branch}").stdout.split()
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
