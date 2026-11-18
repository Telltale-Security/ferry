"""Prepare and install a bundle for an air-gapped machine.

Runs `sync.py update` to fetch the latest Elastic detection rules, rebuilds
vendor/ with every Python package the scripts need, tests an offline install
from it and writes a .tar.gz of the project. The archive leaves out secrets
(.env), the virtualenv, Git history,
caches and this machine's push logs and reports.

Prepare on a machine with internet access, then set up the extracted bundle
on the air-gapped machine. Setup needs only Python's standard library:

    python airgap.py prep
    python3 airgap.py setup
"""

from __future__ import annotations

import argparse
import io
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Sequence
from datetime import datetime
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath

from detection_tooling import TOOL_ROOT, ToolError
from detection_tooling.workspace import BUNDLE_MANIFEST, Workspace

VENDOR = TOOL_ROOT / "vendor"
WHEELS = VENDOR / "wheels"
REQUIREMENTS = VENDOR / "requirements.txt"
ARCHIVE_ROOT = "detection-tooling"
PYTHON_VERSIONS = ("3.12", "3.13", "3.14")
# Wheels for glibc 2.17 and later, which covers practically every x86_64 Linux in use.
PLATFORMS = ("manylinux2014_x86_64", "manylinux_2_17_x86_64")
TOOLING_REQUIREMENTS = ("PyYAML", "requests", "python-dotenv", "packaging", "playwright>=1.49,<2")
EXCLUDED_TOP_LEVEL = {".git", ".venv", "venv", ".env", ".envrc", ".cache", "dist", "changelogs", "reports", BUNDLE_MANIFEST}
EXCLUDED_ANYWHERE = (".git", "__pycache__", ".pytest_cache", "*.egg-info", "*.py[cod]")
# The Elastic library, KQL and Kibana load from the bundled checkout, not from vendor/.
SMOKE_TEST = (
    "from pathlib import Path\n"
    "from detection_tooling import use_elastic_library\n"
    "use_elastic_library(Path({checkout!r}).resolve())\n"
    "from detection_tooling.commands import build_profile, sync, validate\n"
    "import playwright.sync_api\n"
    "import kibana, kql, detection_rules.misc, detection_rules.rule, detection_rules.rule_loader\n"
)
INSTALL_STEPS = """\
tar -xzf {archive}
cd {root}
python3 airgap.py setup"""


def _python_version(value: str) -> str:
    if not re.fullmatch(r"3\.\d+", value):
        raise argparse.ArgumentTypeError("must be a Python version such as 3.12")
    return value


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workspace", metavar="PATH", help="runtime data root (default: the bundle directory)")
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prep", help="update the rules and create an offline bundle")
    setup = commands.add_parser("setup", help="install the extracted bundle offline into .venv")
    for command in (prepare, setup):
        command.add_argument("--workspace", metavar="PATH", default=argparse.SUPPRESS,
                             help="runtime data root (default: the bundle directory)")
    prepare.add_argument(
        "target", nargs="?", choices=("elastic",),
        help="optional compatibility target (default: elastic)",
    )
    prepare.add_argument("--config", help="environment config file for sync.py update (default: config.yml next to the scripts)")
    prepare.add_argument("--no-update", action="store_true", help="skip sync.py update and package the rules already on disk")
    prepare.add_argument("--no-browser", action="store_true",
                         help="omit bundled Chromium (the target must have Chromium/Chrome for interactive login)")
    prepare.add_argument(
        "--python-version", action="append", type=_python_version, metavar="X.Y",
        help=f"Python version on the air-gapped machine; repeat for several (default: {', '.join(PYTHON_VERSIONS)})",
    )
    prepare.add_argument(
        "--platform", action="append", metavar="TAG",
        help=f"wheel platform tag of the air-gapped machine; repeat for several (default: {', '.join(PLATFORMS)})",
    )
    prepare.add_argument(
        "--output", type=lambda value: Path(value).expanduser().resolve(),
        help="directory for the archive (default: dist/ next to the scripts)",
    )
    args = parser.parse_args(argv)
    if args.command == "prep" and args.no_update and args.target:
        parser.error(f"--no-update skips the update, so there is nothing for the {args.target} target to refresh")
    return args


def call(description: str, *command: object, cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    print(f"{description}...", flush=True)
    code = subprocess.run([str(part) for part in command], cwd=cwd, **({"env": env} if env is not None else {})).returncode
    if code:
        raise ToolError(f"{description[0].lower()}{description[1:]} failed (exit code {code})")


def pip(description: str, *args: object, python: object = sys.executable) -> None:
    call(description, python, "-m", "pip", "--disable-pip-version-check", "--no-input", *args)


def bundle_requirements(checkout: Path) -> list[str]:
    """The tooling's requirements followed by those of the bundled Elastic version."""
    from detection_tooling.upstream import elastic_requirements

    path = TOOL_ROOT / "requirements.txt"
    tooling = path.read_text(encoding="utf-8").splitlines() if path.is_file() else list(TOOLING_REQUIREMENTS)
    return [*tooling, "", f"# Elastic's packages for {checkout.name}, from its pyproject.toml files.",
            *elastic_requirements(checkout)]


def bundle_browser(host_wheels: Path) -> None:
    """Download Chromium with the exact Playwright wheel collected for this host."""
    with tempfile.TemporaryDirectory() as temporary:
        environment = Path(temporary) / ".venv"
        python = environment / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
        call("Creating browser packaging environment", sys.executable, "-m", "venv", "--without-pip", environment)
        pip("Installing the browser packaging dependency", "--python", python,
            "install", "--no-index", "--find-links", host_wheels, "playwright")
        call("Downloading Chromium for offline login", python, "-m", "playwright", "install", "--no-shell", "chromium",
             env={**os.environ, "PLAYWRIGHT_BROWSERS_PATH": str(VENDOR / "browsers"), "PLAYWRIGHT_SKIP_BROWSER_GC": "1"})
        shutil.rmtree(VENDOR / "browsers" / ".links", ignore_errors=True)


def build_vendor(versions: Sequence[str], platforms: Sequence[str], requirements: Sequence[str], *, include_browser: bool = False) -> None:
    if VENDOR.exists():
        shutil.rmtree(VENDOR)
    WHEELS.mkdir(parents=True)
    REQUIREMENTS.write_text("\n".join(requirements) + "\n", encoding="utf-8")
    with tempfile.TemporaryDirectory() as temporary:
        scratch = Path(temporary)
        # Pure-Python wheels work on any target. This also builds packages that
        # are only published as source, which the downloads below can't use.
        pip("Collecting pure-Python packages", "wheel", "--quiet", "--wheel-dir", scratch / "host", "-r", REQUIREMENTS)
        for wheel in (scratch / "host").glob("*-none-any.whl"):
            if not (WHEELS / wheel.name).exists():
                shutil.copy2(wheel, WHEELS)
        if include_browser:
            bundle_browser(scratch / "host")
    for version in versions:
        # pip itself comes along for machines whose Python can't create a venv with pip.
        pip(f"Downloading packages for Python {version}", "download", "--quiet", "--only-binary=:all:",
            "--implementation", "cp", "--python-version", version, *(f"--platform={tag}" for tag in platforms),
            "--find-links", WHEELS, "--dest", WHEELS, "-r", REQUIREMENTS, "pip")


def install_environment(root: Path, environment: Path | None = None) -> Path:
    """Install only bundled wheels, without depending on ensurepip or system pip."""
    if sys.version_info < (3, 12):
        raise ToolError("setup requires Python 3.12 or newer; run airgap.py with the target Python")
    wheels = root / "vendor" / "wheels"
    requirements = root / "vendor" / "requirements.txt"
    if not requirements.is_file() or not wheels.is_dir():
        raise ToolError(f"offline packages are missing from {root / 'vendor'}; extract a bundle made with airgap.py prep")
    environment = environment if environment is not None else root / ".venv"
    python = environment / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    if not (environment / "pyvenv.cfg").is_file():
        if environment.exists() and any(environment.iterdir()):
            raise ToolError(f"{environment} is not a virtualenv; move it aside before running setup")
    if not (environment / "pyvenv.cfg").is_file() or not python.is_file():
        call("Creating a virtualenv without ensurepip", sys.executable, "-m", "venv", "--without-pip", environment)
    # A broken or copied environment must never redirect installation to system Python.
    call("Checking the virtualenv", python, "-c",
         "import pathlib, sys\n"
         "if sys.version_info < (3, 12):\n"
         "    sys.exit('The virtualenv requires Python 3.12 or newer')\n"
         f"expected = pathlib.Path({str(environment)!r}).resolve()\n"
         "if sys.prefix == sys.base_prefix or pathlib.Path(sys.prefix).resolve() != expected:\n"
         "    sys.exit('Python is not running inside the setup virtualenv')\n")
    options = ("--isolated", "--disable-pip-version-check", "--no-input", "--no-cache-dir")
    if subprocess.run([str(python), "-m", "pip", "--version"], capture_output=True).returncode == 0:
        print("Using pip already installed in the virtualenv.", flush=True)
        command = ("-m", "pip")
    else:
        # Try the wheels with the target interpreter: a multi-version bundle can
        # contain pip releases with different supported Python versions.
        for wheel in sorted(wheels.glob("pip-*.whl"), reverse=True):
            command = (f"{wheel}/pip",)
            if subprocess.run([str(python), *command, "--version"], capture_output=True).returncode == 0:
                print(f"Bootstrapping pip from {wheel.name}.", flush=True)
                break
        else:
            raise ToolError(f"pip is unavailable and {wheels} contains no usable pip wheel for this Python; "
                            "rebuild the bundle with airgap.py prep --python-version "
                            f"{sys.version_info.major}.{sys.version_info.minor}")
    call("Installing bundled packages offline", python, *command, *options,
         "install", "--no-index", "--only-binary=:all:", "--find-links", wheels, "pip", "-r", requirements)
    call("Checking the installed packages", python, "-m", "pip", *options, "check")
    return python


def verify_install(versions: Sequence[str], checkout: Path) -> None:
    """Install from vendor/ into a fresh virtualenv with no index, then import the scripts."""
    here = f"{sys.version_info.major}.{sys.version_info.minor}"
    if here not in versions:
        print(f"Skipping the offline install test: this machine runs Python {here}, not {', '.join(versions)}.")
        return
    with tempfile.TemporaryDirectory() as temporary:
        python = install_environment(TOOL_ROOT, Path(temporary) / ".venv")
        smoke_test = SMOKE_TEST.format(checkout=checkout.relative_to(TOOL_ROOT).as_posix())
        if not (TOOL_ROOT / "detection_tooling").is_dir():
            application = Path(temporary) / "application"
            application.mkdir()
            shutil.copytree(Path(__file__).resolve().parent.parent, application / "detection_tooling",
                            ignore=shutil.ignore_patterns("__pycache__"))
            smoke_test = f"import sys; sys.path.insert(0, {str(application)!r})\n" + smoke_test
        call("Importing the scripts", python, "-c", smoke_test, cwd=TOOL_ROOT)


def excluded(relative: PurePosixPath, elastic: PurePosixPath) -> bool:
    if relative.parts[0] in EXCLUDED_TOP_LEVEL:
        return True
    # Repacking an older workspace must not revive the retired entry points.
    if relative in (PurePosixPath("prep.py"), PurePosixPath("detection_tooling/commands/prep.py")):
        return True
    if relative.parts[:2] == ("rules", "suricata"):
        return True
    # Only the bundled version's Elastic checkout: the others need packages vendor/ doesn't hold.
    if relative.parts[:2] == ("external", "elastic") and len(relative.parts) > 2 and relative.parts[:3] != elastic.parts:
        return True
    return any(fnmatch(part, pattern) for part in relative.parts for pattern in EXCLUDED_ANYWHERE)


def write_archive(output: Path, checkout: Path) -> Path:
    from detection_tooling.upstream import read_lock

    branch = checkout.name.removeprefix("detection-rules-")
    if not re.fullmatch(r"main|\d+\.\d+", branch):
        raise ToolError(f"cannot identify the Elastic version in {checkout}")
    commit = read_lock(TOOL_ROOT / "upstream.lock").get(branch)
    if commit is None:
        raise ToolError(f"upstream.lock pins no Elastic {branch} rules; prepare the bundle with its matching config")
    manifest = json.dumps({"schema_version": 1, "elastic": {"branch": branch, "commit": commit}}, indent=2) + "\n"
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"{ARCHIVE_ROOT}-{datetime.now():%Y%m%d-%H%M%S}.tar.gz"
    elastic = PurePosixPath(checkout.relative_to(TOOL_ROOT).as_posix())

    def keep(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
        relative = PurePosixPath(info.name).relative_to(ARCHIVE_ROOT)
        if relative.parts and (excluded(relative, elastic) or TOOL_ROOT.joinpath(relative) == archive):
            return None
        return info

    print(f"Writing {archive}...", flush=True)
    try:
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(TOOL_ROOT, arcname=ARCHIVE_ROOT, filter=keep)
            # Keep the bundle's selected version independent of editable configs.
            # Replace an older manifest only inside the archive; prep never edits
            # the source workspace's configs or bundle metadata.
            content = manifest.encode("utf-8")
            info = tarfile.TarInfo(f"{ARCHIVE_ROOT}/{BUNDLE_MANIFEST}")
            info.size = len(content)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(content))
            # Installed CLI workspaces hold data, while the application lives in site-packages.
            # Copy application files into the archive without writing into that installation.
            package = Path(__file__).resolve().parent.parent
            if not (TOOL_ROOT / "detection_tooling").is_dir():
                tar.add(package, arcname=f"{ARCHIVE_ROOT}/detection_tooling", filter=keep)
                for name in ("sync", "validate", "build_profile", "airgap"):
                    if (TOOL_ROOT / f"{name}.py").exists():
                        continue
                    if name == "airgap":
                        content = b"from detection_tooling.commands.airgap import entrypoint\nentrypoint()\n"
                    else:
                        content = (f"from detection_tooling.commands.{name} import main\n"
                                   "from detection_tooling.cli import run\nrun(main)\n").encode()
                    info = tarfile.TarInfo(f"{ARCHIVE_ROOT}/{name}.py")
                    info.size = len(content)
                    tar.addfile(info, io.BytesIO(content))
                if not (TOOL_ROOT / "requirements.txt").exists():
                    content = ("\n".join(TOOLING_REQUIREMENTS) + "\n").encode()
                    info = tarfile.TarInfo(f"{ARCHIVE_ROOT}/requirements.txt")
                    info.size = len(content)
                    tar.addfile(info, io.BytesIO(content))
    except BaseException:
        archive.unlink(missing_ok=True)
        raise
    return archive


def prepare(args: argparse.Namespace, workspace: Workspace) -> int:
    # Setup and help must work before any third-party packages are installed.
    from dotenv import load_dotenv
    from detection_tooling.config import load_config
    from detection_tooling.upstream import ensure_checkout

    global TOOL_ROOT, VENDOR, WHEELS, REQUIREMENTS
    load_dotenv(workspace.root / ".env")
    TOOL_ROOT = workspace.root
    VENDOR = TOOL_ROOT / "vendor"
    WHEELS = VENDOR / "wheels"
    REQUIREMENTS = VENDOR / "requirements.txt"
    if args.output is None:
        args.output = TOOL_ROOT / "dist"
    versions = args.python_version or list(PYTHON_VERSIONS)
    platforms = args.platform or list(PLATFORMS)
    if not args.no_browser:
        machine = platform.machine().lower()
        host_arch = "aarch64" if machine in ("aarch64", "arm64") else "x86_64" if machine in ("x86_64", "amd64") else machine
        if (not sys.platform.startswith("linux") or not all("linux" in tag and tag.endswith(host_arch) for tag in platforms)):
            raise ToolError("bundled Chromium must match the prep host's Linux architecture; use --no-browser for other targets and install Chromium/Chrome there")
    if not args.no_update:
        call("Fetching upstream rules with sync.py update", sys.executable, "-m", "detection_tooling", "--workspace", TOOL_ROOT, "sync", "update",
             *(["--config", args.config] if args.config else []))
    # One Elastic version per bundle: the config's. The air-gapped copy has no Git metadata to
    # check, so its checkout must be the pinned commit now.
    upstream = load_config(args.config, validate_rule_dirs=False, workspace=workspace).upstream
    checkout = ensure_checkout(upstream)
    build_vendor(versions, platforms, bundle_requirements(checkout), include_browser=not args.no_browser)
    verify_install(versions, checkout)
    archive = write_archive(args.output, checkout)
    size = archive.stat().st_size / 1024 / 1024
    print(f"\nCreated {archive} ({size:.0f} MB) with Elastic {upstream.elastic_branch} "
          f"for Python {', '.join(versions)} on {', '.join(platforms)}.")
    print("On the air-gapped machine, run:\n")
    for step in INSTALL_STEPS.format(archive=archive.name, root=ARCHIVE_ROOT).splitlines():
        print(f"    {step}")
    print("\nSet the environment's API key in .env for API access, or leave it unset to sign in interactively in a browser.")
    print(f"The bundle serves configs for Elastic {upstream.elastic_branch}; make one per version for others.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    workspace = Workspace.resolve(args.workspace)
    if args.command == "prep":
        return prepare(args, workspace)
    python = install_environment(workspace.root)
    print(f"\nSetup complete: {python}")
    if sys.platform == "win32":
        print(f"Activate with: {python.parent / 'Activate.ps1'}")
    else:
        print(f"Activate with: source {shlex.quote(str(python.parent / 'activate'))}")
    print("Check config.yml for the local Kibana. Set an API key in .env, or leave it unset for interactive browser login.")
    return 0


def entrypoint(argv: Sequence[str] | None = None) -> None:
    """Run setup without importing the CLI's not-yet-installed dependencies."""
    try:
        code = main(argv)
    except (ToolError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        code = 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        code = 130
    sys.exit(code)


if __name__ == "__main__":
    entrypoint()
