"""Package the tooling for an air-gapped machine.

Runs `sync.py update` to fetch the latest Elastic detection rules, rebuilds
vendor/ with every Python package the scripts need, tests an offline install
from it and writes a .tar.gz of the
project. The archive leaves out secrets (.env), the virtualenv, Git history,
caches and this machine's push logs and reports.

Run it with the virtualenv's Python on a machine with internet access. On the
air-gapped machine, install from the bundle without a network:

    python3 -m venv .venv
    .venv/bin/pip install --no-index --find-links vendor/wheels -r vendor/requirements.txt
"""

from __future__ import annotations

import argparse
import io
import re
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
from detection_tooling.cli import add_workspace_argument, resolve_cli_path, run, workspace_for
from detection_tooling.config import load_config
from detection_tooling.upstream import elastic_requirements, ensure_checkout

VENDOR = TOOL_ROOT / "vendor"
WHEELS = VENDOR / "wheels"
REQUIREMENTS = VENDOR / "requirements.txt"
ARCHIVE_ROOT = "detection-tooling"
PYTHON_VERSIONS = ("3.12", "3.13", "3.14")
# Wheels for glibc 2.17 and later, which covers practically every x86_64 Linux in use.
PLATFORMS = ("manylinux2014_x86_64", "manylinux_2_17_x86_64")
EXCLUDED_TOP_LEVEL = {".git", ".venv", "venv", ".env", ".envrc", ".cache", "dist", "changelogs", "reports"}
EXCLUDED_ANYWHERE = (".git", "__pycache__", ".pytest_cache", "*.egg-info", "*.py[cod]")
# The Elastic library, KQL and Kibana load from the bundled checkout, not from vendor/.
SMOKE_TEST = (
    "from pathlib import Path\n"
    "from detection_tooling import use_elastic_library\n"
    "use_elastic_library(Path({checkout!r}).resolve())\n"
    "from detection_tooling.commands import build_profile, sync, validate\n"
    "import kibana, kql, detection_rules.misc, detection_rules.rule, detection_rules.rule_loader\n"
)
INSTALL_STEPS = """\
tar -xzf {archive}
cd {root}
python3 -m venv .venv
.venv/bin/pip install --no-index --find-links vendor/wheels -r vendor/requirements.txt"""


def _python_version(value: str) -> str:
    if not re.fullmatch(r"3\.\d+", value):
        raise argparse.ArgumentTypeError("must be a Python version such as 3.12")
    return value


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_workspace_argument(parser)
    parser.add_argument(
        "target", nargs="?", choices=("elastic",),
        help="optional compatibility target (default: elastic)",
    )
    parser.add_argument("--config", help="environment config file for sync.py update (default: config.yml next to the scripts)")
    parser.add_argument("--no-update", action="store_true", help="skip sync.py update and package the rules already on disk")
    parser.add_argument(
        "--python-version", action="append", type=_python_version, metavar="X.Y",
        help=f"Python version on the air-gapped machine; repeat for several (default: {', '.join(PYTHON_VERSIONS)})",
    )
    parser.add_argument(
        "--platform", action="append", metavar="TAG",
        help=f"wheel platform tag of the air-gapped machine; repeat for several (default: {', '.join(PLATFORMS)})",
    )
    parser.add_argument(
        "--output", type=resolve_cli_path,
        help="directory for the archive (default: dist/ next to the scripts)",
    )
    args = parser.parse_args(argv)
    if args.no_update and args.target:
        parser.error(f"--no-update skips the update, so there is nothing for the {args.target} target to refresh")
    return args


def call(description: str, *command: object, cwd: Path | None = None) -> None:
    print(f"{description}...", flush=True)
    code = subprocess.run([str(part) for part in command], cwd=cwd).returncode
    if code:
        raise ToolError(f"{description[0].lower()}{description[1:]} failed (exit code {code})")


def pip(description: str, *args: object, python: object = sys.executable) -> None:
    call(description, python, "-m", "pip", "--disable-pip-version-check", "--no-input", *args)


def bundle_requirements(checkout: Path) -> list[str]:
    """The tooling's requirements followed by those of the bundled Elastic version."""
    path = TOOL_ROOT / "requirements.txt"
    tooling = path.read_text(encoding="utf-8").splitlines() if path.is_file() else ["PyYAML", "requests", "python-dotenv", "packaging"]
    return [*tooling, "", f"# Elastic's packages for {checkout.name}, from its pyproject.toml files.",
            *elastic_requirements(checkout)]


def build_vendor(versions: Sequence[str], platforms: Sequence[str], requirements: Sequence[str]) -> None:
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
    for version in versions:
        # pip itself comes along for machines whose Python can't create a venv with pip.
        pip(f"Downloading packages for Python {version}", "download", "--quiet", "--only-binary=:all:",
            "--implementation", "cp", "--python-version", version, *(f"--platform={tag}" for tag in platforms),
            "--find-links", WHEELS, "--dest", WHEELS, "-r", REQUIREMENTS, "pip")


def verify_install(versions: Sequence[str], checkout: Path) -> None:
    """Install from vendor/ into a fresh virtualenv with no index, then import the scripts."""
    here = f"{sys.version_info.major}.{sys.version_info.minor}"
    if here not in versions:
        print(f"Skipping the offline install test: this machine runs Python {here}, not {', '.join(versions)}.")
        return
    with tempfile.TemporaryDirectory() as temporary:
        call("Creating a test virtualenv", sys.executable, "-m", "venv", temporary)
        python = Path(temporary) / "bin" / "python"
        pip("Test-installing from vendor/ offline", "install", "--quiet", "--no-index",
            "--find-links", WHEELS, "-r", REQUIREMENTS, python=python)
        pip("Checking the installed packages", "check", python=python)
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
    if relative.parts[:2] == ("rules", "suricata"):
        return True
    # Only the bundled version's Elastic checkout: the others need packages vendor/ doesn't hold.
    if relative.parts[:2] == ("external", "elastic") and len(relative.parts) > 2 and relative.parts[:3] != elastic.parts:
        return True
    return any(fnmatch(part, pattern) for part in relative.parts for pattern in EXCLUDED_ANYWHERE)


def write_archive(output: Path, checkout: Path) -> Path:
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
            # Installed CLI workspaces hold data, while the application lives in site-packages.
            # Copy application files into the archive without writing into that installation.
            package = Path(__file__).resolve().parent.parent
            if not (TOOL_ROOT / "detection_tooling").is_dir():
                tar.add(package, arcname=f"{ARCHIVE_ROOT}/detection_tooling", filter=keep)
                for name in ("sync", "validate", "build_profile", "prep"):
                    if (TOOL_ROOT / f"{name}.py").exists():
                        continue
                    content = (f"from detection_tooling.commands.{name} import main\n"
                               "from detection_tooling.cli import run\nrun(main)\n").encode()
                    info = tarfile.TarInfo(f"{ARCHIVE_ROOT}/{name}.py")
                    info.size = len(content)
                    tar.addfile(info, io.BytesIO(content))
                if not (TOOL_ROOT / "requirements.txt").exists():
                    content = b"PyYAML\nrequests\npython-dotenv\npackaging\n"
                    info = tarfile.TarInfo(f"{ARCHIVE_ROOT}/requirements.txt")
                    info.size = len(content)
                    tar.addfile(info, io.BytesIO(content))
    except BaseException:
        archive.unlink(missing_ok=True)
        raise
    return archive


def main(argv: Sequence[str] | None = None) -> int:
    global TOOL_ROOT, VENDOR, WHEELS, REQUIREMENTS
    args = parse_args(argv)
    workspace = workspace_for(args)
    TOOL_ROOT = workspace.root
    VENDOR = TOOL_ROOT / "vendor"
    WHEELS = VENDOR / "wheels"
    REQUIREMENTS = VENDOR / "requirements.txt"
    if args.output is None:
        args.output = TOOL_ROOT / "dist"
    versions = args.python_version or list(PYTHON_VERSIONS)
    platforms = args.platform or list(PLATFORMS)
    if not args.no_update:
        call("Fetching upstream rules with sync.py update", sys.executable, "-m", "detection_tooling", "--workspace", TOOL_ROOT, "sync", "update",
             *(["--config", args.config] if args.config else []))
    # One Elastic version per bundle: the config's. The air-gapped copy has no Git metadata to
    # check, so its checkout must be the pinned commit now.
    upstream = load_config(args.config, validate_rule_dirs=False, workspace=workspace).upstream
    checkout = ensure_checkout(upstream)
    build_vendor(versions, platforms, bundle_requirements(checkout))
    verify_install(versions, checkout)
    archive = write_archive(args.output, checkout)
    size = archive.stat().st_size / 1024 / 1024
    print(f"\nCreated {archive} ({size:.0f} MB) with Elastic {upstream.elastic_branch} "
          f"for Python {', '.join(versions)} on {', '.join(platforms)}.")
    print("On the air-gapped machine, run:\n")
    for step in INSTALL_STEPS.format(archive=archive.name, root=ARCHIVE_ROOT).splitlines():
        print(f"    {step}")
    print("\nThen add a .env with that environment's API key; the archive doesn't include one.")
    print(f"The bundle serves configs for Elastic {upstream.elastic_branch}; make one per version for others.")
    return 0


if __name__ == "__main__":
    run(main)
