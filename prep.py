#!/usr/bin/env python3
"""Package the tooling for an air-gapped machine.

Runs `sync.py update` to fetch the latest upstream rules, rebuilds vendor/ with
every Python package the scripts need, tests an offline install from it and
writes a .tar.gz of the project. The archive leaves out secrets (.env), the
virtualenv, Git history, caches and this machine's push logs and reports.

Run it with the virtualenv's Python on a machine with internet access. On the
air-gapped machine, install from the bundle without a network:

    python3 -m venv .venv
    .venv/bin/pip install --no-index --find-links vendor/wheels -r vendor/requirements.txt
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from collections.abc import Sequence
from datetime import datetime
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath

from detection_tooling import TOOL_ROOT, ToolError
from detection_tooling.cli import resolve_cli_path, run

VENDOR = TOOL_ROOT / "vendor"
WHEELS = VENDOR / "wheels"
REQUIREMENTS = VENDOR / "requirements.txt"
ARCHIVE_ROOT = "detection-tooling"
PYTHON_VERSIONS = ("3.12", "3.13", "3.14")
# Wheels for glibc 2.17 and later, which covers practically every x86_64 Linux in use.
PLATFORMS = ("manylinux2014_x86_64", "manylinux_2_17_x86_64")
EXCLUDED_TOP_LEVEL = {".git", ".venv", "venv", ".env", ".envrc", ".cache", "dist", "changelogs", "reports"}
EXCLUDED_ANYWHERE = (".git", "__pycache__", ".pytest_cache", "*.egg-info", "*.py[cod]")
SMOKE_TEST = (
    "import build_profile, sync, validate\n"
    "import detection_rules.misc, detection_rules.rule, detection_rules.rule_loader\n"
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
        "--output", type=resolve_cli_path, default=TOOL_ROOT / "dist",
        help="directory for the archive (default: dist/ next to the scripts)",
    )
    return parser.parse_args(argv)


def call(description: str, *command: object, cwd: Path | None = None) -> None:
    print(f"{description}...", flush=True)
    code = subprocess.run([str(part) for part in command], cwd=cwd).returncode
    if code:
        raise ToolError(f"{description[0].lower()}{description[1:]} failed (exit code {code})")


def pip(description: str, *args: object, python: object = sys.executable) -> None:
    call(description, python, "-m", "pip", "--disable-pip-version-check", "--no-input", *args)


def vendor_requirements(requirements: Path) -> tuple[list[str], list[Path]]:
    """Return the requirement lines with local projects pinned by name, and those projects' paths.

    On the air-gapped machine pip installs the local projects from their wheels
    in vendor/, so the requirement must name them instead of pointing at a path.
    """
    lines, projects = [], []
    for line in requirements.read_text().splitlines():
        target = line.strip().removeprefix("-e").strip()
        if target.startswith((".", "/")):
            project = (requirements.parent / target).resolve()
            pyproject = project / "pyproject.toml"
            if not pyproject.is_file():
                raise ToolError(f"{pyproject} is missing; run git submodule update --init --recursive")
            metadata = tomllib.loads(pyproject.read_text()).get("project", {})
            if not {"name", "version"} <= metadata.keys():
                raise ToolError(f"{pyproject} must set a static project name and version")
            line = f"{metadata['name']}=={metadata['version']}"
            projects.append(project)
        lines.append(line)
    return lines, projects


def build_vendor(versions: Sequence[str], platforms: Sequence[str]) -> None:
    lines, projects = vendor_requirements(TOOL_ROOT / "requirements.txt")
    if VENDOR.exists():
        shutil.rmtree(VENDOR)
    WHEELS.mkdir(parents=True)
    REQUIREMENTS.write_text("\n".join(lines) + "\n")
    with tempfile.TemporaryDirectory() as temporary:
        scratch = Path(temporary)
        for project in projects:
            # Build from a copy so the submodule checkout gets no build output.
            copy = shutil.copytree(
                project, scratch / project.name, ignore=shutil.ignore_patterns("build", "*.egg-info", "__pycache__"),
            )
            pip(f"Building {project.name}", "wheel", "--quiet", "--no-deps", "--wheel-dir", WHEELS, copy)
        # Pure-Python wheels work on any target. This also builds packages that
        # are only published as source, which the downloads below can't use.
        pip("Collecting pure-Python packages", "wheel", "--quiet", "--find-links", WHEELS,
            "--wheel-dir", scratch / "host", "-r", REQUIREMENTS)
        for wheel in (scratch / "host").glob("*-none-any.whl"):
            if not (WHEELS / wheel.name).exists():
                shutil.copy2(wheel, WHEELS)
    for version in versions:
        # pip itself comes along for machines whose Python can't create a venv with pip.
        pip(f"Downloading packages for Python {version}", "download", "--quiet", "--only-binary=:all:",
            "--implementation", "cp", "--python-version", version, *(f"--platform={tag}" for tag in platforms),
            "--find-links", WHEELS, "--dest", WHEELS, "-r", REQUIREMENTS, "pip")


def verify_install(versions: Sequence[str]) -> None:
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
        call("Importing the scripts", python, "-c", SMOKE_TEST, cwd=TOOL_ROOT)


def excluded(relative: PurePosixPath) -> bool:
    if relative.parts[0] in EXCLUDED_TOP_LEVEL:
        return True
    return any(fnmatch(part, pattern) for part in relative.parts for pattern in EXCLUDED_ANYWHERE)


def write_archive(output: Path) -> Path:
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"{ARCHIVE_ROOT}-{datetime.now():%Y%m%d-%H%M%S}.tar.gz"

    def keep(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
        relative = PurePosixPath(info.name).relative_to(ARCHIVE_ROOT)
        if relative.parts and (excluded(relative) or TOOL_ROOT.joinpath(relative) == archive):
            return None
        return info

    print(f"Writing {archive}...", flush=True)
    try:
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(TOOL_ROOT, arcname=ARCHIVE_ROOT, filter=keep)
    except BaseException:
        archive.unlink(missing_ok=True)
        raise
    return archive


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    versions = args.python_version or list(PYTHON_VERSIONS)
    platforms = args.platform or list(PLATFORMS)
    if not args.no_update:
        call("Fetching upstream rules with sync.py update", sys.executable, TOOL_ROOT / "sync.py", "update",
             *(["--config", args.config] if args.config else []))
    build_vendor(versions, platforms)
    verify_install(versions)
    archive = write_archive(args.output)
    size = archive.stat().st_size / 1024 / 1024
    print(f"\nCreated {archive} ({size:.0f} MB) for Python {', '.join(versions)} on {', '.join(platforms)}.")
    print("On the air-gapped machine, run:\n")
    for step in INSTALL_STEPS.format(archive=archive.name, root=ARCHIVE_ROOT).splitlines():
        print(f"    {step}")
    print("\nThen add a .env with that environment's API key; the archive doesn't include one.")
    return 0


if __name__ == "__main__":
    run(main)
