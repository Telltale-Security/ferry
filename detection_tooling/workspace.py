"""Explicit runtime paths for a checkout or an installed application."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BUNDLE_MANIFEST = "airgap.json"


@dataclass(frozen=True)
class Workspace:
    """A writable application root; constructing one performs no I/O."""

    root: Path

    def __post_init__(self) -> None:
        object.__setattr__(self, "root", Path(self.root).expanduser().absolute())

    @classmethod
    def resolve(cls, value: str | Path | None = None) -> Workspace:
        """CLI precedence: explicit path, environment, source checkout, current directory."""
        if value is not None:
            return cls(Path(value))
        if value := os.environ.get("DETECTION_TOOLING_HOME", "").strip():
            return cls(Path(value))
        checkout = Path(__file__).resolve().parent.parent
        if (checkout / "sync.py").is_file():  # the scripts sit in a checkout or bundle, not in site-packages
            return cls(checkout)
        return cls(Path.cwd())

    @property
    def config(self) -> Path:
        return self.root / "config.yml"

    @property
    def elastic_root(self) -> Path:
        return self.root / "external" / "elastic"

    @property
    def upstream_lock(self) -> Path:
        return self.root / "upstream.lock"

    @property
    def bundle_manifest(self) -> Path:
        return self.root / BUNDLE_MANIFEST

    @property
    def rules_cache(self) -> Path:
        return self.root / ".cache" / "rules"

    @property
    def telemetry_cache(self) -> Path:
        return self.root / ".cache" / "telemetry"

    @property
    def telemetry_reports(self) -> Path:
        return self.root / "reports" / "telemetry"

    @property
    def changelogs(self) -> Path:
        return self.root / "changelogs"

    @property
    def exceptions(self) -> Path:
        return self.root / "exceptions"

    @property
    def sync_state(self) -> Path:
        return self.root / "state"
