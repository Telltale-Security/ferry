"""Best-effort, short-lived cache of successful field-capabilities responses."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import tempfile
import time
from pathlib import Path
from typing import Iterable

logger = logging.getLogger("detection_tooling")
CACHE_FORMAT = 1


class MappingCache:
    """Isolate mappings by endpoint and credentials; never store credentials.

    Reads/writes happen on the calling thread, outside parallel HTTP requests.
    Cached absence is only valid until the same short expiry as mapped fields.
    """

    def __init__(
        self, *, endpoint: str | None, cloud_id: str | None, api_key: str,
        directory: Path | None = None, ttl: int = 300, refresh: bool = False,
    ) -> None:
        identity = json.dumps([endpoint, cloud_id, api_key], separators=(",", ":"))
        namespace = hashlib.sha256(identity.encode()).hexdigest()
        self.path = Path(directory) / f"{namespace}.json" if directory is not None else None
        self.ttl = ttl if self.path is not None else 0
        self.refresh = refresh
        self.entries: dict = {}
        self.dirty = False
        if self.ttl:
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                if data.get("format") == CACHE_FORMAT and isinstance(data.get("entries"), dict):
                    self.entries = data["entries"]
            except (OSError, ValueError, AttributeError):
                pass

    @staticmethod
    def _key(patterns: tuple[str, ...], fields: Iterable[str]) -> str:
        data = json.dumps([patterns, sorted(set(fields))], separators=(",", ":"))
        return hashlib.sha256(data.encode()).hexdigest()

    def get(self, patterns: tuple[str, ...], fields: Iterable[str]) -> dict[str, tuple[str, ...]] | None:
        if not self.ttl or self.refresh:
            return None
        requested = sorted(set(fields))
        entry = self.entries.get(self._key(patterns, requested))
        if not isinstance(entry, dict):
            return None
        created = entry.get("created")
        if type(created) not in (int, float) or not math.isfinite(created):
            return None
        if not 0 <= time.time() - created < self.ttl:
            return None
        types = entry.get("types")
        if not isinstance(types, dict) or set(types) != set(requested):
            return None
        if any(
            not isinstance(values, list) or any(not isinstance(value, str) for value in values)
            for values in types.values()
        ):
            return None
        return {field: tuple(values) for field, values in types.items()}

    def put(self, patterns: tuple[str, ...], types: dict[str, tuple[str, ...]]) -> None:
        if self.ttl:
            self.entries[self._key(patterns, types)] = {"created": time.time(), "types": types}
            self.dirty = True

    def discard(self, patterns: tuple[str, ...], fields: Iterable[str]) -> None:
        """A failed fresh request must not leave an older success reusable."""
        if self.entries.pop(self._key(patterns, fields), None) is not None:
            self.dirty = True

    def save(self) -> None:
        if not self.dirty or not self.ttl:
            return
        temporary: str | None = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            now = time.time()
            entries = {
                key: entry for key, entry in self.entries.items()
                if isinstance(entry, dict)
                and type(entry.get("created")) in (int, float)
                and 0 <= now - entry["created"] < self.ttl
            }
            # NamedTemporaryFile creates a private file; replacement is atomic.
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=self.path.parent, prefix=".mappings-", delete=False,
            ) as stream:
                temporary = stream.name
                json.dump({"format": CACHE_FORMAT, "entries": entries}, stream)
            os.replace(temporary, self.path)
        except (OSError, ValueError) as exc:
            logger.warning("could not update the telemetry mapping cache: %s", exc)
        finally:
            if temporary:
                Path(temporary).unlink(missing_ok=True)
