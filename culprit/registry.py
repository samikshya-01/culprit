"""Content-addressed component registry.  Spec §2.1.

Every prompt, adapter config, and model binding is stored under its content
hash. Traces reference hashes, so "what changed before the regression?" is a
lookup, not archaeology. Versions carry a `verified` flag: the remediation
invariant (spec §2a) only permits *unattended* moves to previously-verified
states.

STUDY NOTE: in your real build this grows into a proper store (SQLite/Postgres
tables, signed entries). The load-bearing ideas — content addressing, the
verified flag, and the active-version pointer per component — are all here.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any


def content_hash(obj: Any) -> str:
    """Stable hash of any JSON-serializable content."""
    canon = json.dumps(obj, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()[:16]


@dataclass
class Version:
    component: str          # e.g. "resolver.prompt", "payments_api.adapter"
    content: Any            # the prompt text / adapter field-map / config
    hash: str
    created_at: float
    verified: bool = False  # set True only after passing verification (§2a)
    note: str = ""


@dataclass
class Registry:
    _versions: dict[str, Version] = field(default_factory=dict)   # hash -> Version
    _active: dict[str, str] = field(default_factory=dict)         # component -> hash
    _history: list[tuple[float, str, str]] = field(default_factory=list)  # (t, component, hash)

    def register(self, component: str, content: Any, *, verified: bool = False,
                 note: str = "", activate: bool = True) -> Version:
        h = content_hash(content)
        v = Version(component, content, h, time.time(), verified, note)
        self._versions[h] = v
        if activate:
            self.activate(component, h)
        return v

    def activate(self, component: str, h: str) -> None:
        if h not in self._versions:
            raise KeyError(f"unknown version {h}")
        self._active[component] = h
        self._history.append((time.time(), component, h))

    def active(self, component: str) -> Version:
        return self._versions[self._active[component]]

    def get(self, h: str) -> Version:
        return self._versions[h]

    def mark_verified(self, h: str) -> None:
        self._versions[h].verified = True

    def last_verified(self, component: str) -> Version | None:
        """Most recently activated *verified* version of a component."""
        for _, comp, h in reversed(self._history):
            if comp == component and self._versions[h].verified:
                return self._versions[h]
        return None

    def changes_between(self, t0: float, t1: float) -> list[tuple[float, str, str]]:
        """Activation events in a time window — Stage A config-diff evidence."""
        return [(t, c, h) for (t, c, h) in self._history if t0 <= t <= t1]

    def snapshot(self) -> dict[str, str]:
        """component -> active hash, stamped onto every trace."""
        return dict(self._active)
