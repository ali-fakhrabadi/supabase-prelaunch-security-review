"""Review configuration: what is exposed, which helpers count as authorization, accepted risks."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Accepted:
    check: str
    target: str
    reason: str


@dataclass
class Config:
    exposed_schemas: list[str] = field(default_factory=lambda: ["public"])
    auth_helpers: list[str] = field(default_factory=list)
    pages: list[str] = field(default_factory=lambda: ["/", "/login"])
    api_probe_paths: list[str] = field(default_factory=list)
    webhook_path: str | None = None
    repo_exclude: list[str] = field(default_factory=list)
    accepted: list[Accepted] = field(default_factory=list)
    active_profile: str | None = None
    ai_probe_calls: int = 6
    app_supabase_url: str | None = None  # the Supabase URL the app itself uses (cookie name)

    @classmethod
    def load(cls, path: Path | None) -> Config:
        if path is None:
            return cls()
        raw = json.loads(path.read_text(encoding="utf-8"))
        active = raw.pop("active", {}) or {}
        accepted = [Accepted(**a) for a in raw.pop("accepted", [])]
        raw.pop("$comment", None)
        return cls(**raw, accepted=accepted, active_profile=active.get("profile"), ai_probe_calls=active.get("ai_probe_calls", 6))

    def acceptance(self, check: str, target: str) -> str | None:
        for a in self.accepted:
            if a.check == check and a.target == target:
                return a.reason
        return None
