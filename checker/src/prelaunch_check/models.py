"""Findings and the run result."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from . import cvss
from .catalog import CHECKS

SEVERITY_ORDER = ["none", "low", "medium", "high", "critical"]


@dataclass
class Finding:
    check: str
    target: str
    evidence: list[str] = field(default_factory=list)
    vector: str | None = None  # overrides the catalog vector when the context changes it
    accepted_reason: str | None = None

    @property
    def spec(self) -> dict:
        return CHECKS[self.check]

    @property
    def cvss_vector(self) -> str:
        return self.vector or self.spec["vector"]

    @property
    def score(self) -> float:
        return cvss.base_score(self.cvss_vector)

    @property
    def severity(self) -> str:
        return cvss.severity(self.score)

    @property
    def key(self) -> tuple[str, str]:
        return (self.check, self.target)

    def to_dict(self) -> dict:
        data = asdict(self)
        data.update(
            title=self.spec["title"],
            area=self.spec["area"],
            cvss_vector=f"CVSS:3.1/{self.cvss_vector}",
            score=self.score,
            severity=self.severity,
            fix=self.spec["fix"],
        )
        data.pop("vector")
        return data


@dataclass
class SectionRun:
    name: str
    status: str  # "ran", "skipped" or "error"
    seconds: float
    detail: str = ""


@dataclass
class RunResult:
    findings: list[Finding]
    accepted: list[Finding]
    sections: list[SectionRun]
    notes: list[str]
    seconds: float
    target: dict

    def counts(self) -> dict[str, int]:
        counts = {s: 0 for s in reversed(SEVERITY_ORDER[1:])}
        for f in self.findings:
            counts[f.severity] += 1
        return counts
