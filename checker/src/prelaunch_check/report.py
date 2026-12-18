"""Console, JSON and Markdown output, and the --expect comparison."""

from __future__ import annotations

import json
from pathlib import Path

from .models import SEVERITY_ORDER, Finding, RunResult


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_ORDER.index(f.severity), -f.score, f.check, f.target))


def to_json(result: RunResult) -> dict:
    return {
        "tool": "prelaunch-check",
        "version": "1.0.0",
        "target": result.target,
        "seconds": round(result.seconds, 2),
        "counts": result.counts(),
        "findings": [f.to_dict() for f in _sorted(result.findings)],
        "accepted": [f.to_dict() for f in _sorted(result.accepted)],
        "sections": [vars(s) | {"seconds": round(s.seconds, 2)} for s in result.sections],
        "notes": result.notes,
    }


def console(result: RunResult) -> str:
    lines = [f"prelaunch-check: {len(result.findings)} findings in {result.seconds:.1f} s"]
    counts = result.counts()
    lines.append("  " + ", ".join(f"{n} {s}" for s, n in counts.items()))
    for s in result.sections:
        lines.append(f"  [{s.status:7}] {s.name:16} {s.seconds:6.2f} s  {s.detail}")
    for f in _sorted(result.findings):
        lines.append(f"\n{f.severity.upper():8} {f.score:4.1f}  {f.check}  {f.target}")
        lines.append(f"         {f.spec['title']}")
        for e in f.evidence:
            lines.append(f"         - {e}")
    for f in result.accepted:
        lines.append(f"\naccepted  {f.check}  {f.target}: {f.accepted_reason}")
    for n in result.notes:
        lines.append(f"note: {n}")
    return "\n".join(lines)


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def markdown(result: RunResult) -> str:
    counts = result.counts()
    out = [
        "# prelaunch-check report",
        "",
        f"**{len(result.findings)} findings** ({', '.join(f'{n} {s}' for s, n in counts.items())}), "
        f"{len(result.accepted)} accepted, run time {result.seconds:.1f} s.",
        "",
        "| Section | Status | Seconds | Detail |",
        "|---|---|---|---|",
    ]
    out += [f"| {s.name} | {s.status} | {s.seconds:.2f} | {_md_escape(s.detail)} |" for s in result.sections]
    out += ["", "## Findings", "", "| Severity | CVSS | Check | Target | Evidence |", "|---|---|---|---|---|"]
    for f in _sorted(result.findings):
        out.append(
            f"| {f.severity} | {f.score} `{f.cvss_vector}` | `{f.check}`<br>{_md_escape(f.spec['title'])} | `{_md_escape(f.target)}` | {'<br>'.join(_md_escape(e) for e in f.evidence)} |"
        )
    if result.accepted:
        out += ["", "## Accepted", "", "| Check | Target | Reason |", "|---|---|---|"]
        out += [f"| `{f.check}` | `{_md_escape(f.target)}` | {_md_escape(f.accepted_reason or '')} |" for f in result.accepted]
    if result.notes:
        out += ["", "## Notes", ""] + [f"- {_md_escape(n)}" for n in result.notes]
    return "\n".join(out) + "\n"


def load_expected(path: Path) -> set[tuple[str, str]]:
    return {(c, t) for c, t in json.loads(path.read_text(encoding="utf-8"))}


def compare(result: RunResult, expected: set[tuple[str, str]]) -> tuple[set, set]:
    actual = {f.key for f in result.findings}
    return expected - actual, actual - expected
