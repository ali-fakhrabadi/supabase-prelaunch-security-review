"""Secret scan of the repository and of the JavaScript the running app sends to browsers.

Evidence never contains a key: only the file, the line, the JWT's role claim and a SHA-256
fingerprint, so the report itself can be shared.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from urllib.parse import urljoin

from . import httpclient
from .models import Finding

JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}")
PUBLIC_ENV_SECRET = re.compile(r"\bNEXT_PUBLIC_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|PRIVATE|PASSWORD)[A-Z0-9_]*")
KEYS = {
    "Stripe live secret key": re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}"),
    "Stripe test secret key": re.compile(r"\bsk_test_[0-9A-Za-z]{16,}"),
    "Stripe webhook secret": re.compile(r"\bwhsec_[0-9A-Za-z]{24,}"),
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "OpenAI API key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}"),
}
SCRIPT_SRC = re.compile(r"/_next/static/[^\"'\s)\\]+\.js")
MAX_FILE = 2 * 1024 * 1024


def fingerprint(secret: str) -> str:
    return "sha256:" + hashlib.sha256(secret.encode()).hexdigest()[:12]


def jwt_claims(token: str) -> dict | None:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
        return data if isinstance(data, dict) else None
    except (IndexError, ValueError):
        return None


def service_role_tokens(text: str) -> list[str]:
    return [t for t in set(JWT.findall(text)) if (jwt_claims(t) or {}).get("role") == "service_role"]


def repo_files(root: Path, exclude: list[str]) -> list[Path]:
    try:
        out = subprocess.run(["git", "-c", "safe.directory=*", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True, timeout=60)
        rel = [p for p in out.stdout.decode().split("\0") if p]
    except (OSError, subprocess.SubprocessError):
        rel = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", ".next")]
            # Without git, skip local env files: they are not part of the repository.
            rel += [os.path.relpath(os.path.join(dirpath, f), root) for f in filenames if not (f.startswith(".env") and f != ".env.example")]
    norm = [p.replace(os.sep, "/") for p in rel]
    return [root / p for p in norm if not any(p == e or p.startswith(e.rstrip("/") + "/") for e in exclude)]


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def scan_text(text: str) -> dict[str, list[tuple[int, str]]]:
    """Matches per kind: {kind: [(line, value)]}. Kinds: service_role, public_env, and KEYS names."""
    hits: dict[str, list[tuple[int, str]]] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        for token in service_role_tokens(line):
            hits.setdefault("service_role", []).append((lineno, token))
        for name in PUBLIC_ENV_SECRET.findall(line):
            hits.setdefault("public_env", []).append((lineno, name))
        for kind, pattern in KEYS.items():
            for value in pattern.findall(line):
                hits.setdefault(kind, []).append((lineno, value))
    return hits


def scan_repo(root: Path, exclude: list[str]) -> tuple[list[Finding], int]:
    public_env: dict[str, list[str]] = {}
    findings: list[Finding] = []
    files = repo_files(root, exclude)
    for path in files:
        text = _read_text(path)
        if text is None:
            continue
        rel = path.relative_to(root).as_posix()
        for kind, matches in scan_text(text).items():
            for lineno, value in matches:
                where = f"{rel}:{lineno}"
                if kind == "service_role":
                    findings.append(Finding("secrets.service_role_in_repo", rel, [f"{where}: JWT with role=service_role ({fingerprint(value)})"]))
                elif kind == "public_env":
                    places = public_env.setdefault(value, [])
                    if where not in places:
                        places.append(where)
                else:
                    findings.append(Finding("secrets.hardcoded_key", rel, [f"{where}: {kind} ({fingerprint(value)})"]))
    for name, places in sorted(public_env.items()):
        findings.append(Finding("secrets.public_env_secret", name, [f"used in {', '.join(places)}"]))
    return findings, len(files)


def script_urls(html: str) -> set[str]:
    return set(SCRIPT_SRC.findall(html.replace("\\/", "/")))


def scan_bundle(app_url: str, pages: list[str], cookie: str | None = None, max_scripts: int = 300) -> tuple[list[Finding], int]:
    headers = {"cookie": cookie} if cookie else {}
    scripts: set[str] = set()
    for page in pages:
        resp = httpclient.request("GET", urljoin(app_url, page), headers=headers)
        if resp.status == 200:
            scripts |= script_urls(resp.text)
    findings: list[Finding] = []
    seen: set[str] = set()
    for script in sorted(scripts)[:max_scripts]:
        resp = httpclient.request("GET", urljoin(app_url, script))
        if resp.status != 200:
            continue
        for kind, matches in scan_text(resp.text).items():
            for _, value in matches:
                if value in seen:
                    continue
                seen.add(value)
                if kind == "service_role":
                    findings.append(
                        Finding(
                            "secrets.service_role_in_bundle",
                            "client JavaScript",
                            [f"{script}: JWT with role=service_role ({fingerprint(value)}), served without authentication"],
                        )
                    )
                elif kind in KEYS:
                    findings.append(Finding("secrets.hardcoded_key", "client JavaScript", [f"{script}: {kind} ({fingerprint(value)})"]))
    return findings, len(scripts)
