"""CORS and browser security headers of the running app."""

from __future__ import annotations

from urllib.parse import urljoin

from . import httpclient
from .models import Finding

PROBE_ORIGIN = "https://evil.example"


def cors_reflects(headers: dict[str, str], origin: str = PROBE_ORIGIN) -> bool:
    allowed = headers.get("access-control-allow-origin")
    credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    return allowed == origin and credentials


def framing_protected(headers: dict[str, str]) -> bool:
    xfo = headers.get("x-frame-options", "").upper()
    csp = headers.get("content-security-policy", "")
    return xfo in ("DENY", "SAMEORIGIN") or "frame-ancestors" in csp


def check_cors(app_url: str, paths: list[str]) -> list[Finding]:
    evidence = []
    for path in paths:
        url = urljoin(app_url, path)
        pre = httpclient.request(
            "OPTIONS",
            url,
            headers={"origin": PROBE_ORIGIN, "access-control-request-method": "GET", "access-control-request-headers": "authorization"},
        )
        get = httpclient.request("GET", url, headers={"origin": PROBE_ORIGIN})
        for label, resp in (("OPTIONS", pre), ("GET", get)):
            if cors_reflects(resp.headers):
                evidence.append(f"{label} {path} with Origin {PROBE_ORIGIN}: Access-Control-Allow-Origin {PROBE_ORIGIN}, Access-Control-Allow-Credentials true")
    return [Finding("cors.reflected_origin_credentials", "API routes", evidence)] if evidence else []


def check_headers(app_url: str, pages: list[str]) -> list[Finding]:
    framable, sniffable = [], []
    for page in pages:
        resp = httpclient.request("GET", urljoin(app_url, page))
        if resp.status >= 400:
            continue
        if not framing_protected(resp.headers):
            framable.append(page)
        if resp.headers.get("x-content-type-options", "").lower() != "nosniff":
            sniffable.append(page)
    findings = []
    if framable:
        findings.append(Finding("headers.framing_allowed", "pages", [f"no X-Frame-Options and no CSP frame-ancestors on {', '.join(framable)}"]))
    if sniffable:
        findings.append(Finding("headers.no_nosniff", "pages", [f"missing on {', '.join(sniffable)}"]))
    return findings
