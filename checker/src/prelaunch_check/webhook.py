"""Stripe webhook replay test.

Every probe uses a made-up event type (`prelaunch_check.probe`) that no handler acts on, so even
a vulnerable endpoint changes no subscription: the HTTP status alone shows whether the event was
accepted.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from urllib.parse import urljoin

from . import httpclient
from .models import Finding

TOLERANCE = 300


def sign(payload: str, secret: str, timestamp: int) -> str:
    mac = hmac.new(secret.encode(), f"{timestamp}.{payload}".encode(), hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={mac}"


def probe_event() -> str:
    return json.dumps(
        {
            "id": f"evt_prelaunchcheck_{secrets.token_hex(8)}",
            "object": "event",
            "type": "prelaunch_check.probe",
            "created": int(time.time()),
            "livemode": False,
            "data": {"object": {"id": "probe", "object": "probe"}},
        }
    )


def _post(url: str, payload: str, signature: str | None) -> httpclient.Response:
    headers = {"content-type": "application/json"}
    if signature:
        headers["stripe-signature"] = signature
    return httpclient.request("POST", url, headers=headers, body=payload)


def _short(resp: httpclient.Response) -> str:
    return f"HTTP {resp.status} {resp.text[:120]!r}"


def run(app_url: str, path: str, secret: str | None) -> tuple[list[Finding], list[str]]:
    url = urljoin(app_url, path)
    findings: list[Finding] = []
    notes: list[str] = []

    unsigned = _post(url, probe_event(), None)
    payload = probe_event()
    forged = _post(url, payload, sign(payload, "whsec_" + secrets.token_hex(16), int(time.time())))
    accepted = [(label, r) for label, r in (("no Stripe-Signature header", unsigned), ("signature made with a random secret", forged)) if r.status < 300]
    if accepted:
        findings.append(Finding("webhook.unsigned_accepted", f"POST {path}", [f"{label}: {_short(r)}" for label, r in accepted]))

    if not secret:
        notes.append("webhook: no signing secret given, so the replay-window and valid-signature probes were skipped")
        return findings, notes

    payload = probe_event()
    valid = _post(url, payload, sign(payload, secret, int(time.time())))
    if valid.status >= 300:
        notes.append(f"webhook: a correctly signed probe was rejected ({_short(valid)}); check the secret")
    payload = probe_event()
    stale = _post(url, payload, sign(payload, secret, int(time.time()) - 2 * TOLERANCE))
    if stale.status < 300 and valid.status < 300:
        findings.append(Finding("webhook.replay_accepted", f"POST {path}", [f"correctly signed event with a timestamp {2 * TOLERANCE} s old: {_short(stale)}"]))
    payload = probe_event()
    replay = _post(url, payload, sign(payload, secret, int(time.time())))
    again = _post(url, payload, sign(payload, secret, int(time.time())))
    notes.append(f"webhook: same signed event delivered twice: {_short(replay)} then {_short(again)}")
    return findings, notes
