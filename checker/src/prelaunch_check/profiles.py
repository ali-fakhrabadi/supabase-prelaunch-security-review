"""App-specific active probes. A real engagement adds one small profile per application.

`noteflow`: the NoteFlow AI app in this repository (organizations, notes, a JSON API for the
mobile app and an AI summary endpoint).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field

from . import active, httpclient
from .models import Finding


@dataclass
class ProfileResult:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    pages: list[str] = field(default_factory=list)  # signed-in pages for the bundle scan
    cookie: str | None = None
    created: list[str] = field(default_factory=list)


def noteflow(supabase_url: str, anon_key: str, app_url: str, app_supabase_url: str, ai_calls: int) -> ProfileResult:
    result = ProfileResult()
    owner = active.sign_up(supabase_url, anon_key, "a")
    outsider = active.sign_up(supabase_url, anon_key, "b")
    result.created += [f"user {owner.user_id}", f"user {outsider.user_id}"]

    org = active.rest(supabase_url, anon_key, owner, "POST", "/rest/v1/rpc/create_organization", {"p_name": "prelaunch-check"})
    if org.status != 200:
        raise active.ActiveSetupError(f"create_organization failed (HTTP {org.status})")
    org_id = org.json()
    marker = f"prelaunch-check marker {secrets.token_hex(6)}"
    note = active.rest(
        supabase_url,
        anon_key,
        owner,
        "POST",
        "/rest/v1/notes",
        {"org_id": org_id, "author_id": owner.user_id, "title": "prelaunch-check", "body": marker},
        {"prefer": "return=representation"},
    )
    if note.status != 201:
        raise active.ActiveSetupError(f"creating a note failed (HTTP {note.status})")
    note_id = note.json()[0]["id"]
    result.created += [f"organization {org_id}", f"note {note_id}"]

    # Cross-tenant read through the mobile API.
    resp = httpclient.request("GET", f"{app_url}/api/v1/notes/{note_id}", headers={"authorization": f"Bearer {outsider.access_token}"})
    if resp.status == 200 and marker in resp.text:
        result.findings.append(
            Finding(
                "idor.cross_tenant_read",
                "GET /api/v1/notes/{id}",
                [f"a user with no membership in the note's organization got HTTP 200 and the note body (marker {marker[-12:]})"],
            )
        )

    # AI cost controls: the organization is on the Free plan, which includes no AI requests.
    statuses = []
    for _ in range(ai_calls):
        statuses.append(
            httpclient.request(
                "POST", f"{app_url}/api/v1/notes/{note_id}/summarize", headers={"authorization": f"Bearer {owner.access_token}"}, timeout=180
            ).status
        )
    ok = sum(1 for s in statuses if s < 300)
    if ok:
        result.findings.append(
            Finding(
                "ai.unmetered" if ok == ai_calls else "ai.no_rate_limit",
                "POST /api/v1/notes/{id}/summarize",
                [f"{ai_calls} back-to-back calls from a Free-plan organization: statuses {statuses} ({ok} model calls billed)"],
            )
        )
    result.notes.append(f"active: AI endpoint statuses for a Free-plan organization: {statuses}")

    result.cookie = active.session_cookie(active.cookie_name(app_supabase_url), owner.session)
    result.pages = [f"/orgs/{org_id}", f"/orgs/{org_id}/notes/{note_id}", f"/orgs/{org_id}/members", "/support"]
    return result


PROFILES = {"noteflow": noteflow}
