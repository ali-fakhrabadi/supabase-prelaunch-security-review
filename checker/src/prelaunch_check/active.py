"""Active probes with two throw-away accounts, as a tester with an ordinary sign-up would run them.

Only for systems you are allowed to test (`--active`). They create two users, one organization
and one note, and call the AI endpoint a few times; the created ids are listed in the report so
they can be deleted. The app-specific part (which routes to call) lives in `profiles.py`.
"""

from __future__ import annotations

import base64
import json
import secrets
from dataclasses import dataclass
from urllib.parse import urlparse

from . import httpclient

COOKIE_CHUNK = 3180  # @supabase/ssr's MAX_CHUNK_SIZE


@dataclass
class Account:
    email: str
    user_id: str
    access_token: str
    session: dict


class ActiveSetupError(RuntimeError):
    pass


def sign_up(supabase_url: str, anon_key: str, label: str) -> Account:
    email = f"prelaunch-check-{label}-{secrets.token_hex(4)}@example.com"
    password = secrets.token_urlsafe(18)
    resp = httpclient.request(
        "POST",
        f"{supabase_url}/auth/v1/signup",
        headers={"apikey": anon_key},
        body={"email": email, "password": password},
    )
    data = resp.json() if resp.body else {}
    if resp.status != 200 or not isinstance(data, dict) or not data.get("access_token"):
        raise ActiveSetupError(f"sign-up did not return a session (HTTP {resp.status}); e-mail confirmation is probably on")
    return Account(email, data["user"]["id"], data["access_token"], data)


def cookie_name(app_supabase_url: str) -> str:
    """Name @supabase/ssr gives the session cookie: sb-<first label of the API host>-auth-token."""
    host = urlparse(app_supabase_url).hostname or ""
    return f"sb-{host.split('.')[0]}-auth-token"


def session_cookie(name: str, session: dict) -> str:
    value = "base64-" + base64.urlsafe_b64encode(json.dumps(session, separators=(",", ":")).encode()).decode().rstrip("=")
    if len(value) <= COOKIE_CHUNK:
        return f"{name}={value}"
    chunks = [value[i : i + COOKIE_CHUNK] for i in range(0, len(value), COOKIE_CHUNK)]
    return "; ".join(f"{name}.{i}={chunk}" for i, chunk in enumerate(chunks))


def rest(supabase_url: str, anon_key: str, account: Account, method: str, path: str, body=None, extra: dict | None = None):
    headers = {"apikey": anon_key, "authorization": f"Bearer {account.access_token}", **(extra or {})}
    return httpclient.request(method, f"{supabase_url}{path}", headers=headers, body=body)
