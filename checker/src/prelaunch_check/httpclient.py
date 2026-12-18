"""A small HTTP client on the standard library: no redirects, bounded bodies, never raises on 4xx/5xx."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass

MAX_BODY = 5 * 1024 * 1024
USER_AGENT = "prelaunch-check/1.0"


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self):
        return json.loads(self.body or b"null")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | str | dict | list | None = None,
    timeout: float = 30,
) -> Response:
    data: bytes | None
    hdrs = {"user-agent": USER_AGENT, **(headers or {})}
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode()
        hdrs.setdefault("content-type", "application/json")
    elif isinstance(body, str):
        data = body.encode()
    else:
        data = body
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with _opener.open(req, timeout=timeout) as resp:
            return Response(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(MAX_BODY))
    except urllib.error.HTTPError as err:
        return Response(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read(MAX_BODY))
