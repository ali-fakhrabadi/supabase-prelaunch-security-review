"""Live probes with the public anon key: what an attacker who opens the browser's dev tools can do.

Read-only: tables are read with `limit=1` (only the column names and the row count are kept as
evidence, never the values) and storage is listed, not changed.
"""

from __future__ import annotations

from urllib.parse import quote

from . import httpclient
from .models import Finding


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _headers(anon_key: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    return {"apikey": anon_key, "authorization": f"Bearer {anon_key}", **(extra or {})}


def _row_count(resp: httpclient.Response) -> int | None:
    content_range = resp.headers.get("content-range", "")
    total = content_range.rpartition("/")[2]
    return int(total) if total.isdigit() else None


def probe_tables(supabase_url: str, anon_key: str, tables: list[str]) -> list[Finding]:
    findings = []
    for table in tables:
        schema, _, name = table.rpartition(".")
        extra = {"prefer": "count=exact"}
        if schema and schema != "public":
            extra["accept-profile"] = schema
        resp = httpclient.request("GET", f"{supabase_url}/rest/v1/{quote(name)}?select=*&limit=1", headers=_headers(anon_key, extra))
        if resp.status not in (200, 206):  # 206: PostgREST with count=exact and more rows than the limit
            continue
        rows = resp.json() or []
        count = _row_count(resp)
        if not rows and not count:
            continue
        columns = ", ".join(sorted(rows[0])) if rows else "?"
        findings.append(
            Finding(
                "anon.table_readable",
                table if schema else f"public.{name}",
                [
                    f"GET /rest/v1/{name} with the anon key: HTTP {resp.status}, {count if count is not None else len(rows)} rows visible; columns: {columns} (values not recorded)"
                ],
            )
        )
    return findings


def _list(supabase_url: str, anon_key: str, bucket: str, prefix: str) -> list[dict] | None:
    resp = httpclient.request(
        "POST",
        f"{supabase_url}/storage/v1/object/list/{quote(bucket)}",
        headers=_headers(anon_key),
        body={"prefix": prefix, "limit": 100, "offset": 0, "sortBy": {"column": "name", "order": "asc"}},
    )
    if resp.status != 200:
        return None
    data = resp.json()
    return data if isinstance(data, list) else None


def walk_bucket(supabase_url: str, anon_key: str, bucket: str, max_depth: int = 4, max_objects: int = 200) -> list[str]:
    """Object paths the anon key can list (folders are entries without an id)."""
    found: list[str] = []
    queue = [("", 0)]
    while queue and len(found) < max_objects:
        prefix, depth = queue.pop(0)
        entries = _list(supabase_url, anon_key, bucket, prefix)
        if not entries:
            continue
        for e in entries:
            path = f"{prefix}{e['name']}"
            if e.get("id"):
                found.append(path)
            elif depth < max_depth:
                queue.append((f"{path}/", depth + 1))
    return found


def probe_storage(supabase_url: str, anon_key: str, buckets: list[dict]) -> list[Finding]:
    findings = []
    for b in buckets:
        paths = walk_bucket(supabase_url, anon_key, b["id"])
        if paths:
            findings.append(
                Finding(
                    "anon.storage_listable",
                    f"bucket {b['id']}",
                    [
                        f"POST /storage/v1/object/list/{b['id']} with the anon key listed {_plural(len(paths), 'object')} in {_plural(len({p.rsplit('/', 1)[0] for p in paths}), 'folder')}"
                    ],
                )
            )
        if b.get("public") and paths:
            resp = httpclient.request("GET", f"{supabase_url}/storage/v1/object/public/{quote(b['id'])}/{quote(paths[0])}")
            if resp.status == 200:
                findings.append(
                    Finding(
                        "anon.storage_public_download",
                        f"bucket {b['id']}",
                        [
                            f"GET /storage/v1/object/public/{b['id']}/<listed path> without any key: HTTP 200, {len(resp.body)} bytes, {resp.headers.get('content-type', '?')} (content not recorded)"
                        ],
                    )
                )
    return findings


def dummy_value(type_name: str, enum_labels: dict[str, str]):
    t = type_name.lower().removeprefix("public.")
    if t == "uuid":
        return "00000000-0000-0000-0000-000000000000"
    if t in ("integer", "bigint", "smallint", "numeric", "real", "double precision"):
        return 0
    if t == "boolean":
        return False
    if t in ("jsonb", "json"):
        return {}
    if t.startswith("timestamp") or t == "date":
        return "1970-01-01T00:00:00Z"
    if t in enum_labels:
        return enum_labels[t]
    if t in ("text", "character varying", "varchar", "citext"):
        return "prelaunch-check"
    return None


def parse_args(identity_args: str) -> list[tuple[str, str]]:
    """`p_org uuid, p_role org_role` -> [("p_org", "uuid"), ("p_role", "org_role")]."""
    out = []
    for part in filter(None, (a.strip() for a in identity_args.split(","))):
        name, _, type_name = part.partition(" ")
        out.append((name, type_name.strip()))
    return out


def probe_rpc(supabase_url: str, anon_key: str, schema: str, name: str, identity_args: str, enum_labels: dict[str, str]) -> Finding | None:
    """Calls the function as anon with harmless dummy arguments (nil UUIDs, zeros).

    A `42501 permission denied` means the role cannot execute it. Any other answer, including a
    foreign-key or not-found error raised by the body, proves the body ran for anon.
    """
    args = {}
    for arg_name, type_name in parse_args(identity_args):
        value = dummy_value(type_name, enum_labels)
        if value is None:
            return None
        args[arg_name] = value
    extra = {} if schema == "public" else {"content-profile": schema}
    resp = httpclient.request("POST", f"{supabase_url}/rest/v1/rpc/{quote(name)}", headers=_headers(anon_key, extra), body=args)
    code = ""
    try:
        body = resp.json()
        code = body.get("code", "") if isinstance(body, dict) else ""
    except ValueError:
        pass
    if code == "42501" or resp.status in (401, 403):
        return None
    if resp.status == 404 and code.startswith("PGRST"):
        return None
    return Finding(
        "anon.rpc_executes",
        f"{schema}.{name}({identity_args})",
        [
            f"POST /rest/v1/rpc/{name} as anon with nil-UUID dummy arguments: HTTP {resp.status}{f', Postgres error {code}' if code else ''} (the body ran; nothing matched the dummy ids)"
        ],
    )
