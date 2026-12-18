"""Catalog checks against Postgres: RLS, policies, grants, SECURITY DEFINER functions, storage.

Only reads system catalogs (and storage.buckets). A read-only role with USAGE on the schemas is
enough; nothing is written.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Finding

API_ROLES = ("anon", "authenticated")
AUTH_CALL = re.compile(r"\bauth\s*\.\s*(uid|jwt|role)\s*\(|request\.jwt\.claim", re.IGNORECASE)

TABLES_SQL = """
select n.nspname as schema, c.relname as name, c.relrowsecurity as rls,
  {privileges}
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('r', 'p') and n.nspname = any(%(schemas)s)
order by 1, 2
"""

POLICIES_SQL = """
select schemaname as schema, tablename as table, policyname as name, permissive,
  roles::text[] as roles, cmd, qual, with_check
from pg_policies
where schemaname = any(%(schemas)s) or (schemaname = 'storage' and tablename = 'objects')
order by 1, 2, 3
"""

FUNCTIONS_SQL = """
select n.nspname as schema, p.proname as name,
  pg_get_function_identity_arguments(p.oid) as args,
  pg_get_function_result(p.oid) as result,
  p.prosecdef as definer, coalesce(p.proconfig, '{}') as config, p.prosrc as body,
  has_function_privilege('anon', p.oid, 'EXECUTE') as anon_exec,
  has_function_privilege('authenticated', p.oid, 'EXECUTE') as auth_exec
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where p.prokind = 'f' and n.nspname = any(%(schemas)s)
order by 1, 2
"""

BUCKETS_SQL = "select id, name, public from storage.buckets order by id"

PRIVS = ("SELECT", "INSERT", "UPDATE", "DELETE")


def _privilege_columns() -> str:
    cols = []
    for role in API_ROLES:
        for priv in PRIVS:
            fn = "has_table_privilege" if priv == "DELETE" else "has_any_column_privilege"
            cols.append(f"{fn}('{role}', c.oid, '{priv}') as {role}_{priv.lower()}")
    return ",\n  ".join(cols)


@dataclass
class Catalog:
    tables: list[dict]
    policies: list[dict]
    functions: list[dict]
    buckets: list[dict] | None

    def table(self, schema: str, name: str) -> dict | None:
        return next((t for t in self.tables if t["schema"] == schema and t["name"] == name), None)


def load_catalog(db_url: str, schemas: list[str]) -> Catalog:
    import psycopg
    from psycopg.rows import dict_row

    with psycopg.connect(db_url, row_factory=dict_row, connect_timeout=10) as conn:
        conn.read_only = True
        cur = conn.cursor()
        cur.execute("select count(*) as n from pg_roles where rolname = any(%s)", (list(API_ROLES),))
        if cur.fetchone()["n"] != len(API_ROLES):
            raise RuntimeError("roles anon and authenticated not found: is this a Supabase database?")
        params = {"schemas": schemas}
        tables = cur.execute(TABLES_SQL.format(privileges=_privilege_columns()), params).fetchall()
        policies = cur.execute(POLICIES_SQL, params).fetchall()
        functions = cur.execute(FUNCTIONS_SQL, params).fetchall()
        has_storage = cur.execute("select to_regclass('storage.buckets') is not null as ok").fetchone()["ok"]
        buckets = cur.execute(BUCKETS_SQL).fetchall() if has_storage else None
    return Catalog(list(tables), list(policies), list(functions), buckets)


def _roles_reach(policy_roles: list[str]) -> set[str]:
    roles = set(policy_roles)
    if "public" in roles:
        return set(API_ROLES)
    return roles & set(API_ROLES)


def _granted(table: dict | None, role: str, cmd: str) -> bool:
    if table is None:
        return True
    cmds = PRIVS if cmd == "ALL" else (cmd,)
    return any(table.get(f"{role}_{c.lower()}") for c in cmds)


def _is_true(expr: str | None) -> bool:
    return expr is not None and expr.strip().strip("()").strip().lower() == "true"


def enum_api_privileges(table: dict) -> dict[str, list[str]]:
    return {role: [p for p in PRIVS if table.get(f"{role}_{p.lower()}")] for role in API_ROLES}


def check_rls_disabled(catalog: Catalog) -> list[Finding]:
    findings = []
    for t in catalog.tables:
        if t["rls"]:
            continue
        privs = enum_api_privileges(t)
        if not any(privs.values()):
            continue
        reach = ", ".join(f"{role}: {'/'.join(p)}" for role, p in privs.items() if p)
        vector = None if privs["anon"] else "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:L"
        findings.append(
            Finding(
                "rls.disabled",
                f"{t['schema']}.{t['name']}",
                [f"relrowsecurity = false; table privileges {reach}"],
                vector=vector,
            )
        )
    return findings


def check_permissive_policies(catalog: Catalog, schemas: list[str]) -> list[Finding]:
    by_table: dict[str, Finding] = {}
    for p in catalog.policies:
        if p["schema"] not in schemas or p["permissive"] != "PERMISSIVE":
            continue
        expr = p["with_check"] if p["cmd"] == "INSERT" else p["qual"]
        if not _is_true(expr):
            continue
        table = catalog.table(p["schema"], p["table"])
        roles = [r for r in sorted(_roles_reach(p["roles"])) if _granted(table, r, p["cmd"])]
        if not roles:
            continue
        reads = p["cmd"] in ("SELECT", "ALL")
        writes = p["cmd"] != "SELECT"
        vector = "AV:N/AC:L/PR:{pr}/UI:N/S:U/C:{c}/I:{i}/A:N".format(pr="N" if "anon" in roles else "L", c="H" if reads else "N", i="H" if writes else "N")
        target = f"{p['schema']}.{p['table']}"
        evidence = f'policy "{p["name"]}" for {p["cmd"]} to {", ".join(p["roles"])}: using ({expr}); reachable by {", ".join(roles)}'
        if target in by_table:
            by_table[target].evidence.append(evidence)
        else:
            by_table[target] = Finding("rls.permissive_policy", target, [evidence], vector=vector)
    return list(by_table.values())


def callable_definers(catalog: Catalog) -> list[dict]:
    return [f for f in catalog.functions if f["definer"] and (f["anon_exec"] or f["auth_exec"]) and f["result"] not in ("trigger", "event_trigger")]


def references_auth(body: str, helpers: list[str]) -> bool:
    if AUTH_CALL.search(body or ""):
        return True
    lowered = (body or "").lower()
    return any(h.lower() in lowered for h in helpers)


def check_definer_functions(catalog: Catalog, helpers: list[str]) -> list[Finding]:
    findings = []
    for f in callable_definers(catalog):
        signature = f"{f['schema']}.{f['name']}({f['args']})"
        who = [r for r, ok in (("anon", f["anon_exec"]), ("authenticated", f["auth_exec"])) if ok]
        if not references_auth(f["body"], helpers):
            findings.append(
                Finding(
                    "rpc.definer_without_auth",
                    signature,
                    [f"SECURITY DEFINER, EXECUTE held by {' and '.join(who)}; the body never calls auth.uid(), auth.jwt() or an authorization helper"],
                )
            )
        if not any(c.startswith("search_path=") for c in f["config"]):
            findings.append(Finding("rpc.mutable_search_path", signature, ["proconfig has no search_path setting"]))
    return findings


def check_storage(catalog: Catalog) -> list[Finding]:
    findings = []
    for b in catalog.buckets or []:
        if b["public"]:
            findings.append(Finding("storage.public_bucket", f"bucket {b['id']}", ["storage.buckets.public = true"]))
    for p in catalog.policies:
        if p["schema"] != "storage" or p["table"] != "objects" or p["permissive"] != "PERMISSIVE":
            continue
        if "anon" not in _roles_reach(p["roles"]):
            continue
        expr = p["with_check"] if p["cmd"] == "INSERT" else p["qual"]
        if expr and AUTH_CALL.search(expr):
            continue
        findings.append(
            Finding(
                "storage.anon_policy",
                f"storage.objects: {p['name']}",
                [f"for {p['cmd']} to {', '.join(p['roles'])}: ({expr}); no condition on the caller"],
            )
        )
    return findings


def run_checks(catalog: Catalog, schemas: list[str], helpers: list[str]) -> list[Finding]:
    return [
        *check_rls_disabled(catalog),
        *check_permissive_policies(catalog, schemas),
        *check_definer_functions(catalog, helpers),
        *check_storage(catalog),
    ]
