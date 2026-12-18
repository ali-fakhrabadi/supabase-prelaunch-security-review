"""prelaunch-check: find the usual pre-launch security flaws of a Supabase / Next.js app.

    prelaunch-check scan --config review.json --repo . \\
        --db-url "$DATABASE_URL" --supabase-url "$SUPABASE_URL" --anon-key "$SUPABASE_ANON_KEY" \\
        --app-url "$APP_URL" [--webhook-secret ...] [--active] [--json out.json] [--markdown out.md]

Every input is optional: a section runs when it has what it needs and is reported as skipped
otherwise. Values also come from DATABASE_URL, SUPABASE_URL, SUPABASE_ANON_KEY, APP_URL and
STRIPE_WEBHOOK_SECRET. Exit status: 0 below --fail-on, 1 at or above it, 2 for usage errors;
with --expect, 0 only if the findings are exactly the expected ones.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path

from . import anon, db, profiles, report, secrets, web, webhook
from .config import Config
from .models import SEVERITY_ORDER, Finding, RunResult, SectionRun


def merge(findings: list[Finding]) -> list[Finding]:
    merged: dict[tuple[str, str], Finding] = {}
    for f in findings:
        if f.key in merged:
            merged[f.key].evidence += [e for e in f.evidence if e not in merged[f.key].evidence]
        else:
            merged[f.key] = f
    return list(merged.values())


class Runner:
    def __init__(self) -> None:
        self.sections: list[SectionRun] = []
        self.findings: list[Finding] = []
        self.notes: list[str] = []

    def section(self, name: str, ready: bool, why_not: str, fn: Callable[[], str]) -> None:
        if not ready:
            self.sections.append(SectionRun(name, "skipped", 0.0, why_not))
            return
        start = time.perf_counter()
        try:
            detail = fn()
            status = "ran"
        except Exception as err:  # noqa: BLE001 - one failing section must not hide the others
            detail, status = f"{type(err).__name__}: {err}", "error"
        self.sections.append(SectionRun(name, status, time.perf_counter() - start, detail))


def scan(args: argparse.Namespace) -> RunResult:
    cfg = Config.load(args.config)
    run = Runner()
    started = time.perf_counter()
    catalog: db.Catalog | None = None
    profile_result: profiles.ProfileResult | None = None
    flagged: list[dict] = []

    def database() -> str:
        nonlocal catalog
        catalog = db.load_catalog(args.db_url, cfg.exposed_schemas)
        found = db.run_checks(catalog, cfg.exposed_schemas, cfg.auth_helpers)
        flagged.extend(f for f in db.callable_definers(catalog) if not db.references_auth(f["body"], cfg.auth_helpers))
        run.findings += found
        return f"{len(catalog.tables)} tables, {len(catalog.policies)} policies, {len(catalog.functions)} functions, {len(catalog.buckets or [])} buckets"

    def anon_probe() -> str:
        tables = [f"{t['schema']}.{t['name']}" for t in catalog.tables] if catalog else [f"public.{t}" for t in args.tables]
        found = anon.probe_tables(args.supabase_url, args.anon_key, tables)
        buckets = catalog.buckets if catalog and catalog.buckets is not None else []
        found += anon.probe_storage(args.supabase_url, args.anon_key, buckets)
        if args.active and flagged:
            labels = enum_labels(args.db_url) if args.db_url else {}
            for f in flagged:
                hit = anon.probe_rpc(args.supabase_url, args.anon_key, f["schema"], f["name"], f["args"], labels)
                if hit:
                    found.append(hit)
        run.findings += found
        return f"{len(tables)} tables, {len(buckets)} buckets{f', {len(flagged)} functions called' if args.active else ''}"

    def active_probe() -> str:
        nonlocal profile_result
        fn = profiles.PROFILES[cfg.active_profile]
        profile_result = fn(args.supabase_url, args.anon_key, args.app_url, cfg.app_supabase_url or args.supabase_url, cfg.ai_probe_calls)
        run.findings += profile_result.findings
        run.notes += profile_result.notes
        run.notes.append("active: created " + ", ".join(profile_result.created) + " (delete them after the review)")
        return f"profile {cfg.active_profile}"

    def repo_scan() -> str:
        found, files = secrets.scan_repo(args.repo, cfg.repo_exclude)
        run.findings += found
        return f"{files} files"

    def bundle_scan() -> str:
        pages = list(cfg.pages)
        cookie = None
        if profile_result:
            pages += profile_result.pages
            cookie = profile_result.cookie
        found, scripts = secrets.scan_bundle(args.app_url, pages, cookie)
        run.findings += found
        return f"{len(pages)} pages{' (signed in)' if cookie else ''}, {scripts} scripts"

    def webhook_probe() -> str:
        found, notes = webhook.run(args.app_url, cfg.webhook_path, args.webhook_secret)
        run.findings += found
        run.notes += notes
        return f"POST {cfg.webhook_path}"

    def headers_probe() -> str:
        run.findings += web.check_cors(args.app_url, cfg.api_probe_paths)
        run.findings += web.check_headers(args.app_url, cfg.pages)
        return f"{len(cfg.api_probe_paths)} API paths, {len(cfg.pages)} pages"

    supa = bool(args.supabase_url and args.anon_key)
    run.section("database", bool(args.db_url), "no --db-url", database)
    run.section("anon-probe", supa and (catalog is not None or bool(args.tables)), "needs --supabase-url, --anon-key and the database or --tables", anon_probe)
    run.section(
        "active",
        bool(args.active and cfg.active_profile and supa and args.app_url),
        "needs --active, an active profile in the config, --supabase-url, --anon-key and --app-url",
        active_probe,
    )
    run.section("secrets-repo", args.repo.is_dir(), f"{args.repo} is not a directory", repo_scan)
    run.section("secrets-bundle", bool(args.app_url), "no --app-url", bundle_scan)
    run.section("webhook", bool(args.app_url and cfg.webhook_path), "needs --app-url and webhook_path", webhook_probe)
    run.section("headers", bool(args.app_url), "no --app-url", headers_probe)

    findings, accepted = [], []
    for f in merge(run.findings):
        reason = cfg.acceptance(f.check, f.target)
        if reason:
            f.accepted_reason = reason
            accepted.append(f)
        else:
            findings.append(f)
    target = {
        "database": bool(args.db_url),
        "supabase_url": args.supabase_url or None,
        "app_url": args.app_url or None,
        "repo": str(args.repo),
        "active": bool(args.active),
    }
    return RunResult(findings, accepted, run.sections, run.notes, time.perf_counter() - started, target)


def enum_labels(db_url: str) -> dict[str, str]:
    import psycopg

    with psycopg.connect(db_url, connect_timeout=10) as conn:
        rows = conn.execute(
            "select distinct on (t.typname) t.typname, e.enumlabel from pg_enum e join pg_type t on t.oid = e.enumtypid order by t.typname, e.enumsortorder"
        ).fetchall()
    return {name: label for name, label in rows}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="prelaunch-check", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="run the checks")
    env = os.environ.get
    s.add_argument("--config", type=Path)
    s.add_argument("--repo", type=Path, default=Path("."))
    s.add_argument("--db-url", default=env("DATABASE_URL"))
    s.add_argument("--supabase-url", default=env("SUPABASE_URL"))
    s.add_argument("--anon-key", default=env("SUPABASE_ANON_KEY"))
    s.add_argument("--app-url", default=env("APP_URL"))
    s.add_argument("--webhook-secret", default=env("STRIPE_WEBHOOK_SECRET"))
    s.add_argument("--tables", nargs="*", default=[], help="tables to probe when there is no database access")
    s.add_argument("--active", action="store_true", help="create two test accounts and probe app routes (only systems you may test)")
    s.add_argument("--json", type=Path)
    s.add_argument("--markdown", type=Path)
    s.add_argument("--fail-on", choices=SEVERITY_ORDER, default="low")
    s.add_argument("--expect", type=Path, help="JSON list of [check, target]: exit 0 only on an exact match")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for name in ("supabase_url", "app_url"):
        value = getattr(args, name)
        if value:
            setattr(args, name, value.rstrip("/"))
    result = scan(args)
    print(report.console(result))
    if args.json:
        args.json.write_text(json.dumps(report.to_json(result), indent=2) + "\n", encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(report.markdown(result), encoding="utf-8")
    if any(s.status == "error" for s in result.sections):
        print("one or more sections failed; see above", file=sys.stderr)
    if args.expect:
        missing, unexpected = report.compare(result, report.load_expected(args.expect))
        for key in sorted(missing):
            print(f"expected but not found: {key}", file=sys.stderr)
        for key in sorted(unexpected):
            print(f"found but not expected: {key}", file=sys.stderr)
        return 0 if not missing and not unexpected and not any(s.status == "error" for s in result.sections) else 1
    threshold = SEVERITY_ORDER.index(args.fail_on)
    failing = [f for f in result.findings if SEVERITY_ORDER.index(f.severity) >= threshold] if args.fail_on != "none" else []
    errored = any(s.status == "error" for s in result.sections)
    return 1 if failing or errored else 0


if __name__ == "__main__":
    sys.exit(main())
