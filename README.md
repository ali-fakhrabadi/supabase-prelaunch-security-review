# Supabase / Next.js pre-launch security review

[![CI](https://github.com/ali-fakhrabadi/supabase-prelaunch-security-review/actions/workflows/ci.yml/badge.svg)](https://github.com/ali-fakhrabadi/supabase-prelaunch-security-review/actions/workflows/ci.yml)

A worked example of the security review a Supabase + Next.js SaaS (or an app exported from
Lovable, Bolt or v0) should get before launch: **nine real-world flaws found, scored, proven with
a failing test, and fixed**, plus the checker and the checklist used to do it.

- **[Review report](docs/review/report.md)**: executive summary, nine findings with CVSS 3.1
  vectors, evidence, the failing test and the fix for each, and accepted risks.
- **[Pre-launch checklist](docs/review/prelaunch-checklist.md)**: 51 items in 10 areas, written for
  founders and developers, with the automated ones marked.
- **[`prelaunch-check`](checker/README.md)**: a Python CLI that checks RLS, grants,
  `SECURITY DEFINER` functions and storage in the Postgres catalog, probes the API with the public
  anon key, scans the repository and the served JavaScript for leaked keys, replays Stripe
  webhooks and checks CORS and headers. 22 checks, each with a CVSS vector and a fix.
- **[Regression tests](tests/security)**: one Vitest file per finding, 29 tests, run in CI
  against the real stack.

![Before and after: 9 findings, 19 checker results to 0, 29 of 29 security tests passing](docs/images/review-results.png)

> [!WARNING]
> The tag [`vulnerable-baseline`](https://github.com/ali-fakhrabadi/supabase-prelaunch-security-review/tree/vulnerable-baseline)
> is **deliberately vulnerable**. Run it only on your own machine, never on a public host.
> `main` is the fixed version.

## The app under review

NoteFlow AI: team notes that summarize themselves. Next.js 16 (App Router), self-hosted Supabase
(Postgres 17, GoTrue, PostgREST, Storage), Stripe subscriptions and an AI feature behind plan
limits. It is a copy of my
[nextjs-supabase-ai-saas-starter](https://github.com/ali-fakhrabadi/nextjs-supabase-ai-saas-starter),
whose own README is kept in [docs/app.md](docs/app.md).

To make the review realistic, commit `2a9b928` adds the kind of features a team, or an AI code
generator, ships in the last weeks before launch: user profiles, a support form, file attachments,
a role selector, a public JSON API, and a "quick fix" to the Stripe webhook. Each one brings a
flaw that is common in Supabase apps:

| ID | Finding | CVSS 3.1 | What an attacker gets |
|---|---|---|---|
| F-01 | Service-role key in client JavaScript | **10.0 Critical** | Full read and write access to every customer's data, from the browser's DevTools |
| F-05 | Table without Row Level Security | **9.4 Critical** | Every support ticket readable, editable and deletable with the public anon key |
| F-03 | `SECURITY DEFINER` RPC without an authorization check | 8.8 High | Any user becomes owner of any organization |
| F-04 | RLS policy `using (true)` on profiles | 7.5 High | Every user's name and e-mail address, anonymously |
| F-07 | Public storage bucket with an anonymous list policy | 7.5 High | Every uploaded file, listed and downloaded without an account |
| F-02 | Stripe webhook without signature verification | 7.5 High | Pro plan for free; cancel other customers' subscriptions |
| F-08 | AI endpoint without plan gate, quota or rate limit | 7.1 High | Unlimited paid model calls from a free account |
| F-06 | Cross-tenant IDOR in `GET /api/v1/notes/:id` | 6.5 Medium | Another organization's notes, by id |
| F-09 | CORS reflects any origin with credentials; no framing protection | 6.5 Medium | Any website reads the API as the signed-in visitor; clickjacking |

## Results

Measured on 2026-12-18 on a lab VM (10 vCPU) running this repository's Compose stack, and in
GitHub Actions. Every number below comes from a file in [docs/review/evidence](docs/review/evidence)
or a CI run.

| What | Vulnerable baseline | After the fix |
|---|---|---|
| Findings | 9 (2 critical, 5 high, 2 medium) | 0 |
| `prelaunch-check` results | 19 (2 critical, 10 high, 5 medium, 2 low), plus the public price list, accepted by design | 0, plus 2 accepted |
| Security regression tests | 4 passed, 25 failed of 29 | 29 passed of 29 |
| Unit and integration tests | 102 passed | 117 passed |
| `prelaunch-check` full scan, 5 runs | 3.1 to 3.5 s | 3.0 to 3.4 s |
| CI | [red](https://github.com/ali-fakhrabadi/supabase-prelaunch-security-review/actions/runs/50219444438): security tests and checker fail | green, and a CI job rebuilds the baseline and requires the checker to still find all 19 results |
| `prelaunch-check` unit tests | 65 passed | 65 passed |

## How the review was done

```mermaid
flowchart LR
    subgraph review [prelaunch-check]
        DB[catalog queries<br/>RLS, policies, grants,<br/>SECURITY DEFINER, buckets]
        AN[anon-key probe<br/>tables, storage, RPC]
        AC[signed-in probe<br/>IDOR, AI limits]
        SE[secret scan<br/>repo + served JS]
        WH[webhook replay<br/>unsigned, wrong key, old]
        HD[CORS and headers]
    end
    DB --> P[(Postgres)]
    AN --> G[Supabase API]
    AC --> W[Next.js app]
    SE --> W
    WH --> W
    HD --> W
    review --> R[report: CVSS, evidence, fix]
    R --> T[one failing test per finding]
    T --> F[fix PR: every test green]
```

1. **Read the code and the migrations** for the paths an attacker can reach: exposed schemas,
   functions callable through `/rest/v1/rpc`, storage buckets, API routes, server actions,
   webhooks, and anything with `NEXT_PUBLIC_`.
2. **Query the database catalog** (read-only) instead of trusting the migrations: RLS state,
   every policy and who it applies to, table and function grants, `SECURITY DEFINER` bodies and
   their `search_path`, bucket settings.
3. **Probe from the outside** with only what a visitor has: the anon key and the JavaScript the
   site serves. Then sign in as two throw-away users in two organizations and try to cross the
   boundary.
4. **Write a failing test for each finding** before fixing it (`tests/security/f0N-*.test.ts`),
   so the fix is proven and cannot silently regress.
5. **Fix in a new migration**, the way it would reach a deployed database, and re-run everything.

## Run it

Requirements: Docker with Compose v2, Node 22.12 or newer for the helper scripts.

```bash
git clone https://github.com/ali-fakhrabadi/supabase-prelaunch-security-review
cd supabase-prelaunch-security-review
node scripts/gen-env.mjs --out .env      # random secrets and freshly signed Supabase keys
docker compose --profile mock up -d --build

# security regression tests (one file per finding)
docker compose --profile tools run --rm toolbox npx vitest run --project security

# the checker, with signed-in probes
mkdir -p review-output
docker compose --profile review run --rm checker scan \
  --config review/prelaunch-check.json --repo /work --active --markdown review-output/report.md
```

To see the findings, check out `vulnerable-baseline` instead of `main` and run the same commands
on a fresh `.env`. Everything binds to `127.0.0.1` only.

## Repository layout

| Path | What |
|---|---|
| [`docs/review/`](docs/review) | Report, checklist and evidence (checker JSON and Markdown, JUnit XML of both test runs) |
| [`checker/`](checker) | `prelaunch-check`: Python 3.12, psycopg 3, hash-pinned, non-root Docker image |
| [`tests/security/`](tests/security) | Regression tests, one file per finding |
| [`review/`](review) | Checker configuration with accepted risks, and the results expected on the baseline |
| [`supabase/migrations/`](supabase/migrations) | The starter's schema, the seeded flaws (`20261218090000`) and the fixes (`20261219090000`) |
| [`src/`](src), [`e2e/`](e2e), [`tests/unit`](tests/unit), [`tests/integration`](tests/integration) | The app and its own tests |

## About

An independent reference project, not client work. The same review is available for your
Supabase, Lovable or Next.js app before launch: the checker, the checklist and a report like this
one, with a fix for every finding.

License: [MIT](LICENSE).
