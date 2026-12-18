# prelaunch-check

A command-line checker for the security mistakes that most often reach production in Supabase
and Next.js apps, including apps exported from Lovable, Bolt or v0. It reads the Postgres
catalog, probes the API with the public anon key, scans the repository and the JavaScript the
site serves for leaked keys, replays Stripe webhooks, and checks CORS and headers. Every result
has a CVSS 3.1 vector, evidence and a fix.

It was written for the [review in this repository](../docs/review/report.md) and runs in its CI,
against both the fixed app and the deliberately vulnerable baseline.

## What it checks

| Section | Needs | Checks (CVSS 3.1 base score) |
|---|---|---|
| `database` | `--db-url` (read-only queries on `pg_catalog`, `information_schema` and `storage.buckets`) | `rls.disabled` (9.4), `rls.permissive_policy` (7.5, scored by who can reach the policy), `rpc.definer_without_auth` (8.8), `rpc.mutable_search_path` (3.3), `storage.public_bucket` (5.9), `storage.anon_policy` (7.5) |
| `anon-probe` | `--supabase-url`, `--anon-key`, and the database or `--tables` | `anon.table_readable` (7.5), `anon.storage_listable` (7.5), `anon.storage_public_download` (7.5), and with `--active` `anon.rpc_executes` (6.5) |
| `active` | `--active`, an app profile in the config, `--app-url` | `idor.cross_tenant_read` (6.5), `ai.unmetered` (7.1), `ai.no_rate_limit` (6.5) |
| `secrets-repo` | `--repo` | `secrets.service_role_in_repo` (10.0), `secrets.hardcoded_key` (9.1), `secrets.public_env_secret` (7.5) |
| `secrets-bundle` | `--app-url` | `secrets.service_role_in_bundle` (10.0) |
| `webhook` | `--app-url`, `webhook_path` in the config; `--webhook-secret` for the replay test | `webhook.unsigned_accepted` (7.5), `webhook.replay_accepted` (3.7) |
| `headers` | `--app-url` | `cors.reflected_origin_credentials` (6.5), `headers.framing_allowed` (4.3), `headers.no_nosniff` (3.1) |

A section whose inputs are missing is reported as skipped, with the reason, never as passed.

Details that keep false positives down:

- `rpc.definer_without_auth` only fires for `SECURITY DEFINER` functions in an exposed schema that
  `anon` or `authenticated` can execute and whose body never calls `auth.uid()`, `auth.jwt()` or a
  helper listed in `auth_helpers`.
- With `--active`, such a function is called as `anon` with nil-UUID dummy arguments. A
  permission error means the body did not run; a constraint or "not found" error means it did.
- The webhook probe uses the event type `prelaunch_check.probe`, which no handler acts on, so it
  changes no data even when the endpoint is vulnerable.

## What it never does

- It never records row values, file contents or key material in its output. Rows and bytes are
  counted, and keys are identified by role and a 12-character SHA-256 prefix.
- The database connection is opened read-only (`conn.read_only = True`) and only queries the catalog.
- It sends no traffic anywhere except the URLs you pass.
- `--active` creates two accounts, an organization and a note on the app under test, and prints
  their ids so they can be deleted afterwards. **Only use `--active` on systems you own or have
  written permission to test.**

## Install and run

```bash
# Docker (no Python needed); hash-pinned dependencies, runs as a non-root user
docker build -t prelaunch-check checker

# Or with Python 3.12+
pip install ./checker
```

```bash
# Everything, against the Compose stack of this repository
docker compose --profile review run --rm checker scan \
  --config review/prelaunch-check.json --repo /work --active \
  --json review-output/prelaunch-check.json --markdown review-output/prelaunch-check.md

# A hosted Supabase project with only the public key and a list of tables
prelaunch-check scan --supabase-url https://<project>.supabase.co --anon-key "$ANON_KEY" \
  --tables profiles notes --app-url https://staging.example.com --repo .

# Add the database connection string (Settings > Database) for the catalog checks
prelaunch-check scan --db-url "$DATABASE_URL" --supabase-url ... --anon-key ... --repo .
```

Options can also come from the environment: `DATABASE_URL`, `SUPABASE_URL`, `SUPABASE_ANON_KEY`,
`APP_URL`, `STRIPE_WEBHOOK_SECRET`.

**Exit codes:** 0 when no finding is at or above `--fail-on` (default `low`), 1 otherwise or when
a section errors. With `--expect FILE` (a JSON list of `[check, target]` pairs) it exits 0 only if
the findings match the list exactly; CI uses this to prove the checker still finds every seeded
issue in the vulnerable baseline.

## Configuration

[`review/prelaunch-check.json`](../review/prelaunch-check.json) is the configuration for this app:

| Key | Meaning |
|---|---|
| `exposed_schemas` | Schemas PostgREST serves (Supabase: Settings > API > Exposed schemas) |
| `auth_helpers` | Functions that count as an authorization check inside a `SECURITY DEFINER` body |
| `pages`, `api_probe_paths` | Pages to scan for scripts and headers; API paths for the CORS probe |
| `webhook_path` | Path of the Stripe webhook route |
| `repo_exclude` | Path prefixes the secret scan skips (tests with fake keys, docs) |
| `accepted` | Accepted risks: `check`, `target` and a written `reason`. Accepted results still appear in the report, marked as accepted. |
| `active` | App profile for the signed-in probes and the number of AI calls to make |

The signed-in probes need to know the app's routes, so they live in profiles
(`src/prelaunch_check/profiles.py`). The `noteflow` profile covers this app; a new app needs a
profile of under 100 lines (`noteflow` is 85).

## Run time

Measured on 2026-12-18 on the lab VM (10 vCPU), five runs in a row of the full scan with
`--active`, against the Compose stack. "Self-timed" is the tool's own clock; "container" includes
`docker compose run` start-up.

| Target | Self-timed (s) | Container (ms) |
|---|---|---|
| Vulnerable baseline | 3.5, 3.2, 3.2, 3.3, 3.1 | 4997, 4634, 4584, 4769, 4553 |
| After the fix | 3.3, 3.4, 3.1, 3.1, 3.0 | 4647, 4925, 4482, 4406, 4388 |

Where the time goes (baseline, first run): database 0.50 s, anon probe 0.35 s, active probes
1.11 s, repository scan 0.06 s over 119 files, bundle scan 1.37 s over 10 scripts, webhook 0.08 s,
headers 0.04 s.

## Development

```bash
cd checker
pip install -e . pytest ruff
ruff check . && ruff format --check .
pytest        # 65 tests: CVSS maths, every database check, probes against a local HTTP server
```

The CVSS calculator implements the CVSS 3.1 base equations, including the specification's
`Roundup` rule, and is tested against published scores.
