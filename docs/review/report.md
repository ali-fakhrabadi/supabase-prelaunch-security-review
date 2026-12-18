# Pre-launch security review: NoteFlow AI

| | |
|---|---|
| **Target** | NoteFlow AI, a multi-tenant Next.js 16 + self-hosted Supabase + Stripe SaaS, at tag [`vulnerable-baseline`](https://github.com/ali-fakhrabadi/supabase-prelaunch-security-review/tree/vulnerable-baseline) |
| **Review date** | 2026-12-18 |
| **Method** | Source review, Postgres catalog queries, live probes with the public anon key, signed-in probes with two throw-away accounts, a webhook replay, and one failing regression test per finding |
| **Environment** | The Compose stack of this repository on a lab VM and in GitHub Actions. No production system was tested. |
| **Tooling** | [`prelaunch-check`](../../checker/README.md) (written for this review) and the Vitest `security` project in [`tests/security`](../../tests/security) |
| **Result** | 9 findings: 2 critical, 5 high, 2 medium. All 9 fixed in this repository; every regression test passes and the checker reports 0 findings after the fix. |

> The app is a deliberately vulnerable copy of
> [nextjs-supabase-ai-saas-starter](https://github.com/ali-fakhrabadi/nextjs-supabase-ai-saas-starter).
> The flaws were added on purpose (commit `2a9b928`) to stand in for the features a team or an AI
> code generator adds in the last weeks before launch. They are the flaws that show up most often
> in Supabase, Lovable and Next.js apps.

## Executive summary

Before this review, **anyone on the internet could take over the whole product with what the
browser already receives.** The Supabase service-role key was compiled into the JavaScript
bundle, so every visitor held a key that bypasses all database security. Without that key, the
public anon key alone still read every user's name and e-mail address, read and deleted support
tickets, listed and downloaded every uploaded file, and called a database function that makes the
caller an owner of any organization. A forged Stripe webhook could switch any organization to
the paid plan, and the AI endpoint had no plan check or limit, so a free account could run up the
model bill without bound.

All nine issues are fixed in one pull request, each with a regression test that failed before the
fix and passes after it. The fixes do not remove features: profiles are still visible to
teammates, file uploads still work (now through an API route that checks membership), and the
public API still works from the app's own origin.

**Launch recommendation:** the fixed version is ready to launch from a security point of view,
with one accepted risk (A-1, no script-level Content-Security-Policy yet) and the operational
items in the [pre-launch checklist](prelaunch-checklist.md). Because the service-role key was
shipped to browsers, **the JWT secret must be rotated** on any environment that ever ran the
vulnerable build; rotating the key alone is not enough, since the same secret signs both keys.

| | Before | After |
|---|---|---|
| Findings (grouped issues) | 9: 2 critical, 5 high, 2 medium | 0 |
| `prelaunch-check` results | 19 (2 critical, 10 high, 5 medium, 2 low), plus 1 accepted | 0, plus 2 accepted |
| Security regression tests (`tests/security`) | 4 passed, 25 failed of 29 | 29 passed of 29 |
| Unit and integration tests | 102 passed | 117 passed |
| CI | [red](https://github.com/ali-fakhrabadi/supabase-prelaunch-security-review/actions/runs/50219444438) | green on the fix pull request and on `main` |

## Findings

Severity follows the CVSS 3.1 base score band (critical 9.0 and up, high 7.0 to 8.9, medium 4.0
to 6.9, low below 4.0). Where several checker results describe one root cause, they are grouped
into one finding and the finding takes the highest score.

| ID | Finding | CVSS 3.1 | Severity | Checker results | Test file | Status |
|---|---|---|---|---|---|---|
| [F-01](#f-01-supabase-service-role-key-in-client-javascript) | Service-role key in client JavaScript | 10.0 | Critical | 2 | [`f01-service-role-key.test.ts`](../../tests/security/f01-service-role-key.test.ts) | Fixed |
| [F-05](#f-05-support_tickets-has-no-row-level-security) | `support_tickets` without Row Level Security | 9.4 | Critical | 2 | [`f05-rls-disabled.test.ts`](../../tests/security/f05-rls-disabled.test.ts) | Fixed |
| [F-03](#f-03-security-definer-function-without-an-authorization-check) | `SECURITY DEFINER` RPC without an authorization check | 8.8 | High | 3 | [`f03-definer-rpc.test.ts`](../../tests/security/f03-definer-rpc.test.ts) | Fixed |
| [F-04](#f-04-rls-policy-using-true-on-profiles) | RLS policy `using (true)` on `profiles` | 7.5 | High | 2 | [`f04-profiles-policy.test.ts`](../../tests/security/f04-profiles-policy.test.ts) | Fixed |
| [F-07](#f-07-public-storage-bucket-with-an-anonymous-list-policy) | Public storage bucket, listable by anyone | 7.5 | High | 4 | [`f07-storage-bucket.test.ts`](../../tests/security/f07-storage-bucket.test.ts) | Fixed |
| [F-02](#f-02-stripe-webhook-without-signature-verification) | Stripe webhook without signature verification | 7.5 | High | 2 | [`f02-webhook-signature.test.ts`](../../tests/security/f02-webhook-signature.test.ts) | Fixed |
| [F-08](#f-08-ai-endpoint-without-plan-gate-quota-or-rate-limit) | AI endpoint without plan gate, quota or rate limit | 7.1 | High | 1 | [`f08-ai-limits.test.ts`](../../tests/security/f08-ai-limits.test.ts) | Fixed |
| [F-06](#f-06-cross-tenant-idor-in-get-apiv1notesid) | Cross-tenant IDOR in `GET /api/v1/notes/:id` | 6.5 | Medium | 1 | [`f06-idor.test.ts`](../../tests/security/f06-idor.test.ts) | Fixed |
| [F-09](#f-09-cors-reflects-any-origin-with-credentials-pages-can-be-framed) | CORS reflects any origin with credentials; pages can be framed | 6.5 | Medium | 2 | [`f09-cors-headers.test.ts`](../../tests/security/f09-cors-headers.test.ts) | Fixed |

The full checker output for both runs is in [`evidence/`](evidence): the
[baseline report](evidence/baseline-prelaunch-check.md), the
[report after the fix](evidence/fixed-prelaunch-check.md), and the JUnit files of both
security test runs. Evidence never records row values, file contents or key material: rows and
bytes are counted, and keys are identified by role and a SHA-256 prefix.

---

### F-01: Supabase service-role key in client JavaScript

**Critical, 10.0** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`

**Where:** `src/lib/supabase/browser.ts` created a browser Supabase client with
`NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`, used by `src/components/attachment-uploader.tsx` to upload
files from the browser straight to Storage. The `Dockerfile` and `compose.yaml` passed the key in as a build argument.

**Impact:** Next.js inlines every `NEXT_PUBLIC_` variable into the JavaScript it serves. The
service role bypasses Row Level Security, so anyone who opens the site can read, change and delete
every row and every file of every customer, and create or delete auth users. The scope is
"changed" because the key also controls the auth and storage services, not only the app.

**Evidence (checker):**

- `secrets.service_role_in_bundle`: `/_next/static/chunks/2_d_h52pm7r68.js: JWT with role=service_role (sha256:cc25e8d6d424), served without authentication`
- `secrets.public_env_secret`: `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY used in Dockerfile:16, Dockerfile:19, compose.yaml:188, src/lib/supabase/browser.ts:11`

**Failing tests (2 of 2 failed before the fix):** "no NEXT_PUBLIC_ variable in the source
carries a secret"; "the JavaScript the app serves to a signed-in user contains no service-role JWT".

**Fix:**

- Deleted the browser client. Uploads now go through `POST /api/v1/notes/:id/attachments`, which
  runs as the signed-in user (see F-07).
- Removed the build argument from the `Dockerfile` and `compose.yaml`; the Supabase gateway is no
  longer published to the host.
- Added a build-time guard, `src/lib/public-env-guard.ts`, called from `next.config.ts`: `next build`
  now fails if a `NEXT_PUBLIC_` variable has a secret-looking name or holds a service-role JWT or a
  Stripe secret, whatever its name. Covered by `tests/unit/public-env-guard.test.ts` (4 tests).
- **Operational:** rotate the JWT secret and re-issue both keys on every environment that ran the
  vulnerable build. The key in old bundles stays valid until the secret changes.

---

### F-05: `support_tickets` has no Row Level Security

**Critical, 9.4** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`

**Where:** `supabase/migrations/20261218090000_prelaunch_features.sql` created
`public.support_tickets` for the new support form, granted all privileges to `anon` and
`authenticated`, and never enabled RLS.

**Impact:** with the public anon key, anyone can read every ticket (e-mail, subject, message),
edit them and delete them through `/rest/v1/support_tickets`.

**Evidence (checker):**

- `rls.disabled`: `relrowsecurity = false; table privileges anon: SELECT/INSERT/UPDATE/DELETE, authenticated: SELECT/INSERT/UPDATE/DELETE`
- `anon.table_readable`: `GET /rest/v1/support_tickets with the anon key: HTTP 206, 2 rows visible; columns: created_at, email, id, message, status, subject, user_id (values not recorded)`

**Failing tests (4 of 4):** "Row Level Security is enabled"; "the anon key cannot read
tickets"; "the anon key cannot write or delete tickets"; "a user sees only their own tickets".

**Fix** (`supabase/migrations/20261219090000_prelaunch_review_fixes.sql`, section F-05): enable RLS,
revoke everything from `anon`, grant `authenticated` `SELECT` and a column-level `INSERT` on
`user_id, email, subject, message` only (so `status` cannot be set by the user), and add two
policies: users read their own tickets, and insert only with their own `auth.uid()` and the
e-mail address in their JWT.

---

### F-03: SECURITY DEFINER function without an authorization check

**High, 8.8** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`

**Where:** `public.set_member_role(p_org, p_user, p_role)`, added for the new role selector on the
members page. It runs as its owner (`SECURITY DEFINER`, so RLS does not apply), upserts into
`memberships`, and checks nothing. New functions in Postgres are executable by `PUBLIC`, so `anon`
and `authenticated` could call it through `/rest/v1/rpc/set_member_role`.

**Impact:** any signed-in user can make themselves owner of any organization whose id they learn
(ids appear in URLs and invitations), then read its notes, manage its members and billing, and
delete the organization. The anon role can run the function body too.

**Evidence (checker):**

- `rpc.definer_without_auth`: `SECURITY DEFINER, EXECUTE held by anon and authenticated; the body never calls auth.uid(), auth.jwt() or an authorization helper`
- `anon.rpc_executes` (6.5): `POST /rest/v1/rpc/set_member_role as anon with nil-UUID dummy arguments: HTTP 409, Postgres error 23503 (the body ran; nothing matched the dummy ids)`
- `rpc.mutable_search_path` (3.3): `proconfig has no search_path setting`

**Failing tests (4 of 4):** "an outsider cannot make themselves owner of another organization";
"a member cannot promote themselves"; "a member cannot demote the owner"; "the anon key cannot
execute it at all".

**Fix** (same migration, section F-03): the function now requires the caller to be an owner of
the organization (`private.has_role(p_org, '{owner}')`), refuses to change the caller's own role
or to hand out `owner`, updates only an existing membership instead of creating one, and has
`set search_path = ''`. `EXECUTE` is revoked from `PUBLIC` and `anon` and granted to
`authenticated` only. The sign-up trigger function `handle_new_user()` also lost its API grants.

---

### F-04: RLS policy `using (true)` on `profiles`

**High, 7.5** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

**Where:** the `profiles` table added for member names used the policy from the Supabase
quick-start, `"Public profiles are viewable by everyone." for select using (true)`, and the
default grants left `SELECT` with `anon`.

**Impact:** the anon key lists every user's name and e-mail address, which is a customer list for
anyone who wants one and a personal-data breach under GDPR.

**Evidence (checker):**

- `rls.permissive_policy`: `policy "Public profiles are viewable by everyone." for SELECT to public: using (true); reachable by anon, authenticated`
- `anon.table_readable`: `GET /rest/v1/profiles with the anon key: HTTP 206, 30 rows visible; columns: avatar_url, email, full_name, updated_at, user_id (values not recorded)`

**Failing tests (2 of 3):** "the anon key reads no profiles"; "a user cannot list profiles of
people outside their organizations". The third test, "members still see each other, and
everyone sees themselves", passed before and after: it guards the feature while fixing the bug.

**Fix** (same migration, section F-04): revoke all from `anon`; `authenticated` reads its own
profile and the profiles of people it shares an organization with, through a new
`private.shares_org()` helper (`SECURITY DEFINER`, fixed `search_path`, in the schema PostgREST
does not expose); updates are limited to the user's own row and to the name and avatar columns.

---

### F-07: Public storage bucket with an anonymous list policy

**High, 7.5** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

**Where:** the `attachments` bucket for note attachments was created with `public = true`, and a
`storage.objects` policy `for select using (bucket_id = 'attachments')` let anyone list it.

**Impact:** a public bucket serves every object by URL without a session, and the list policy
hands out the URLs. Every customer's attachments can be enumerated and downloaded with the anon
key.

**Evidence (checker):**

- `anon.storage_listable`: `POST /storage/v1/object/list/attachments with the anon key listed 1 object in 1 folder`
- `anon.storage_public_download`: `GET /storage/v1/object/public/attachments/<listed path> without any key: HTTP 200, 17 bytes, text/plain (content not recorded)`
- `storage.anon_policy`: `for SELECT to public: ((bucket_id = 'attachments'::text)); no condition on the caller`
- `storage.public_bucket` (5.9): `storage.buckets.public = true`

**Failing tests (4 of 4):** "the attachments bucket is private"; "the public object URL does not
serve the file"; "the anon key cannot list the bucket"; "a user of another organization can
neither list nor download the file".

**Fix:**

- Migration section F-07: the bucket is private; the anonymous policy is dropped; members of an
  organization can read and add objects under `<org id>/<note id>/`, and only for notes that exist
  in that organization.
- New routes `GET/POST /api/v1/notes/:id/attachments` and `GET /api/v1/notes/:id/attachments/:name`
  run as the signed-in user, sanitize file names, cap uploads at 10 MiB, refuse to overwrite, and
  serve downloads as `application/octet-stream` with `Content-Disposition: attachment`,
  `nosniff` and `no-store`, so an uploaded HTML file cannot run as a page of the app. Covered by
  `tests/integration/attachments.test.ts` (6 tests).

---

### F-02: Stripe webhook without signature verification

**High, 7.5** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N`

**Where:** `src/app/api/stripe/webhook/route.ts` parsed the request body with `JSON.parse` and
passed it to the event handler. The signature check had been removed because `constructEvent()`
failed behind a preview deployment's proxy, and the tests that covered it went with it.

**Impact:** anyone can post a `customer.subscription.updated` event and switch any organization to
the Pro plan without paying, or cancel a paying customer's subscription.

**Evidence (checker):**

- `webhook.unsigned_accepted`: `no Stripe-Signature header: HTTP 200 '{"received":true,"outcome":"ignored_event_type"}'` and `signature made with a random secret: HTTP 200 '{"received":true,"outcome":"ignored_event_type"}'`
- `webhook.replay_accepted` (3.7): `correctly signed event with a timestamp 600 s old: HTTP 200 '{"received":true,"outcome":"ignored_event_type"}'`

The checker probes with an event type no handler acts on (`prelaunch_check.probe`), so the probe
changes no data even on a vulnerable app.

**Failing tests (3 of 3):** "rejects an unsigned event that would upgrade an organization to
Pro"; "rejects an event signed with another secret"; "rejects a correctly signed event replayed
after the 5 minute tolerance".

**Fix:** the route verifies the `Stripe-Signature` HMAC over the raw body with a 300 s tolerance
again (`src/lib/stripe/webhook.ts`) and answers 400 before parsing anything. The five webhook
signature tests in `tests/integration/webhook.test.ts` are restored.

---

### F-08: AI endpoint without plan gate, quota or rate limit

**High, 7.1** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:H`

**Where:** `POST /api/v1/notes/:id/summarize`, the new public API route, called the model
directly and skipped `reserve_ai_request()`, which the app's own server action uses.

**Impact:** any free account can call the paid model as often as it likes. Each call is billed to
the operator, so one script can exhaust the AI budget or the provider's rate limit for every
customer (availability impact high).

**Evidence (checker, active probe):** `6 back-to-back calls from a Free-plan organization: statuses [200, 200, 200, 200, 200, 200] (6 model calls billed)`

**Failing tests (2 of 2):** "a Free organization gets no AI requests"; "Pro requests are counted
and limited to 5 per minute".

**Fix:** the route reserves quota with `reserve_ai_request()` before calling the model and
records the result with `complete_ai_request()`, the same functions the server action uses. The
plan gate answers 402 and the monthly and per-minute limits answer 429. After the fix the same
probe returned `[402, 402, 402, 402, 402, 402]`.

---

### F-06: Cross-tenant IDOR in `GET /api/v1/notes/:id`

**Medium, 6.5** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`

**Where:** `src/app/api/v1/notes/[noteId]/route.ts` checked that the caller was signed in and
then loaded the note with the admin (service-role) client, so RLS never ran.

**Impact:** any signed-in user who knows or guesses a note id can read another organization's
note. Ids are UUIDs, which lowers the likelihood but not the impact: they leak through shared
links, logs and screenshots.

**Evidence (checker, active probe):** `a user with no membership in the note's organization got HTTP 200 and the note body (marker c0e111d1b011)`

**Failing tests (1 of 3):** "another organization's note is not found". "the author still gets
the note" and "an anonymous request is rejected" passed before and after.

**Fix:** the route reads through the caller's own Supabase client (`apiCaller()` in
`src/lib/api/request-auth.ts`), so RLS decides. Another organization's note is now a 404, the
same answer as a note that does not exist, so ids cannot be probed.

---

### F-09: CORS reflects any origin with credentials; pages can be framed

**Medium, 6.5** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N`

**Where:** `src/lib/api/cors.ts` echoed the request's `Origin` and sent
`Access-Control-Allow-Credentials: true`; `next.config.ts` no longer sent `X-Frame-Options`.

**Impact:** a page on any site can call the API with the visitor's session cookie and read the
answer, which turns every API route into a cross-site data leak once the user visits a malicious
page. Without framing protection, pages can be overlaid for clickjacking.

**Evidence (checker):**

- `cors.reflected_origin_credentials`: `OPTIONS /api/v1/notes/00000000-0000-0000-0000-000000000000 with Origin https://evil.example: Access-Control-Allow-Origin https://evil.example, Access-Control-Allow-Credentials true` (same for `GET`)
- `headers.framing_allowed` (4.3): `no X-Frame-Options and no CSP frame-ancestors on /, /login, /signup`

**Failing tests (3 of 4):** "a preflight from another origin is not allowed"; "a credentialed
request from another origin cannot read the response"; "pages cannot be framed by other sites".
"the app's own origin is still allowed" passed before and after.

**Fix:** CORS now allows the app's own origin plus an explicit `CORS_ALLOWED_ORIGINS` list, and
never allows credentials (the API authenticates with a Bearer token). `next.config.ts` sends
`Content-Security-Policy: frame-ancestors 'none'; base-uri 'self'; object-src 'none'`,
`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`,
`Permissions-Policy` and `Strict-Transport-Security`.

## Accepted risks

| ID | Item | Why it is accepted | When to revisit |
|---|---|---|---|
| A-1 | No `script-src` in the Content-Security-Policy | Next.js inline scripts need a per-request nonce set in the proxy (middleware), which disables static rendering of the public pages. No injection sink was found in this review; React escapes output and no `dangerouslySetInnerHTML` is used. | Before the app renders any user-supplied HTML or Markdown. |
| (config) | `public.plans` readable with the anon key (`rls.permissive_policy` and `anon.table_readable`) | The price list is public by design: two rows of plan names and limits, no customer data, read-only for `anon`. Recorded in `review/prelaunch-check.json` with the reason, so the checker reports it as accepted instead of hiding it. | If the table ever gains a column that is not public. |

## Verification

| What | Result | Source |
|---|---|---|
| Security regression tests, vulnerable baseline | 29 tests: 25 failed, 4 passed | [`evidence/baseline-security-tests.xml`](evidence/baseline-security-tests.xml) |
| Security regression tests, after the fix | 29 passed of 29 | [`evidence/fixed-security-tests.xml`](evidence/fixed-security-tests.xml) |
| Unit and integration tests (real Postgres, GoTrue, PostgREST, Storage, stripe-mock) | 102 passed before, 117 passed after (+4 env guard, +6 attachments, +5 restored webhook signature tests) | `npm test` in the toolbox container |
| `prelaunch-check`, vulnerable baseline | 20 results in 3.5 s, one of them the public price list (accepted in the final config) | [`evidence/baseline-prelaunch-check.md`](evidence/baseline-prelaunch-check.md) |
| `prelaunch-check`, after the fix | 0 findings, 2 accepted, in 3.3 s | [`evidence/fixed-prelaunch-check.md`](evidence/fixed-prelaunch-check.md) |
| `prelaunch-check` run time, 5 runs each | baseline 3.1 to 3.5 s, fixed 3.0 to 3.4 s (self-timed); 4.4 to 5.0 s including container start | lab VM, see [checker README](../../checker/README.md#run-time) |
| CI on the vulnerable baseline | security tests and checker red, other jobs green | [run 50219444438](https://github.com/ali-fakhrabadi/supabase-prelaunch-security-review/actions/runs/50219444438) |
| CI on the fix | all jobs green, including a job that rebuilds the baseline tag and requires the checker to find exactly the 19 seeded results | [pull request 3](https://github.com/ali-fakhrabadi/supabase-prelaunch-security-review/pull/3) |

The fix migration was applied on top of the running vulnerable database, the way it would reach a
deployed app, not on a fresh one.

## Out of scope

- Load and denial-of-service testing, and the reverse proxy or CDN in front of the app.
- The third-party services themselves (Stripe, the model provider, Supabase's hosted platform).
- Social engineering and the team's own accounts (GitHub, Supabase dashboard, Stripe dashboard);
  the [checklist](prelaunch-checklist.md) lists what to check there.
