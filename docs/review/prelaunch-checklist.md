# Pre-launch security checklist: Supabase + Next.js (and Lovable, Bolt, v0 exports)

A checklist to go through before real users and real money reach the app. Each item says how to
check it, so a founder or a developer can tick it off without a security background. Items marked
**[auto]** are checked by [`prelaunch-check`](../../checker/README.md); the rest need a person.

The finding ids (F-01 ...) point to the [review report](report.md), where each one is shown on a
real app with evidence and a fix.

## 1. Keys and secrets

- [ ] **[auto]** The service-role key is not in any JavaScript the browser downloads. Open the
  site, then search the files under DevTools > Sources for `service_role`, or run the checker's
  bundle scan. (F-01)
- [ ] **[auto]** No `NEXT_PUBLIC_`, `VITE_` or `EXPO_PUBLIC_` variable holds a secret. Only the
  Supabase URL and the anon (publishable) key may be public. (F-01)
- [ ] The build fails if a secret ends up in a public variable (a guard like
  `src/lib/public-env-guard.ts` in `next.config.ts`).
- [ ] **[auto]** No keys in the git history. Run a secret scanner (gitleaks) over the full
  history, not only the last commit.
- [ ] Any key that was ever public is rotated. For Supabase that means **rotating the JWT secret**
  (Settings > API), because one secret signs both the anon and the service-role key.
- [ ] Stripe uses live keys only in production, restricted keys where possible, and the webhook
  secret is the one shown for the production endpoint.

## 2. Database: Row Level Security and grants

- [ ] **[auto]** RLS is enabled on every table in every schema the API exposes (`public` and any
  schema listed under "Exposed schemas"). (F-05)
- [ ] **[auto]** No policy is `using (true)` or `with check (true)` unless the table is public on
  purpose (a price list, a blog), and that choice is written down. (F-04)
- [ ] **[auto]** `anon` holds only the grants it needs. New tables get `SELECT, INSERT, UPDATE,
  DELETE` for `anon` and `authenticated` by default in Supabase: revoke what is not needed and
  prefer column-level grants for writes.
- [ ] Every policy compares against `auth.uid()` or a membership helper, never against a value the
  client sends (an `org_id` in the request body, a `role` claim from `user_metadata`).
- [ ] Policies are written per command (`select`, `insert`, `update`, `delete`) and `update`
  policies have a `with check` that stops rows from moving to another user or tenant.
- [ ] Two test accounts in two organizations cannot see or change each other's rows. Automate it:
  one test per table is enough to catch a regression.

## 3. Database functions (RPC)

- [ ] **[auto]** Every `SECURITY DEFINER` function in an exposed schema checks the caller
  (`auth.uid()`, a role or membership helper) before doing anything. (F-03)
- [ ] **[auto]** Every `SECURITY DEFINER` function sets `search_path = ''` (or a fixed list) and
  uses schema-qualified names. (F-03)
- [ ] **[auto]** `EXECUTE` is revoked from `PUBLIC` and `anon` on functions that are not meant
  for anonymous callers. Postgres grants `EXECUTE` to `PUBLIC` on every new function.
- [ ] Helper functions used inside policies live in a schema the API does not expose (for
  example `private`).
- [ ] Trigger functions are not callable through the API.

## 4. Storage

- [ ] **[auto]** Buckets holding customer files are private. A public bucket serves every object
  to anyone with the URL, with no session. (F-07)
- [ ] **[auto]** No `storage.objects` policy lets `anon` list or read a private bucket. (F-07)
- [ ] Object paths start with the tenant id (`<org id>/...`) and policies check membership of
  that tenant.
- [ ] Downloads of user uploads are served as attachments (`Content-Disposition: attachment`,
  `X-Content-Type-Options: nosniff`), so an uploaded HTML or SVG file cannot run as a page of the
  app.
- [ ] Upload size and file type limits are set on the bucket or in the upload route.

## 5. API routes and server actions

- [ ] **[auto, signed-in probe]** Routes that take an id return 404 for records of another
  tenant. Look for the admin client (`createClient(url, SERVICE_ROLE_KEY)`) in request handlers:
  each use needs its own authorization check, or should be the user's client instead. (F-06)
- [ ] Server actions check the session and the user's role themselves; a hidden button is not an
  authorization check.
- [ ] Input is validated on the server (zod or similar), including ids and enum values.
- [ ] Error messages do not leak SQL, stack traces or other users' data.

## 6. Payments (Stripe)

- [ ] **[auto]** The webhook rejects unsigned events and events signed with another secret.
  (F-02)
- [ ] **[auto]** The webhook rejects old events (default tolerance 300 s). (F-02)
- [ ] The signature is checked over the raw request body, before parsing.
- [ ] Each event is applied once (store the event id) and in order (compare the event time or
  the subscription's `updated` value).
- [ ] The plan is taken from the stored customer id and a known price id, never from metadata the
  checkout page sent.

## 7. AI features and other paid APIs

- [ ] **[auto, signed-in probe]** Every route that calls a paid model checks the plan and
  enforces a quota and a rate limit, on the server, before the call. (F-08)
- [ ] Limits are enforced atomically (in the database, under a lock or with a counter), so
  parallel requests cannot overshoot.
- [ ] Maximum input and output tokens are capped.
- [ ] The provider account has a hard spending limit and a billing alert.
- [ ] User content is passed to the model as data, not as instructions, and model output is
  validated before it is stored or shown.

## 8. Browser security: CORS and headers

- [ ] **[auto]** CORS allows only known origins and never combines a reflected origin with
  `Access-Control-Allow-Credentials: true`. (F-09)
- [ ] **[auto]** Pages send `frame-ancestors 'none'` (or `X-Frame-Options: DENY`). (F-09)
- [ ] **[auto]** Responses send `X-Content-Type-Options: nosniff`.
- [ ] `Strict-Transport-Security`, `Referrer-Policy` and `Permissions-Policy` are set.
- [ ] A Content-Security-Policy with `script-src` is planned (Next.js needs nonces for this), at
  the latest before the app renders user-supplied HTML or Markdown.

## 9. Auth settings

- [ ] E-mail confirmation is on, and an SMTP provider is configured (the default Supabase mailer
  is rate-limited and not meant for production).
- [ ] Sign-up is limited (CAPTCHA or rate limit) if open sign-up is not needed on day one.
- [ ] Redirect URLs are an explicit allowlist, without wildcards on production domains.
- [ ] Password minimum length is at least 8, and leaked-password protection is on where
  available.
- [ ] MFA is available for admin users.

## 10. Accounts and operations

- [ ] MFA is on for the Supabase, Stripe, Vercel (or host), GitHub and domain registrar accounts.
- [ ] Only the people who need it have owner access to those accounts.
- [ ] Database backups (point-in-time recovery on paid Supabase plans) are on, and one restore
  has been tried.
- [ ] Logs from the app, the database and the auth service are kept and someone is alerted on
  errors.
- [ ] There is a way for outsiders to report a vulnerability (`SECURITY.md` or a
  `security.txt`).

## How to run the automated part

```bash
# Self-hosted stack from this repository:
docker compose --profile review run --rm checker scan \
  --config review/prelaunch-check.json --repo /work --active \
  --markdown review-output/prelaunch-check.md

# Any Supabase project you are allowed to test, without database access:
prelaunch-check scan --supabase-url https://<project>.supabase.co --anon-key <anon key> \
  --tables profiles notes --app-url https://staging.example.com --repo .
```

`--active` creates two throw-away accounts and calls the app's routes as them. Use it only on
systems you own or have written permission to test, and preferably on staging.
