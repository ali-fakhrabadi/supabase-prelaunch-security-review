# prelaunch-check report

**20 findings** (2 critical, 11 high, 5 medium, 2 low), 1 accepted, run time 3.5 s.

| Section | Status | Seconds | Detail |
|---|---|---|---|
| database | ran | 0.50 | 11 tables, 19 policies, 11 functions, 1 buckets |
| anon-probe | ran | 0.35 | 11 tables, 1 buckets, 1 functions called |
| active | ran | 1.11 | profile noteflow |
| secrets-repo | ran | 0.06 | 119 files |
| secrets-bundle | ran | 1.37 | 7 pages (signed in), 10 scripts |
| webhook | ran | 0.08 | POST /api/stripe/webhook |
| headers | ran | 0.04 | 1 API paths, 3 pages |

## Findings

| Severity | CVSS | Check | Target | Evidence |
|---|---|---|---|---|
| critical | 10.0 `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` | `secrets.service_role_in_bundle`<br>Supabase service-role key in the JavaScript sent to browsers | `client JavaScript` | /_next/static/chunks/2_d_h52pm7r68.js: JWT with role=service_role (sha256:cc25e8d6d424), served without authentication |
| critical | 9.4 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L` | `rls.disabled`<br>Table exposed through the API without Row Level Security | `public.support_tickets` | relrowsecurity = false; table privileges anon: SELECT/INSERT/UPDATE/DELETE, authenticated: SELECT/INSERT/UPDATE/DELETE |
| high | 8.8 `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | `rpc.definer_without_auth`<br>SECURITY DEFINER function callable through the API without an authorization check | `public.set_member_role(p_org uuid, p_user uuid, p_role org_role)` | SECURITY DEFINER, EXECUTE held by anon and authenticated; the body never calls auth.uid(), auth.jwt() or an authorization helper |
| high | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | `anon.storage_listable`<br>Storage objects listable with the public anon key | `bucket attachments` | POST /storage/v1/object/list/attachments with the anon key listed 1 object in 1 folder |
| high | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | `anon.storage_public_download`<br>Storage object downloaded through its public URL without any key | `bucket attachments` | GET /storage/v1/object/public/attachments/<listed path> without any key: HTTP 200, 17 bytes, text/plain (content not recorded) |
| high | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | `anon.table_readable`<br>Rows readable with the public anon key | `public.plans` | GET /rest/v1/plans with the anon key: HTTP 206, 2 rows visible; columns: ai_requests_per_minute, ai_requests_per_user_month, id, name, sort_order (values not recorded) |
| high | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | `anon.table_readable`<br>Rows readable with the public anon key | `public.profiles` | GET /rest/v1/profiles with the anon key: HTTP 206, 30 rows visible; columns: avatar_url, email, full_name, updated_at, user_id (values not recorded) |
| high | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | `anon.table_readable`<br>Rows readable with the public anon key | `public.support_tickets` | GET /rest/v1/support_tickets with the anon key: HTTP 206, 2 rows visible; columns: created_at, email, id, message, status, subject, user_id (values not recorded) |
| high | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | `rls.permissive_policy`<br>RLS policy that allows every row (`using (true)`) | `public.profiles` | policy "Public profiles are viewable by everyone." for SELECT to public: using (true); reachable by anon, authenticated |
| high | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | `secrets.public_env_secret`<br>Secret-looking variable with the NEXT_PUBLIC_ prefix (inlined into client bundles) | `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` | used in Dockerfile:16, Dockerfile:19, compose.yaml:188, src/lib/supabase/browser.ts:11 |
| high | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | `storage.anon_policy`<br>storage.objects policy that applies to anonymous callers | `storage.objects: Attachments are listable` | for SELECT to public: ((bucket_id = 'attachments'::text)); no condition on the caller |
| high | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N` | `webhook.unsigned_accepted`<br>Stripe webhook accepts events without a valid signature | `POST /api/stripe/webhook` | no Stripe-Signature header: HTTP 200 '{"received":true,"outcome":"ignored_event_type"}'<br>signature made with a random secret: HTTP 200 '{"received":true,"outcome":"ignored_event_type"}' |
| high | 7.1 `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:H` | `ai.unmetered`<br>AI endpoint with no plan gate, quota or rate limit | `POST /api/v1/notes/{id}/summarize` | 6 back-to-back calls from a Free-plan organization: statuses [200, 200, 200, 200, 200, 200] (6 model calls billed) |
| medium | 6.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` | `anon.rpc_executes`<br>Function body runs for the anon role | `public.set_member_role(p_org uuid, p_user uuid, p_role org_role)` | POST /rest/v1/rpc/set_member_role as anon with nil-UUID dummy arguments: HTTP 409, Postgres error 23503 (the body ran; nothing matched the dummy ids) |
| medium | 6.5 `AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N` | `cors.reflected_origin_credentials`<br>CORS echoes any Origin and allows credentials | `API routes` | OPTIONS /api/v1/notes/00000000-0000-0000-0000-000000000000 with Origin https://evil.example: Access-Control-Allow-Origin https://evil.example, Access-Control-Allow-Credentials true<br>GET /api/v1/notes/00000000-0000-0000-0000-000000000000 with Origin https://evil.example: Access-Control-Allow-Origin https://evil.example, Access-Control-Allow-Credentials true |
| medium | 6.5 `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | `idor.cross_tenant_read`<br>Cross-tenant read (IDOR): a user reads another organization's record by id | `GET /api/v1/notes/{id}` | a user with no membership in the note's organization got HTTP 200 and the note body (marker c0e111d1b011) |
| medium | 5.9 `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N` | `storage.public_bucket`<br>Public storage bucket: every object is downloadable by URL without a session | `bucket attachments` | storage.buckets.public = true |
| medium | 4.3 `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` | `headers.framing_allowed`<br>Pages can be framed by any site (clickjacking) | `pages` | no X-Frame-Options and no CSP frame-ancestors on /, /login, /signup |
| low | 3.7 `AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N` | `webhook.replay_accepted`<br>Stripe webhook accepts a signed event older than the replay tolerance | `POST /api/stripe/webhook` | correctly signed event with a timestamp 600 s old: HTTP 200 '{"received":true,"outcome":"ignored_event_type"}' |
| low | 3.3 `AV:N/AC:H/PR:H/UI:N/S:U/C:L/I:L/A:N` | `rpc.mutable_search_path`<br>SECURITY DEFINER function without a fixed search_path | `public.set_member_role(p_org uuid, p_user uuid, p_role org_role)` | proconfig has no search_path setting |

## Accepted

| Check | Target | Reason |
|---|---|---|
| `rls.permissive_policy` | `public.plans` | The price list is public by design: two rows of plan names and limits, no customer data, and anon can only read it. |

## Notes

- active: AI endpoint statuses for a Free-plan organization: [200, 200, 200, 200, 200, 200]
- active: created user 7625ce39-b507-4de6-b93c-095e2e48f1cd, user f2224fc9-213b-4e79-be87-5fedf3931e16, organization e13b8f94-eeaa-43b8-a53f-818e2e1410f1, note 18cf7b48-076b-4668-a676-6efcea68c75f (delete them after the review)
- webhook: same signed event delivered twice: HTTP 200 '{"received":true,"outcome":"ignored_event_type"}' then HTTP 200 '{"received":true,"outcome":"duplicate"}'
