"""Every check the tool can report: title, default CVSS 3.1 vector and the fix."""

CHECKS: dict[str, dict[str, str]] = {
    # --- Database: policies, grants, functions -------------------------------------------------
    "rls.disabled": {
        "area": "database",
        "title": "Table exposed through the API without Row Level Security",
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
        "fix": "`alter table ... enable row level security`, revoke what anon does not need, then add "
        "per-command policies scoped to `auth.uid()` or organization membership.",
    },
    "rls.permissive_policy": {
        "area": "database",
        "title": "RLS policy that allows every row (`using (true)`)",
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "fix": "Replace `true` with a condition on `auth.uid()` or membership, and grant the table only to the roles that need it.",
    },
    "rpc.definer_without_auth": {
        "area": "database",
        "title": "SECURITY DEFINER function callable through the API without an authorization check",
        "vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "fix": "Check the caller inside the function (`auth.uid()`, membership and role), revoke EXECUTE "
        "from public and anon, set `search_path = ''`, or make it SECURITY INVOKER.",
    },
    "rpc.mutable_search_path": {
        "area": "database",
        "title": "SECURITY DEFINER function without a fixed search_path",
        "vector": "AV:N/AC:H/PR:H/UI:N/S:U/C:L/I:L/A:N",
        "fix": "Add `set search_path = ''` and schema-qualify every object in the body.",
    },
    "storage.public_bucket": {
        "area": "storage",
        "title": "Public storage bucket: every object is downloadable by URL without a session",
        "vector": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "fix": "Make the bucket private and serve files through signed URLs or an authorized route.",
    },
    "storage.anon_policy": {
        "area": "storage",
        "title": "storage.objects policy that applies to anonymous callers",
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "fix": "Scope storage policies `to authenticated` and to the caller's own folder or organization.",
    },
    # --- Live probes with the public anon key --------------------------------------------------
    "anon.table_readable": {
        "area": "anon-probe",
        "title": "Rows readable with the public anon key",
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "fix": "Revoke SELECT from anon and fix the table's RLS policies.",
    },
    "anon.storage_listable": {
        "area": "anon-probe",
        "title": "Storage objects listable with the public anon key",
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "fix": "Remove storage.objects policies that apply to anon.",
    },
    "anon.storage_public_download": {
        "area": "anon-probe",
        "title": "Storage object downloaded through its public URL without any key",
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "fix": "Make the bucket private; hand out short-lived signed URLs after an authorization check.",
    },
    "anon.rpc_executes": {
        "area": "anon-probe",
        "title": "Function body runs for the anon role",
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "fix": "`revoke execute on function ... from public, anon`; grant it to authenticated only if needed.",
    },
    # --- Secrets ------------------------------------------------------------------------------
    "secrets.service_role_in_bundle": {
        "area": "secrets",
        "title": "Supabase service-role key in the JavaScript sent to browsers",
        "vector": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "fix": "Remove the key from client code, rotate the JWT secret (it signs both keys) and move the "
        "privileged operation to a server route that checks the caller.",
    },
    "secrets.service_role_in_repo": {
        "area": "secrets",
        "title": "Supabase service-role key committed to the repository",
        "vector": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "fix": "Rotate the key, remove it from the code and the git history, load it from the environment.",
    },
    "secrets.public_env_secret": {
        "area": "secrets",
        "title": "Secret-looking variable with the NEXT_PUBLIC_ prefix (inlined into client bundles)",
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "fix": "Only non-secret values may use NEXT_PUBLIC_; read secrets in server code only.",
    },
    "secrets.hardcoded_key": {
        "area": "secrets",
        "title": "API key or signing secret committed to the repository",
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "fix": "Rotate the key and load it from the environment or a secret manager.",
    },
    # --- Stripe webhook -----------------------------------------------------------------------
    "webhook.unsigned_accepted": {
        "area": "webhook",
        "title": "Stripe webhook accepts events without a valid signature",
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        "fix": "Verify `Stripe-Signature` over the raw body with `stripe.webhooks.constructEvent()` and the endpoint secret; reject anything else with 400.",
    },
    "webhook.replay_accepted": {
        "area": "webhook",
        "title": "Stripe webhook accepts a signed event older than the replay tolerance",
        "vector": "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "fix": "Keep the timestamp tolerance (300 s) and record processed event ids.",
    },
    # --- App behaviour (active probes) --------------------------------------------------------
    "idor.cross_tenant_read": {
        "area": "app",
        "title": "Cross-tenant read (IDOR): a user reads another organization's record by id",
        "vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "fix": "Query as the caller (RLS) or check membership of the record's organization before "
        "returning it; never use the service role for user-facing reads.",
    },
    "ai.unmetered": {
        "area": "app",
        "title": "AI endpoint with no plan gate, quota or rate limit",
        "vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:H",
        "fix": "Reserve a credit before every model call (plan gate, monthly quota, per-minute limit) and release it when the call fails.",
    },
    "ai.no_rate_limit": {
        "area": "app",
        "title": "AI endpoint without a per-minute limit",
        "vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H",
        "fix": "Limit requests per user and minute in the same transaction that reserves the credit.",
    },
    "cors.reflected_origin_credentials": {
        "area": "headers",
        "title": "CORS echoes any Origin and allows credentials",
        "vector": "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "fix": "Allow an explicit list of origins; never combine a reflected or `*` origin with `Access-Control-Allow-Credentials: true`.",
    },
    "headers.framing_allowed": {
        "area": "headers",
        "title": "Pages can be framed by any site (clickjacking)",
        "vector": "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "fix": "Send `Content-Security-Policy: frame-ancestors 'none'` (and `X-Frame-Options: DENY`).",
    },
    "headers.no_nosniff": {
        "area": "headers",
        "title": "Responses without `X-Content-Type-Options: nosniff`",
        "vector": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "fix": "Send `X-Content-Type-Options: nosniff` on every response.",
    },
}
