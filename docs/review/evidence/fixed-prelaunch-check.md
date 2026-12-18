# prelaunch-check report

**0 findings** (0 critical, 0 high, 0 medium, 0 low), 2 accepted, run time 3.3 s.

| Section | Status | Seconds | Detail |
|---|---|---|---|
| database | ran | 0.47 | 11 tables, 22 policies, 11 functions, 1 buckets |
| anon-probe | ran | 0.05 | 11 tables, 1 buckets, 0 functions called |
| active | ran | 1.22 | profile noteflow |
| secrets-repo | ran | 0.07 | 124 files |
| secrets-bundle | ran | 1.35 | 7 pages (signed in), 10 scripts |
| webhook | ran | 0.06 | POST /api/stripe/webhook |
| headers | ran | 0.04 | 1 API paths, 3 pages |

## Findings

| Severity | CVSS | Check | Target | Evidence |
|---|---|---|---|---|

## Accepted

| Check | Target | Reason |
|---|---|---|
| `rls.permissive_policy` | `public.plans` | The price list is public by design: two rows of plan names and limits, no customer data, and anon can only read it. |
| `anon.table_readable` | `public.plans` | Same table: the live probe confirms the intended public read of the price list. |

## Notes

- active: AI endpoint statuses for a Free-plan organization: [402, 402, 402, 402, 402, 402]
- active: created user 0de591f6-a5fd-4e71-abe6-8c5317904c3f, user 33026a7b-2c3d-44f7-927f-1fe60828d699, organization 240f1ef2-522e-465c-bbd9-c4b841226abb, note 40ad3dd5-fd29-4733-90f4-892a420de7bd (delete them after the review)
- webhook: same signed event delivered twice: HTTP 200 '{"received":true,"outcome":"ignored_event_type"}' then HTTP 200 '{"received":true,"outcome":"duplicate"}'
