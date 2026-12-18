from prelaunch_check import db
from prelaunch_check.db import Catalog


def table(name, rls=True, schema="public", **privs):
    row = {"schema": schema, "name": name, "rls": rls}
    for role in ("anon", "authenticated"):
        for p in ("select", "insert", "update", "delete"):
            row[f"{role}_{p}"] = privs.get(f"{role}_{p}", False)
    return row


def policy(table_name, cmd="SELECT", roles=("public",), qual="true", with_check=None, schema="public", name="p"):
    return {
        "schema": schema,
        "table": table_name,
        "name": name,
        "permissive": "PERMISSIVE",
        "roles": list(roles),
        "cmd": cmd,
        "qual": qual,
        "with_check": with_check,
    }


def function(name, body, definer=True, anon=True, auth=True, result="void", config=None, args=""):
    return {
        "schema": "public",
        "name": name,
        "args": args,
        "result": result,
        "definer": definer,
        "config": config or [],
        "body": body,
        "anon_exec": anon,
        "auth_exec": auth,
    }


def catalog(tables=(), policies=(), functions=(), buckets=None):
    return Catalog(list(tables), list(policies), list(functions), buckets)


def test_table_without_rls_and_anon_grants_is_critical():
    cat = catalog([table("support_tickets", rls=False, anon_select=True, anon_insert=True, anon_delete=True, authenticated_select=True)])
    [finding] = db.check_rls_disabled(cat)
    assert finding.target == "public.support_tickets"
    assert finding.severity == "critical"
    assert "anon: SELECT/INSERT/DELETE" in finding.evidence[0]


def test_table_without_rls_but_without_api_grants_is_not_reported():
    assert db.check_rls_disabled(catalog([table("internal", rls=False)])) == []


def test_table_without_rls_reachable_only_by_users_needs_a_login():
    [finding] = db.check_rls_disabled(catalog([table("t", rls=False, authenticated_select=True)]))
    assert "PR:L" in finding.cvss_vector


def test_using_true_policy_reachable_by_anon():
    cat = catalog([table("profiles", anon_select=True, authenticated_select=True)], [policy("profiles", name="Public profiles")])
    [finding] = db.check_permissive_policies(cat, ["public"])
    assert finding.check == "rls.permissive_policy"
    assert finding.cvss_vector == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    assert "reachable by anon, authenticated" in finding.evidence[0]


def test_using_true_policy_without_a_grant_is_unreachable():
    cat = catalog([table("profiles")], [policy("profiles")])
    assert db.check_permissive_policies(cat, ["public"]) == []


def test_insert_policy_with_check_true_counts_as_write():
    cat = catalog([table("t", authenticated_insert=True)], [policy("t", cmd="INSERT", roles=("authenticated",), qual=None, with_check="true")])
    [finding] = db.check_permissive_policies(cat, ["public"])
    assert finding.cvss_vector == "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N"


def test_scoped_policies_are_not_reported():
    cat = catalog(
        [table("notes", authenticated_select=True)], [policy("notes", roles=("authenticated",), qual="( SELECT private.is_member(notes.org_id) AS is_member)")]
    )
    assert db.check_permissive_policies(cat, ["public"]) == []


def test_definer_function_without_auth_check():
    fn = function("set_member_role", "insert into public.memberships ...", args="p_org uuid, p_user uuid, p_role org_role")
    findings = db.check_definer_functions(catalog(functions=[fn]), [])
    assert {f.check for f in findings} == {"rpc.definer_without_auth", "rpc.mutable_search_path"}
    assert findings[0].target == "public.set_member_role(p_org uuid, p_user uuid, p_role org_role)"


def test_definer_function_with_auth_uid_or_a_helper_passes():
    fns = [
        function("a", "if auth.uid() is null then raise", config=["search_path="]),
        function("b", "where private.is_member(p_org)", config=["search_path="]),
        function("c", "select (select auth.jwt()) ->> 'role'", config=["search_path="]),
    ]
    assert db.check_definer_functions(catalog(functions=fns), ["private.is_member"]) == []


def test_trigger_functions_and_service_only_functions_are_skipped():
    fns = [
        function("handle_new_user", "insert into public.profiles", result="trigger"),
        function("apply_subscription_event", "insert into public.stripe_events", anon=False, auth=False),
        function("invoker", "select 1", definer=False),
    ]
    assert db.check_definer_functions(catalog(functions=fns), []) == []


def test_public_bucket_and_anon_storage_policy():
    cat = catalog(
        policies=[
            policy("objects", schema="storage", name="Attachments are listable", qual="(bucket_id = 'attachments'::text)"),
            policy("objects", schema="storage", name="own folder", roles=("authenticated",), qual="(owner = auth.uid())"),
            policy("objects", schema="storage", name="anon but scoped", qual="(auth.uid() IS NOT NULL)"),
        ],
        buckets=[{"id": "attachments", "name": "attachments", "public": True}, {"id": "private", "name": "private", "public": False}],
    )
    findings = db.check_storage(cat)
    assert [(f.check, f.target) for f in findings] == [
        ("storage.public_bucket", "bucket attachments"),
        ("storage.anon_policy", "storage.objects: Attachments are listable"),
    ]


def test_policies_in_schemas_the_api_does_not_expose_are_ignored():
    cat = catalog([table("hidden", schema="private", anon_select=True)], [policy("hidden", schema="private")])
    assert db.check_permissive_policies(cat, ["public"]) == []
