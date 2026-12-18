import hashlib
import hmac
import json
import time

from helpers import serve

from prelaunch_check import anon, web, webhook

SECRET = "whsec_" + "test" * 6


def verify(header: str | None, body: bytes, secret: str = SECRET, tolerance: int = 300) -> bool:
    if not header:
        return False
    parts = dict(p.split("=", 1) for p in header.split(","))
    ts = int(parts["t"])
    expected = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts["v1"]) and abs(time.time() - ts) <= tolerance


def webhook_app(check_signature: bool):
    def app(method, path, headers, body):
        if check_signature and not verify(headers.get("stripe-signature"), body):
            return 400, {}, b'{"error":"invalid signature"}'
        return 200, {}, b'{"received":true}'

    return app


def test_signatures_follow_stripes_scheme():
    header = webhook.sign('{"a":1}', SECRET, 1_700_000_000)
    assert header.startswith("t=1700000000,v1=")
    assert verify(header, b'{"a":1}', tolerance=10**10)


def test_webhook_without_verification_is_reported():
    with serve(webhook_app(False)) as url:
        findings, notes = webhook.run(url, "/api/stripe/webhook", SECRET)
    assert {f.check for f in findings} == {"webhook.unsigned_accepted", "webhook.replay_accepted"}
    unsigned = next(f for f in findings if f.check == "webhook.unsigned_accepted")
    assert len(unsigned.evidence) == 2
    assert any("delivered twice" in n for n in notes)


def test_verifying_webhook_passes():
    with serve(webhook_app(True)) as url:
        findings, notes = webhook.run(url, "/api/stripe/webhook", SECRET)
    assert findings == []
    assert not any("rejected" in n for n in notes)


def test_webhook_without_secret_only_runs_the_unsigned_probes():
    with serve(webhook_app(True)) as url:
        findings, notes = webhook.run(url, "/api/stripe/webhook", None)
    assert findings == []
    assert "skipped" in notes[0]


def cors_app(reflect: bool):
    def app(method, path, headers, body):
        origin = headers.get("origin", "")
        h = {"x-content-type-options": "nosniff"}
        if reflect:
            h |= {"access-control-allow-origin": origin, "access-control-allow-credentials": "true"}
        elif origin == "http://localhost:3000":
            h |= {"access-control-allow-origin": origin}
        if not reflect:
            h["content-security-policy"] = "frame-ancestors 'none'"
        return (204 if method == "OPTIONS" else 200), h, b""

    return app


def test_reflected_origin_with_credentials_and_framing():
    with serve(cors_app(True)) as url:
        findings = web.check_cors(url, ["/api/v1/notes/x"]) + web.check_headers(url, ["/", "/login"])
    assert [f.check for f in findings] == ["cors.reflected_origin_credentials", "headers.framing_allowed"]
    assert len(findings[0].evidence) == 2


def test_allowlisted_cors_and_frame_ancestors_pass():
    with serve(cors_app(False)) as url:
        assert web.check_cors(url, ["/api/v1/notes/x"]) + web.check_headers(url, ["/"]) == []


def test_pure_header_rules():
    assert web.framing_protected({"x-frame-options": "deny"})
    assert web.framing_protected({"content-security-policy": "default-src 'self'; frame-ancestors 'self'"})
    assert not web.framing_protected({})
    assert not web.cors_reflects({"access-control-allow-origin": "*", "access-control-allow-credentials": "true"})


def supabase_app(open_table: bool, open_storage: bool):
    objects = {"": [{"name": "org-1", "id": None}], "org-1/": [{"name": "note-1", "id": None}], "org-1/note-1/": [{"name": "contract.pdf", "id": "o1"}]}

    def app(method, path, headers, body):
        if path.startswith("/rest/v1/profiles"):
            if not open_table:
                return 401, {}, json.dumps({"code": "42501", "message": "permission denied for table profiles"}).encode()
            return 206, {"content-range": "0-0/42"}, json.dumps([{"user_id": "u", "email": "a@b.c"}]).encode()
        if path.startswith("/rest/v1/plans"):
            return 200, {"content-range": "*/0"}, b"[]"
        if path == "/storage/v1/object/list/attachments":
            prefix = json.loads(body)["prefix"]
            return 200, {}, json.dumps(objects.get(prefix, []) if open_storage else []).encode()
        if path == "/storage/v1/object/public/attachments/org-1/note-1/contract.pdf":
            return 200, {"content-type": "application/pdf"}, b"%PDF-1.7"
        if path == "/rest/v1/rpc/set_member_role":
            if headers.get("apikey") and open_table:
                return 409, {}, json.dumps({"code": "23503", "message": "violates foreign key constraint"}).encode()
            return 401, {}, json.dumps({"code": "42501", "message": "permission denied for function set_member_role"}).encode()
        return 404, {}, b""

    return app


def test_anon_probe_reports_readable_rows_without_values():
    with serve(supabase_app(True, True)) as url:
        findings = anon.probe_tables(url, "anon-key", ["public.profiles", "public.plans"])
    [finding] = findings
    assert finding.target == "public.profiles"
    assert "HTTP 206, 42 rows visible; columns: email, user_id" in finding.evidence[0]
    assert "a@b.c" not in finding.evidence[0]


def test_anon_storage_walk_list_and_public_download():
    with serve(supabase_app(True, True)) as url:
        assert anon.walk_bucket(url, "anon-key", "attachments") == ["org-1/note-1/contract.pdf"]
        findings = anon.probe_storage(url, "anon-key", [{"id": "attachments", "public": True}])
    assert [f.check for f in findings] == ["anon.storage_listable", "anon.storage_public_download"]
    assert "listed 1 object in 1 folder" in findings[0].evidence[0]
    assert "8 bytes, application/pdf" in findings[1].evidence[0]


def test_closed_storage_reports_nothing():
    with serve(supabase_app(False, False)) as url:
        assert anon.probe_storage(url, "anon-key", [{"id": "attachments", "public": False}]) == []


def test_rpc_probe_tells_executed_from_denied():
    args = "p_org uuid, p_user uuid, p_role org_role"
    with serve(supabase_app(True, True)) as url:
        hit = anon.probe_rpc(url, "anon-key", "public", "set_member_role", args, {"org_role": "owner"})
    assert hit and "Postgres error 23503" in hit.evidence[0]
    with serve(supabase_app(False, False)) as url:
        assert anon.probe_rpc(url, "anon-key", "public", "set_member_role", args, {"org_role": "owner"}) is None


def test_rpc_probe_skips_functions_with_unknown_argument_types():
    assert anon.probe_rpc("http://unused", "k", "public", "f", "p_geom geometry", {}) is None


def test_dummy_values_and_argument_parsing():
    assert anon.parse_args("p_org uuid, p_name text") == [("p_org", "uuid"), ("p_name", "text")]
    assert anon.parse_args("") == []
    assert anon.dummy_value("public.org_role", {"org_role": "owner"}) == "owner"
    assert anon.dummy_value("timestamp with time zone", {}) == "1970-01-01T00:00:00Z"
