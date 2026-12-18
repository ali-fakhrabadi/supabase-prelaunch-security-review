from helpers import make_jwt, serve

from prelaunch_check import secrets

SERVICE = make_jwt({"iss": "supabase", "role": "service_role"})
ANON = make_jwt({"iss": "supabase", "role": "anon"})


def test_finds_service_role_jwts_but_not_the_public_anon_key():
    hits = secrets.scan_text(f"const a = '{ANON}';\nconst b = \"{SERVICE}\";\n")
    assert hits == {"service_role": [(2, SERVICE)]}


def test_flags_secret_names_with_the_next_public_prefix():
    text = "createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!)"
    assert secrets.scan_text(text) == {"public_env": [(1, "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY")]}


def test_finds_provider_keys_and_ignores_short_placeholders():
    live = "sk_live_" + "a1B2c3D4e5F6g7H8i9J0"
    hook = "whsec_" + "0123456789abcdef0123456789abcdef"
    hits = secrets.scan_text(f"STRIPE={live}\nWH={hook}\nnew Stripe('sk_test_signing_only')\nSTRIPE_WEBHOOK_SECRET=\n")
    assert set(hits) == {"Stripe live secret key", "Stripe webhook secret"}


def test_fingerprints_never_contain_the_secret():
    fp = secrets.fingerprint(SERVICE)
    assert fp.startswith("sha256:") and len(fp) == 19
    assert SERVICE[:10] not in fp


def test_jwt_claims_tolerates_garbage():
    assert secrets.jwt_claims("not.a.jwt") is None
    assert secrets.jwt_claims(SERVICE)["role"] == "service_role"


def test_repo_scan_reports_files_lines_and_respects_excludes(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "client.ts").write_text(
        f"// upload\nconst key = '{SERVICE}'\nprocess.env.NEXT_PUBLIC_STRIPE_SECRET ?? process.env.NEXT_PUBLIC_STRIPE_SECRET\n"
    )
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "report.md").write_text("NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY was the problem\n")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\0\0" + SERVICE.encode())
    findings, files = secrets.scan_repo(tmp_path, ["docs/"])
    assert files == 2
    assert sorted((f.check, f.target) for f in findings) == [
        ("secrets.public_env_secret", "NEXT_PUBLIC_STRIPE_SECRET"),
        ("secrets.service_role_in_repo", "src/client.ts"),
    ]
    public = next(f for f in findings if f.check == "secrets.public_env_secret")
    assert public.evidence == ["used in src/client.ts:3"]
    service = next(f for f in findings if f.check == "secrets.service_role_in_repo")
    assert service.evidence[0].startswith("src/client.ts:2: JWT with role=service_role (sha256:")
    assert SERVICE not in " ".join(service.evidence)


def test_script_urls_handles_escaped_json_in_flight_data():
    html = '<script src="/_next/static/chunks/a1.js" async></script><script>self.__next_f.push([1,"\\/_next\\/static\\/chunks\\/b2.js"])</script>'
    assert secrets.script_urls(html) == {"/_next/static/chunks/a1.js", "/_next/static/chunks/b2.js"}


def test_bundle_scan_follows_page_scripts_and_uses_the_session_cookie():
    seen_cookies = []

    def app(method, path, headers, body):
        if path == "/notes":
            seen_cookies.append(headers.get("cookie"))
            return 200, {"content-type": "text/html"}, b'<script src="/_next/static/chunks/page.js"></script>'
        if path == "/":
            return 200, {"content-type": "text/html"}, b'<script src="/_next/static/chunks/main.js"></script>'
        if path == "/_next/static/chunks/page.js":
            return 200, {}, f'createClient(u,"{SERVICE}")'.encode()
        if path == "/_next/static/chunks/main.js":
            return 200, {}, f'createClient(u,"{ANON}")'.encode()
        return 404, {}, b""

    with serve(app) as url:
        findings, scripts = secrets.scan_bundle(url, ["/", "/notes"], cookie="sb-x-auth-token=abc")
    assert scripts == 2
    assert seen_cookies == ["sb-x-auth-token=abc"]
    [finding] = findings
    assert finding.check == "secrets.service_role_in_bundle"
    assert "/_next/static/chunks/page.js" in finding.evidence[0]
