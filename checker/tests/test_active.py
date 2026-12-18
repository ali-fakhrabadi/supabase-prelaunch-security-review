import base64
import json

from helpers import serve

from prelaunch_check import active


def test_cookie_name_matches_supabase_ssr():
    assert active.cookie_name("http://gateway:8000") == "sb-gateway-auth-token"
    assert active.cookie_name("https://abcdefgh.supabase.co") == "sb-abcdefgh-auth-token"


def decode(value: str) -> dict:
    raw = value.removeprefix("base64-")
    return json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))


def test_small_sessions_fit_one_cookie():
    cookie = active.session_cookie("sb-x-auth-token", {"access_token": "t"})
    name, _, value = cookie.partition("=")
    assert name == "sb-x-auth-token"
    assert decode(value) == {"access_token": "t"}


def test_large_sessions_are_chunked_like_supabase_ssr():
    session = {"access_token": "t" * 3000, "user": {"id": "u", "pad": "p" * 2000}}
    cookie = active.session_cookie("sb-x-auth-token", session)
    parts = [c.split("=", 1) for c in cookie.split("; ")]
    assert [p[0] for p in parts] == ["sb-x-auth-token.0", "sb-x-auth-token.1", "sb-x-auth-token.2"]
    assert all(len(p[1]) <= active.COOKIE_CHUNK for p in parts)
    assert decode("".join(p[1] for p in parts)) == session


def test_sign_up_needs_a_session_back():
    def gotrue(method, path, headers, body):
        email = json.loads(body)["email"]
        if headers.get("apikey") != "anon":
            return 401, {}, b"{}"
        return 200, {}, json.dumps({"access_token": "tok", "user": {"id": "u1", "email": email}}).encode()

    with serve(gotrue) as url:
        account = active.sign_up(url, "anon", "a")
    assert account.user_id == "u1" and account.access_token == "tok"
    assert account.email.startswith("prelaunch-check-a-") and account.email.endswith("@example.com")


def test_sign_up_with_email_confirmation_stops_the_active_probes():
    def gotrue(method, path, headers, body):
        return 200, {}, json.dumps({"id": "u1", "confirmation_sent_at": "now"}).encode()

    with serve(gotrue) as url:
        try:
            active.sign_up(url, "anon", "a")
        except active.ActiveSetupError as err:
            assert "confirmation" in str(err)
        else:
            raise AssertionError("expected ActiveSetupError")
