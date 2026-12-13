"""OIDC sign-in against a stand-in identity provider: the checks that keep a forged or replayed sign-in out."""

import base64
import hashlib
import time
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from httpx import Client, MockTransport, Response

from beacon.app import create_app
from beacon.directory import DirectoryError
from beacon.sso import SSO

ISSUER = "https://idp.example/realms/prairieridge"
SECRET = "s" * 40


class FakeIdP:
    """Discovery, JWKS and a token endpoint that hands out ID tokens for whatever `next` says."""

    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.next = {}
        self.seen = {}

    def jwk(self):
        d = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        return {**d, "kid": "k1", "use": "sig", "alg": "RS256"}

    def token(self, nonce, **over):
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": "beacon",
            "sub": "u-1",
            "iat": now,
            "exp": now + 300,
            "nonce": nonce,
            "preferred_username": "kandersen",
            "name": "Kai Andersen",
            "groups": ["/GG-Field-Operations", "/MFA-Enforced"],
        }
        claims.update(over.pop("claims", {}))
        key = over.pop("key", self.key)
        return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})

    def handler(self, request):
        if request.url.path.endswith("/.well-known/openid-configuration"):
            return Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/auth",
                    "token_endpoint": f"{ISSUER}/token",
                    "jwks_uri": f"{ISSUER}/certs",
                    "end_session_endpoint": f"{ISSUER}/logout",
                },
            )
        if request.url.path.endswith("/certs"):
            return Response(200, json={"keys": [self.jwk()]})
        if request.url.path.endswith("/token"):
            form = parse_qs(request.content.decode())
            self.seen = {k: v[0] for k, v in form.items()}
            return Response(200, json={"id_token": self.token(**self.next), "access_token": "x", "token_type": "Bearer"})
        return Response(404)


class NoDirectory:
    """These tests are about sign-in, not AD: every lookup simply finds nobody."""

    def get_user(self, sam):
        raise DirectoryError(f"no such user {sam}")

    def ping(self):
        return False


@pytest.fixture
def idp():
    return FakeIdP()


@pytest.fixture
def client(idp, database_url, monkeypatch):
    monkeypatch.setenv("BEACON_API_KEY", "automation-key")
    sso = SSO(ISSUER, "beacon", "client-secret", "http://testserver", SECRET, http=Client(transport=MockTransport(idp.handler)))
    app = create_app(directory=NoDirectory(), database_url=database_url, step_delay=0, start_engine=False, sso=sso)
    return TestClient(app, follow_redirects=False)


def sign_in(client, idp, **token):
    r = client.get("/auth/login", params={"next": "/"})
    q = parse_qs(urlparse(r.headers["location"]).query)
    idp.next = {"nonce": token.pop("nonce", q["nonce"][0]), **token}
    return q, client.get("/auth/callback", params={"code": "abc", "state": token.pop("state", q["state"][0])})


def test_everything_needs_a_sign_in_except_automation_with_the_key(client):
    assert client.get("/").headers["location"].startswith("/auth/login")
    assert client.get("/portal").status_code == 303
    assert client.get("/api/tickets").status_code == 401
    assert client.get("/api/tickets", headers={"x-api-key": "automation-key"}).status_code == 200
    assert client.get("/healthz").status_code == 200


def test_login_uses_pkce_state_and_nonce(client, idp):
    q, r = sign_in(client, idp)
    assert q["code_challenge_method"] == ["S256"] and q["response_type"] == ["code"]
    verifier = idp.seen["code_verifier"]
    expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    assert q["code_challenge"] == [expected]
    assert r.status_code == 303 and r.headers["location"] == "/portal"  # not IT staff: the portal, not the console
    cookie = r.headers["set-cookie"]
    assert "beacon_session=" in cookie and "HttpOnly" in cookie and "SameSite=lax" in cookie
    me = client.get("/api/me").json()["user"]
    assert me["sam"] == "kandersen" and me["groups"] == ["GG-Field-Operations", "MFA-Enforced"] and not me["agent"]
    assert client.get("/").headers["location"] == "/portal"


def test_it_staff_get_the_console(client, idp):
    _, r = sign_in(client, idp, claims={"preferred_username": "nhaddad", "groups": ["/GG-IT"]})
    assert r.headers["location"] == "/"
    assert client.get("/").status_code == 200


@pytest.mark.parametrize(
    "bad, why",
    [
        ({"state": "not-the-one-we-sent"}, "state"),
        ({"nonce": "replayed-nonce"}, "nonce"),
        ({"key": "other"}, "signature"),
        ({"claims": {"aud": "some-other-app"}}, "audience"),
        ({"claims": {"iss": "https://evil.example"}}, "issuer"),
        ({"claims": {"exp": int(time.time()) - 600}}, "expired"),
    ],
)
def test_forged_or_replayed_sign_ins_are_refused(client, idp, bad, why):
    if bad.get("key") == "other":
        bad = {"key": idp.other}
    _, r = sign_in(client, idp, **bad)
    assert r.status_code == 400, why
    assert "beacon_session" not in r.headers.get("set-cookie", "")
    assert client.get("/api/me").json()["user"] is None


def test_a_callback_without_the_flow_cookie_is_refused(client, idp):
    r = client.get("/auth/login")
    q = parse_qs(urlparse(r.headers["location"]).query)
    idp.next = {"nonce": q["nonce"][0]}
    fresh = TestClient(client.app, follow_redirects=False)  # another browser
    assert fresh.get("/auth/callback", params={"code": "abc", "state": q["state"][0]}).status_code == 400


def test_open_redirects_are_not_possible(client, idp):
    r = client.get("/auth/login", params={"next": "//evil.example/x"})
    q = parse_qs(urlparse(r.headers["location"]).query)
    idp.next = {"nonce": q["nonce"][0], "claims": {"preferred_username": "nhaddad", "groups": ["/GG-IT"]}}
    r = client.get("/auth/callback", params={"code": "abc", "state": q["state"][0]})
    assert r.headers["location"] == "/"


def test_people_act_only_as_themselves(client, idp):
    sign_in(client, idp)
    ok = client.post("/api/tickets", json={"title": "Printer jammed on 3rd floor", "requester": "kandersen"})
    assert ok.status_code == 201
    assert client.post("/api/tickets", json={"title": "Printer jammed", "requester": "dpatel"}).status_code == 403
    assert client.post("/api/approvals/1", json={"approver": "dpatel", "approve": True}).status_code == 403
    assert client.post(f"/api/tickets/{ok.json()['number']}/comments", json={"actor": "jnakamura", "text": "hi"}).status_code == 403
    assert client.post("/api/directory/users/dpatel/unlock").status_code == 403
    assert client.post("/api/reviews", json={"name": "Q4 review", "created_by": "kandersen"}).status_code == 403


def test_agents_can_log_a_call_for_someone_but_not_approve_for_them(client, idp):
    sign_in(client, idp, claims={"preferred_username": "nhaddad", "groups": ["/GG-IT"]})
    assert client.post("/api/tickets", json={"title": "Caller can't print", "requester": "dpatel", "channel": "phone"}).status_code == 201
    assert client.post("/api/approvals/1", json={"approver": "dpatel", "approve": True}).status_code == 403


def test_sign_out_clears_the_session_and_the_identity_provider_session(client, idp):
    sign_in(client, idp)
    r = client.get("/auth/logout")
    assert r.headers["location"].startswith(f"{ISSUER}/logout?post_logout_redirect_uri=")
    assert client.get("/api/me").json()["user"] is None


def test_a_short_session_secret_is_refused():
    with pytest.raises(Exception, match="32"):
        SSO(ISSUER, "beacon", "x", "http://testserver", "short")
