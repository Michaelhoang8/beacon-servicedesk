"""Single sign-on for Beacon itself: OpenID Connect against the company's identity provider.

The lab uses Keycloak, federated to the same Active Directory (deploy/keycloak), but nothing
here is Keycloak-specific: any OIDC provider works with these settings.

    OIDC_ISSUER          issuer the browser sees, e.g. http://localhost:8080/realms/prairieridge
    OIDC_DISCOVERY_URL   where Beacon itself reads the provider's configuration, if different
                         (inside Docker: http://keycloak:8080/realms/prairieridge/.well-known/...)
    OIDC_CLIENT_ID / OIDC_CLIENT_SECRET, BEACON_BASE_URL, BEACON_SESSION_SECRET

Sign-in is the authorization code flow with PKCE (S256), a `state` to stop login CSRF and a
`nonce` bound to the ID token. The ID token's signature (provider's JWKS), issuer, audience,
expiry and nonce are all checked. The session is a signed, HttpOnly, SameSite=Lax cookie that
expires after eight hours; it holds only who you are and what you may do.

Roles come from AD groups in the token's `groups` claim: members of GG-IT are service desk
agents and may use the console; everyone may use the portal. MFA is the identity provider's
job (members of MFA-Enforced must pass TOTP there); Beacon also records whether the sign-in
used a second factor when the provider reports it.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlencode

import httpx
import jwt
from itsdangerous import BadSignature, URLSafeTimedSerializer

SESSION_COOKIE = "beacon_session"
FLOW_COOKIE = "beacon_oidc_flow"
SESSION_SECONDS = 8 * 3600
AGENT_GROUP = "GG-IT"


@dataclass
class Principal:
    sam: str
    name: str
    groups: list[str]
    mfa: bool | None
    exp: float

    @property
    def agent(self) -> bool:
        return AGENT_GROUP in self.groups

    def to_dict(self) -> dict:
        return {"sam": self.sam, "name": self.name, "groups": self.groups, "agent": self.agent, "mfa": self.mfa, "expires": self.exp}


class SSOError(Exception):
    pass


class SSO:
    def __init__(
        self,
        issuer: str,
        client_id: str,
        client_secret: str,
        base_url: str,
        secret: str,
        discovery_url: str | None = None,
        http: httpx.Client | None = None,
    ):
        if len(secret) < 32:
            raise SSOError("BEACON_SESSION_SECRET must be at least 32 characters")
        self.issuer = issuer.rstrip("/")
        self.client_id, self.client_secret = client_id, client_secret
        self.base_url = base_url.rstrip("/")
        self.discovery_url = discovery_url or f"{self.issuer}/.well-known/openid-configuration"
        self.http = http or httpx.Client(timeout=10)
        self.signer = URLSafeTimedSerializer(secret, salt="beacon-sso")
        self.secure_cookies = self.base_url.startswith("https://")
        self._config: dict | None = None
        self._jwks: jwt.PyJWKSet | None = None
        self._jwks_at = 0.0

    @classmethod
    def from_env(cls) -> SSO | None:
        e = os.environ.get
        if not e("OIDC_ISSUER"):
            return None
        return cls(
            e("OIDC_ISSUER"),
            e("OIDC_CLIENT_ID", "beacon"),
            e("OIDC_CLIENT_SECRET", ""),
            e("BEACON_BASE_URL", "http://localhost:8000"),
            e("BEACON_SESSION_SECRET", ""),
            e("OIDC_DISCOVERY_URL"),
        )

    # ---------------------------------------------------------------- provider
    @property
    def config(self) -> dict:
        if self._config is None:
            r = self.http.get(self.discovery_url)
            r.raise_for_status()
            self._config = r.json()
        return self._config

    def _keys(self, refresh: bool = False) -> jwt.PyJWKSet:
        if self._jwks is None or refresh or time.time() - self._jwks_at > 3600:
            r = self.http.get(self.config["jwks_uri"])
            r.raise_for_status()
            self._jwks, self._jwks_at = jwt.PyJWKSet.from_dict(r.json()), time.time()
        return self._jwks

    @property
    def redirect_uri(self) -> str:
        return f"{self.base_url}/auth/callback"

    # -------------------------------------------------------------------- flow
    def start(self, next_path: str = "/") -> tuple[str, str]:
        """Authorization URL plus the signed cookie that remembers state, nonce and the PKCE verifier."""
        state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        if not next_path.startswith("/") or next_path.startswith("//"):
            next_path = "/"  # only ever send people back into Beacon
        q = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        cookie = self.signer.dumps({"state": state, "nonce": nonce, "verifier": verifier, "next": next_path})
        return f"{self.config['authorization_endpoint']}?{urlencode(q)}", cookie

    def finish(self, code: str, state: str, flow_cookie: str | None) -> tuple[Principal, str, str]:
        """Exchange the code; returns the signed-in person, their session cookie and where to go next."""
        if not flow_cookie:
            raise SSOError("sign-in expired or started in another browser; try again")
        try:
            flow = self.signer.loads(flow_cookie, max_age=600)
        except BadSignature as e:
            raise SSOError("sign-in expired or was tampered with; try again") from e
        if not secrets.compare_digest(flow["state"], state):
            raise SSOError("state mismatch: this sign-in response wasn't for this browser")
        r = self.http.post(
            self.config["token_endpoint"],
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.redirect_uri,
                "code_verifier": flow["verifier"],
                "client_id": self.client_id,
                "client_secret": self.client_secret,
            },
        )
        if r.status_code != 200:
            raise SSOError(f"the identity provider refused the sign-in ({r.status_code})")
        tokens = r.json()
        claims = self.verify(tokens["id_token"], flow["nonce"])
        p = self.principal(claims)
        return p, self.session_cookie(p), flow["next"]

    def verify(self, id_token: str, nonce: str) -> dict:
        header = jwt.get_unverified_header(id_token)
        if header.get("alg") not in ("RS256", "PS256", "ES256"):
            raise SSOError(f"unexpected token algorithm {header.get('alg')}")
        try:
            key = self._keys()[header["kid"]]
        except KeyError:
            key = self._keys(refresh=True)[header["kid"]]  # the provider rotated its keys
        try:
            claims = jwt.decode(
                id_token,
                key=key.key,
                algorithms=[header["alg"]],
                audience=self.client_id,
                issuer=self.issuer,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
                leeway=30,
            )
        except jwt.PyJWTError as e:
            raise SSOError(f"ID token rejected: {e}") from e
        if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise SSOError("ID token nonce mismatch")
        return claims

    @staticmethod
    def principal(claims: dict) -> Principal:
        sam = (claims.get("preferred_username") or "").lower()
        if not sam:
            raise SSOError("the identity provider didn't say who you are (no preferred_username)")
        groups = sorted({g.rsplit("/", 1)[-1] for g in claims.get("groups", [])})
        amr = claims.get("amr")
        mfa = None if amr is None else any(m in ("otp", "mfa", "hwk", "swk") for m in amr)
        return Principal(sam=sam, name=claims.get("name") or sam, groups=groups, mfa=mfa, exp=time.time() + SESSION_SECONDS)

    # ----------------------------------------------------------------- session
    def session_cookie(self, p: Principal) -> str:
        return self.signer.dumps(p.to_dict())

    def read(self, cookie: str | None) -> Principal | None:
        if not cookie:
            return None
        try:
            d = self.signer.loads(cookie, max_age=SESSION_SECONDS)
        except BadSignature:
            return None
        if d.get("expires", 0) < time.time():
            return None
        return Principal(d["sam"], d["name"], d["groups"], d.get("mfa"), d["expires"])

    def logout_url(self) -> str:
        """Also end the identity provider's session, or the next sign-in would happen silently."""
        end = self.config.get("end_session_endpoint")
        if not end:
            return "/signed-out"
        return f"{end}?{urlencode({'post_logout_redirect_uri': f'{self.base_url}/signed-out', 'client_id': self.client_id})}"
