"""Sign in to Beacon through Keycloak and AD in a real browser, enrolling TOTP on the way.

Run against `docker compose up`. Saves screenshots to e2e-shots/.
    python scripts/e2e_sso.py
"""

import os
import re
import sys

import httpx
import pyotp
from playwright.sync_api import expect, sync_playwright

BASE = "http://localhost:8000"
PASSWORD = "Welcome-to-PR-2026!"  # the lab seed's staff password
OUT = "e2e-shots"


def sign_in(page, user: str, shots: bool = False) -> None:
    page.goto(BASE + "/")
    expect(page).to_have_url(re.compile(r"localhost:8080/realms/prairieridge/"))
    if shots:
        page.screenshot(path=f"{OUT}/sso-login.png")
    page.fill("#username", user)
    page.fill("#password", PASSWORD)
    page.click("#kc-login")
    # members of MFA-Enforced must set up an authenticator app on first sign-in
    expect(page.locator("#kc-page-title")).to_contain_text(re.compile("Mobile Authenticator|authenticator", re.I))
    if shots:
        page.screenshot(path=f"{OUT}/sso-totp.png")
    page.click("text=Unable to scan?")
    secret = page.locator("#kc-totp-secret-key").inner_text().replace(" ", "")
    page.fill("#totp", pyotp.TOTP(secret).now())
    page.click("input[type=submit], button[type=submit]")


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    with sync_playwright() as p:
        try:
            return run(p)
        except Exception:
            for ctx in getattr(p, "_contexts", []):
                for pg in ctx.pages:
                    print("FAILED AT", pg.url, "\n", pg.locator("body").inner_text()[:1500])
                    pg.screenshot(path=f"{OUT}/failure.png")
            debug_keycloak()
            raise


def debug_keycloak() -> None:
    """What Keycloak knows about the test user (lab admin credentials)."""
    kc = "http://localhost:8080"
    tok = httpx.post(
        f"{kc}/realms/master/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": "admin",
            "password": os.environ.get("KC_ADMIN_PASSWORD", "Lab-Kc-Admin-2026!"),
        },
    ).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    base = f"{kc}/admin/realms/prairieridge"
    u = httpx.get(f"{base}/users", params={"username": "nhaddad", "exact": "true"}, headers=h).json()
    print("KC user:", u)
    if u:
        uid = u[0]["id"]
        print("KC realm roles:", [r["name"] for r in httpx.get(f"{base}/users/{uid}/role-mappings/realm/composite", headers=h).json()])
        print("KC groups:", [g["name"] for g in httpx.get(f"{base}/users/{uid}/groups", headers=h).json()])
        print("KC credentials:", [c.get("type") for c in httpx.get(f"{base}/users/{uid}/credentials", headers=h).json()])
    flows = httpx.get(f"{base}/authentication/flows/browser-mfa/executions", headers=h).json()
    print("KC flow:", [(e.get("displayName"), e.get("requirement"), e.get("level")) for e in flows])
    print("KC browserFlow:", httpx.get(base, headers=h).json().get("browserFlow"))


def run(p) -> int:
    if True:
        b = p.chromium.launch()
        p._contexts = []
        agent = b.new_context(viewport={"width": 1440, "height": 900})
        p._contexts.append(agent)
        page = agent.new_page()
        sign_in(page, "nhaddad", shots=True)
        expect(page).to_have_url(re.compile(r"localhost:8000/(#.*)?$"))
        me = page.request.get(BASE + "/api/me").json()["user"]
        assert me["sam"] == "nhaddad" and me["agent"], me
        page.wait_for_timeout(1500)
        page.screenshot(path=f"{OUT}/console-signed-in.png")
        print("agent signed in:", me)

        sctx = b.new_context(viewport={"width": 1440, "height": 900})
        p._contexts.append(sctx)
        staff = sctx.new_page()
        sign_in(staff, "msilva")
        expect(staff).to_have_url(re.compile(r"localhost:8000/portal"))
        assert not staff.request.get(BASE + "/api/me").json()["user"]["agent"]
        staff.goto(BASE + "/")
        expect(staff).to_have_url(re.compile(r"localhost:8000/portal"))  # not IT staff: no console
        assert staff.request.post(BASE + "/api/directory/users/dpatel/unlock").status == 403
        print("staff member kept out of the console and agent actions")

        left = b.new_context().new_page()  # disabled in AD (left the company)
        left.goto(BASE + "/")
        left.fill("#username", "ltran")
        left.fill("#password", PASSWORD)
        left.click("#kc-login")
        expect(left.locator("#input-error, .pf-c-alert, .alert-error, #kc-content")).to_contain_text(re.compile("disabled|Invalid", re.I))
        print("disabled AD account refused at sign-in")

        fb = b.new_context(viewport={"width": 1440, "height": 860}).new_page()
        fb.goto("http://localhost:8100/")
        fb.screenshot(path=f"{OUT}/fieldbook.png")

        page.goto(BASE + "/auth/logout")
        page.wait_for_url(re.compile(r"(signed-out|logout)"))
        assert httpx.get(BASE + "/api/tickets").status_code == 401
        b.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
