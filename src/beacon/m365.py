"""Microsoft 365: cloud accounts, licences, Conditional Access and Intune, kept in step with AD.

Most companies run Active Directory *and* Microsoft 365. When HR hires someone, they need a
cloud account with a licence (mail, Teams, Office), and when they leave, that account has to be
switched off and the licence handed back the same day. This module does that through
Microsoft Graph, and keeps the tenant's security settings as reviewable files in the repo:

* Accounts: `sync_user` reconciles one person from AD. Joiners get an account and join the
  licensing group (Entra ID's group-based licensing hands out the Microsoft 365 Business
  Premium licence); movers get their title, department and manager updated; leavers are
  disabled, signed out everywhere and removed from the group, which frees the licence.
* Conditional Access: the policies in deploy/m365/conditional-access/*.json (require MFA,
  block legacy sign-in protocols, keep sign-ins in Canada, compliant devices for admins).
  `apply` creates or updates them by name. They go in as *report-only* unless enforcement is
  asked for explicitly, so a mistake can't lock anyone out.
* Intune: device compliance policies in deploy/m365/intune/*.json, assigned to the licensed
  staff group, plus the list of managed devices and their compliance state.

Auth is app-only. In GitHub Actions there is no secret at all: the workflow's own OIDC token
is exchanged for a Graph token through a federated credential that trusts only this repo's
`m365-lab` environment. Locally, AZURE_CLIENT_SECRET works too.

    python -m beacon.m365 status        # what the tenant looks like now
    python -m beacon.m365 plan          # what apply would change
    python -m beacon.m365 apply         # make the tenant match deploy/m365
    python -m beacon.m365 scenario      # joiner -> mover -> leaver with a throwaway user
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import string
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx

GRAPH = "https://graph.microsoft.com/v1.0"
LOGIN = "https://login.microsoftonline.com"
CONFIG = Path(__file__).resolve().parents[2] / "deploy" / "m365"
LICENSE_GROUP = "Beacon - Business Premium"
EMERGENCY_GROUP = "Beacon - Emergency access (excluded from Conditional Access)"
BUSINESS_PREMIUM = "SPB"  # skuPartNumber of Microsoft 365 Business Premium
REPORT_ONLY = "enabledForReportingButNotEnforced"
USER_FIELDS = "id,userPrincipalName,displayName,accountEnabled,jobTitle,department,employeeId,assignedLicenses,licenseAssignmentStates"


class GraphError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(f"{status} {code}: {message}")
        self.status, self.code, self.message = status, code, message


# ------------------------------------------------------------------------------ auth
def github_oidc_token() -> str:
    """The workflow's own identity token, minted for Entra ID's token exchange audience."""
    url, bearer = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL"), os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not bearer:
        raise RuntimeError("not running in GitHub Actions with `permissions: id-token: write`")
    r = httpx.get(url, params={"audience": "api://AzureADTokenExchange"}, headers={"Authorization": f"Bearer {bearer}"}, timeout=20)
    r.raise_for_status()
    return r.json()["value"]


def graph_token(tenant: str, client_id: str, http: httpx.Client | None = None) -> str:
    form = {"client_id": client_id, "grant_type": "client_credentials", "scope": "https://graph.microsoft.com/.default"}
    secret = os.environ.get("AZURE_CLIENT_SECRET")
    if secret:
        form["client_secret"] = secret
    else:
        form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        form["client_assertion"] = github_oidc_token()
    c = http or httpx.Client(timeout=20)
    r = c.post(f"{LOGIN}/{tenant}/oauth2/v2.0/token", data=form)
    if r.status_code != 200:
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        raise RuntimeError(f"token request refused: {body.get('error')}: {body.get('error_description', r.text)[:400]}")
    return r.json()["access_token"]


# ----------------------------------------------------------------------------- graph
class Graph:
    """A small Graph client: JSON in and out, paging, and polite retries on throttling."""

    def __init__(self, token: str, http: httpx.Client | None = None, sleep=time.sleep):
        self.http = http or httpx.Client(timeout=30)
        self.headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        self.sleep = sleep
        self.calls: list[tuple[str, str, int]] = []

    def request(self, method: str, path: str, body: dict | None = None, params: dict | None = None, headers: dict | None = None) -> dict:
        url = path if path.startswith("http") else f"{GRAPH}{path}"
        for attempt in range(5):
            r = self.http.request(method, url, json=body, params=params, headers={**self.headers, **(headers or {})})
            self.calls.append((method, url.replace(GRAPH, ""), r.status_code))
            if r.status_code in (429, 502, 503, 504) and attempt < 4:
                self.sleep(min(float(r.headers.get("Retry-After", 2**attempt)), 30))
                continue
            if r.status_code >= 400:
                try:
                    err = r.json().get("error", {})
                except ValueError:
                    err = {}
                raise GraphError(r.status_code, err.get("code", "error"), err.get("message", r.text[:300]))
            return r.json() if r.content else {}
        raise GraphError(r.status_code, "retries", "gave up after retries")

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.request("POST", path, body or {}, **kw)

    def patch(self, path, body, **kw):
        return self.request("PATCH", path, body, **kw)

    def delete(self, path, **kw):
        return self.request("DELETE", path, **kw)

    def all(self, path: str, params: dict | None = None, headers: dict | None = None) -> list[dict]:
        out, page = [], self.get(path, params=params, headers=headers)
        while True:
            out += page.get("value", [])
            nxt = page.get("@odata.nextLink")
            if not nxt:
                return out
            page = self.get(nxt, headers=headers)


def eventually(fn, sleep=time.sleep, tries: int = 8):
    """Entra ID is eventually consistent: an object created a moment ago can 404 elsewhere for a few seconds."""
    for i in range(tries):
        try:
            return fn()
        except GraphError as e:
            missing = e.status == 404 or (e.status == 400 and "does not exist" in e.message)
            if not missing or i == tries - 1:
                raise
            sleep(3 + 2 * i)


def q(value: str) -> str:
    """Quote a value for an OData $filter."""
    return "'" + value.replace("'", "''") + "'"


# --------------------------------------------------------------------------- tenant
@dataclass
class Person:
    """What Beacon knows about someone from AD, as the cloud side needs it."""

    sam: str
    display_name: str
    first: str | None = None
    last: str | None = None
    title: str | None = None
    department: str | None = None
    manager: str | None = None
    enabled: bool = True
    groups: list[str] = field(default_factory=list)

    @classmethod
    def from_ad(cls, u) -> Person:
        return cls(u.sam, u.display_name, u.first, u.last, u.title, u.department, u.manager, u.enabled, list(u.groups))


class Tenant:
    def __init__(self, g: Graph, config: Path = CONFIG):
        self.g = g
        self.config = config
        self._domain: str | None = None
        self._groups: dict[str, dict] = {}
        self._written: dict[str, dict] = {}  # what we just wrote, since Entra ID replicas can serve the old value for a few seconds

    # ---------------------------------------------------------------- basics
    @property
    def domain(self) -> str:
        if self._domain is None:
            org = self.g.get("/organization")["value"][0]
            self._domain = next(d["name"] for d in org["verifiedDomains"] if d.get("isDefault"))
        return self._domain

    def sku(self, part: str = BUSINESS_PREMIUM) -> dict | None:
        return next((s for s in self.g.all("/subscribedSkus") if s["skuPartNumber"] == part), None)

    def group(self, name: str, create: bool = True, description: str = "") -> dict | None:
        if name in self._groups:
            return self._groups[name]
        found = self.g.all("/groups", params={"$filter": f"displayName eq {q(name)}", "$select": "id,displayName,assignedLicenses"})
        if found:
            self._groups[name] = found[0]
        elif create:
            nick = "".join(ch for ch in name.lower() if ch.isalnum())[:56]
            self._groups[name] = self.g.post(
                "/groups",
                {"displayName": name, "description": description, "mailEnabled": False, "mailNickname": nick, "securityEnabled": True},
            )
        return self._groups.get(name)

    def ensure_license_group(self) -> dict:
        """The group whose members get Business Premium, through group-based licensing."""
        g = self.group(LICENSE_GROUP, description="Members are licensed for Microsoft 365 Business Premium. Managed by Beacon.")
        sku = self.sku()
        if sku is None:
            raise RuntimeError("the tenant has no Microsoft 365 Business Premium subscription")
        if not any(lic.get("skuId") == sku["skuId"] for lic in g.get("assignedLicenses", [])):
            body = {"addLicenses": [{"skuId": sku["skuId"], "disabledPlans": []}], "removeLicenses": []}
            eventually(lambda: self.g.post(f"/groups/{g['id']}/assignLicense", body))
            g["assignedLicenses"] = [{"skuId": sku["skuId"]}]
        return g

    # -------------------------------------------------------------- accounts
    def upn(self, sam: str) -> str:
        return f"{sam}@{self.domain}"

    def find_user(self, sam: str) -> dict | None:
        """Look the person up, then re-read them by id: searches use an index that lags a few seconds behind writes."""
        found = self.g.all(
            "/users",
            params={"$filter": f"employeeId eq {q(sam)}", "$select": "id", "$count": "true"},
            headers={"ConsistencyLevel": "eventual"},
        ) or self.g.all("/users", params={"$filter": f"userPrincipalName eq {q(self.upn(sam))}", "$select": "id"})
        if not found:
            return None
        u = self.g.get(f"/users/{found[0]['id']}", params={"$select": USER_FIELDS})
        return {**u, **self._written.get(u["id"], {})}

    def sync_user(self, p: Person) -> dict:
        """Make the cloud account match AD. Safe to run again and again."""
        lic = self.ensure_license_group()
        u = self.find_user(p.sam)
        actions: list[str] = []
        profile = {
            "displayName": p.display_name,
            "givenName": p.first,
            "surname": p.last,
            "jobTitle": p.title or None,
            "department": p.department or None,
            "employeeId": p.sam,
            "usageLocation": "CA",
        }
        if p.enabled:
            if u is None:
                # The password is random and thrown away: people sign in through SSO / a reset, never with this.
                pw = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20)) + "!a9Z"
                u = self.g.post(
                    "/users",
                    {
                        **profile,
                        "accountEnabled": True,
                        "userPrincipalName": self.upn(p.sam),
                        "mailNickname": p.sam,
                        "passwordProfile": {"password": pw, "forceChangePasswordNextSignIn": True},
                    },
                )
                self._written[u["id"]] = {**profile, "accountEnabled": True}
                actions.append("created")
            else:
                changed = {k: v for k, v in profile.items() if k in ("displayName", "jobTitle", "department") and u.get(k) != v}
                if not u.get("accountEnabled", True):
                    changed["accountEnabled"] = True
                self.g.patch(f"/users/{u['id']}", {**profile, "accountEnabled": True})  # idempotent; also sets usageLocation
                self._written[u["id"]] = {**profile, "accountEnabled": True}
                if "accountEnabled" in changed:
                    actions.append("re-enabled")
                actions += [f"{k} -> {v}" for k, v in changed.items() if k != "accountEnabled"]
            if eventually(lambda: self.add_member(lic["id"], u["id"])):
                actions.append(f"added to {LICENSE_GROUP}")
            if p.manager:
                mgr = self.find_user(p.manager)
                if mgr:
                    self.g.request("PUT", f"/users/{u['id']}/manager/$ref", {"@odata.id": f"{GRAPH}/users/{mgr['id']}"})
        elif u is not None:
            if u.get("accountEnabled", True):
                self.g.patch(f"/users/{u['id']}", {"accountEnabled": False})
                self._written.setdefault(u["id"], {})["accountEnabled"] = False
                actions.append("disabled")
            self.g.post(f"/users/{u['id']}/revokeSignInSessions")
            actions.append("signed out everywhere")
            if self.remove_member(lic["id"], u["id"]):
                actions.append(f"removed from {LICENSE_GROUP} (licence freed)")
        return {"user": p.sam, "upn": self.upn(p.sam), "id": u["id"] if u else None, "actions": actions or ["already up to date"]}

    def add_member(self, group_id: str, user_id: str) -> bool:
        try:
            self.g.post(f"/groups/{group_id}/members/$ref", {"@odata.id": f"{GRAPH}/directoryObjects/{user_id}"})
            return True
        except GraphError as e:
            if e.status == 400 and "already exist" in e.message:
                return False
            raise

    def remove_member(self, group_id: str, user_id: str) -> bool:
        try:
            self.g.delete(f"/groups/{group_id}/members/{user_id}/$ref")
            return True
        except GraphError as e:
            if e.status == 404:
                return False
            raise

    def licence_state(self, user_id: str) -> list[dict]:
        u = self.g.get(f"/users/{user_id}", params={"$select": "licenseAssignmentStates,assignedLicenses"})
        return u.get("licenseAssignmentStates", [])

    # ------------------------------------------------------ policies as code
    def desired(self, kind: str) -> list[dict]:
        return [json.loads(p.read_text()) for p in sorted((self.config / kind).glob("*.json"))]

    def named_locations(self) -> dict[str, str]:
        """Create the named locations the policies refer to (by `name`), return name -> id."""
        out = {}
        have = {n["displayName"]: n for n in self.g.all("/identity/conditionalAccess/namedLocations")}
        for spec in self.desired("named-locations"):
            if spec["displayName"] in have:
                out[spec["displayName"]] = have[spec["displayName"]]["id"]
            else:
                out[spec["displayName"]] = self.g.post("/identity/conditionalAccess/namedLocations", spec)["id"]
        return out

    def render_ca(self, spec: dict, locations: dict[str, str], emergency: str, enforce: bool) -> dict:
        body = json.loads(json.dumps(spec).replace("{{emergencyGroup}}", emergency))
        cond = body["conditions"]
        loc = cond.get("locations")
        if loc:
            loc["includeLocations"] = [locations.get(x, x) for x in loc.get("includeLocations", [])]
            loc["excludeLocations"] = [locations.get(x, x) for x in loc.get("excludeLocations", [])]
        body["state"] = "enabled" if enforce and spec.get("state") == "enabled" else REPORT_ONLY
        return body

    def plan(self, enforce: bool = False) -> list[dict]:
        """What apply would do, without doing it."""
        changes = []
        have_ca = {p["displayName"]: p for p in self.g.all("/identity/conditionalAccess/policies")}
        for spec in self.desired("conditional-access"):
            cur = have_ca.get(spec["displayName"])
            want = REPORT_ONLY if not (enforce and spec.get("state") == "enabled") else "enabled"
            if cur is None:
                changes.append({"kind": "conditional access", "name": spec["displayName"], "change": "create", "state": want})
            elif cur["state"] != want or _grant(cur) != _grant(spec):
                changes.append(
                    {"kind": "conditional access", "name": spec["displayName"], "change": "update", "from": cur["state"], "state": want}
                )
        have_cp = {p["displayName"]: p for p in self.g.all("/deviceManagement/deviceCompliancePolicies")}
        for spec in self.desired("intune"):
            if spec["displayName"] not in have_cp:
                changes.append({"kind": "intune compliance", "name": spec["displayName"], "change": "create"})
        return changes

    def apply(self, enforce: bool = False) -> list[dict]:
        done = []
        lic = self.ensure_license_group()
        emergency = self.group(EMERGENCY_GROUP, description="Break-glass accounts. Every Conditional Access policy excludes this group.")
        locations = self.named_locations()
        have_ca = {p["displayName"]: p for p in self.g.all("/identity/conditionalAccess/policies")}
        for spec in self.desired("conditional-access"):
            body = self.render_ca(spec, locations, emergency["id"], enforce)
            cur = have_ca.get(spec["displayName"])
            if cur is None:
                eventually(lambda b=body: self.g.post("/identity/conditionalAccess/policies", b))
                done.append({"kind": "conditional access", "name": spec["displayName"], "change": "created", "state": body["state"]})
            else:
                self.g.patch(f"/identity/conditionalAccess/policies/{cur['id']}", body)
                done.append({"kind": "conditional access", "name": spec["displayName"], "change": "updated", "state": body["state"]})
        have_cp = {p["displayName"]: p for p in self.g.all("/deviceManagement/deviceCompliancePolicies")}
        for spec in self.desired("intune"):
            cur = have_cp.get(spec["displayName"])
            if cur is None:
                cur = self.g.post("/deviceManagement/deviceCompliancePolicies", spec)
                change = "created"
            else:
                self.g.patch(
                    f"/deviceManagement/deviceCompliancePolicies/{cur['id']}",
                    {k: v for k, v in spec.items() if k != "scheduledActionsForRule"},
                )
                change = "updated"
            target = {"assignments": [{"target": {"@odata.type": "#microsoft.graph.groupAssignmentTarget", "groupId": lic["id"]}}]}
            eventually(lambda cid=cur["id"], body=target: self.g.post(f"/deviceManagement/deviceCompliancePolicies/{cid}/assign", body))
            done.append({"kind": "intune compliance", "name": spec["displayName"], "change": change, "assigned_to": LICENSE_GROUP})
        return done

    # --------------------------------------------------------------- status
    def status(self) -> dict:
        org = self.g.get("/organization")["value"][0]
        skus = [
            {"sku": s["skuPartNumber"], "used": s["consumedUnits"], "total": s["prepaidUnits"]["enabled"]}
            for s in self.g.all("/subscribedSkus")
        ]
        sd = self.g.get("/policies/identitySecurityDefaultsEnforcementPolicy")
        ca = [
            {"name": p["displayName"], "state": p["state"], "grant": _grant(p)} for p in self.g.all("/identity/conditionalAccess/policies")
        ]
        lic = self.group(LICENSE_GROUP, create=False)
        members = self.g.all(f"/groups/{lic['id']}/members", params={"$select": "id"}) if lic else []
        cps = [
            {"name": p["displayName"], "platform": p["@odata.type"].split(".")[-1].replace("CompliancePolicy", "")}
            for p in self.g.all("/deviceManagement/deviceCompliancePolicies")
        ]
        devices = [
            {
                "name": d.get("deviceName"),
                "os": d.get("operatingSystem"),
                "compliance": d.get("complianceState"),
                "user": d.get("userPrincipalName"),
            }
            for d in self.g.all("/deviceManagement/managedDevices")
        ]
        return {
            "tenant": org["displayName"],
            "domain": self.domain,
            "security_defaults": sd.get("isEnabled"),
            "licences": skus,
            "licensed_group": {"name": LICENSE_GROUP, "members": len(members)},
            "conditional_access": ca,
            "compliance_policies": cps,
            "managed_devices": devices,
            "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

    # -------------------------------------------------------------- scenario
    def scenario(self, tag: str, wait=time.sleep, licence_timeout: float = 300) -> dict:
        """Joiner -> mover -> leaver against the real tenant with a throwaway person, then clean up."""
        sam = f"beacontest{tag}"
        steps: list[dict] = []

        def step(name, res, **extra):
            steps.append({"step": name, "t": time.strftime("%H:%M:%S", time.gmtime()), **res, **extra})

        p = Person(sam, f"Beacon Test {tag}", "Beacon", f"Test {tag}", "Field Technician", "Field Operations")
        step("joiner", self.sync_user(p))
        uid = steps[-1]["id"]
        sku_id = self.sku()["skuId"]
        deadline, state = time.time() + licence_timeout, []
        while time.time() < deadline:  # group-based licensing is asynchronous
            state = [s for s in self.licence_state(uid) if s.get("skuId") == sku_id]
            if state and state[0].get("state") in ("Active", "ActiveWithError", "Error"):
                break
            wait(10)
        step(
            "licence",
            {
                "actions": [
                    f"Business Premium {state[0]['state'] if state else 'not yet assigned'}"
                    + (" (from group)" if state and state[0].get("assignedByGroup") else "")
                ]
            },
            licensed=bool(state and state[0].get("state") == "Active"),
        )
        p.title, p.department = "Field Supervisor", "Field Operations"
        step("mover", self.sync_user(p))
        step("again", self.sync_user(p))  # idempotent: nothing to do
        p.enabled = False
        step("leaver", self.sync_user(p))
        for _ in range(12):  # check what the tenant itself says, once replicas catch up
            u = self.g.get(f"/users/{uid}", params={"$select": "accountEnabled,signInSessionsValidFromDateTime"})
            if u["accountEnabled"] is False:
                break
            wait(5)
        steps[-1]["account_enabled"] = u["accountEnabled"]
        steps[-1]["sessions_valid_from"] = u.get("signInSessionsValidFromDateTime")
        self.g.delete(f"/users/{uid}")  # soft delete: Entra keeps it 30 days, then it's gone
        step("cleanup", {"actions": ["test account deleted"]})
        return {"user": sam, "steps": steps}


def _grant(p: dict) -> list[str]:
    return sorted((p.get("grantControls") or {}).get("builtInControls", []))


# ---------------------------------------------------------------------------- cli
def configured() -> bool:
    """Beacon itself needs a client secret (or certificate) to reach the tenant; CI uses OIDC instead."""
    return bool(os.environ.get("AZURE_TENANT_ID") and os.environ.get("AZURE_CLIENT_ID") and os.environ.get("AZURE_CLIENT_SECRET"))


def connect() -> Tenant:
    tenant, client = os.environ.get("AZURE_TENANT_ID"), os.environ.get("AZURE_CLIENT_ID")
    if not tenant or not client:
        raise SystemExit("set AZURE_TENANT_ID and AZURE_CLIENT_ID")
    return Tenant(Graph(graph_token(tenant, client)))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m beacon.m365")
    ap.add_argument("command", choices=["status", "plan", "apply", "scenario"])
    ap.add_argument("--enforce", action="store_true", help="turn on Conditional Access policies marked enabled (default: report-only)")
    ap.add_argument("--out", help="also write the result as JSON here")
    args = ap.parse_args(argv)
    t = connect()
    if args.command == "status":
        res = t.status()
    elif args.command == "plan":
        res = t.plan(args.enforce)
    elif args.command == "apply":
        res = t.apply(args.enforce)
    else:
        res = t.scenario(os.environ.get("GITHUB_RUN_ID", str(int(time.time())))[-6:])
    text = json.dumps(res, indent=2)
    print(text)
    if args.out:
        Path(args.out).write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
