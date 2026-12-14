"""Microsoft 365 logic against an in-memory stand-in for Microsoft Graph.

The live tenant is exercised by .github/workflows/m365.yml; these tests pin down the rules
(idempotency, licence handling, report-only by default, the emergency-access exclusion,
throttling) without network access.
"""

import json
import re
import uuid

import httpx
import pytest

from beacon.m365 import EMERGENCY_GROUP, LICENSE_GROUP, REPORT_ONLY, Graph, GraphError, Person, Tenant, eventually

SKU = "cbdc14ab-d96c-4c30-b9f4-6ada7cdc1d46"


class FakeGraph:
    def __init__(self):
        self.users, self.groups, self.members = {}, {}, {}
        self.ca, self.locations, self.compliance, self.assignments = {}, {}, {}, {}
        self.revoked, self.throttle_next, self.calls = set(), 0, []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path.removeprefix("/v1.0")
        body = json.loads(req.content) if req.content else {}
        flt = req.url.params.get("$filter", "")
        self.calls.append((req.method, path))
        if self.throttle_next:
            self.throttle_next -= 1
            return httpx.Response(429, headers={"Retry-After": "0"}, json={"error": {"code": "TooManyRequests", "message": "slow down"}})
        ok = lambda data=None, status=200: httpx.Response(status, json=data) if data is not None else httpx.Response(204)  # noqa: E731
        m = re.fullmatch
        if path == "/organization":
            return ok({"value": [{"displayName": "Lab", "verifiedDomains": [{"name": "lab.onmicrosoft.com", "isDefault": True}]}]})
        if path == "/subscribedSkus":
            used = sum(1 for g in self.groups.values() if g.get("assignedLicenses") for _ in self.members.get(g["id"], ()))
            return ok({"value": [{"skuId": SKU, "skuPartNumber": "SPB", "consumedUnits": used, "prepaidUnits": {"enabled": 25}}]})
        if path == "/policies/identitySecurityDefaultsEnforcementPolicy":
            return ok({"isEnabled": True})
        if path == "/groups" and req.method == "GET":
            name = re.search(r"displayName eq '(.*)'", flt).group(1).replace("''", "'")
            return ok({"value": [g for g in self.groups.values() if g["displayName"] == name]})
        if path == "/groups" and req.method == "POST":
            g = {"id": str(uuid.uuid4()), "assignedLicenses": [], **body}
            self.groups[g["id"]] = g
            return ok(g, 201)
        if x := m(r"/groups/([^/]+)/assignLicense", path):
            self.groups[x[1]]["assignedLicenses"] = [{"skuId": a["skuId"]} for a in body["addLicenses"]]
            return ok(self.groups[x[1]])
        if x := m(r"/groups/([^/]+)/members/\$ref", path):
            uid = body["@odata.id"].rsplit("/", 1)[1]
            mem = self.members.setdefault(x[1], set())
            if uid in mem:
                return httpx.Response(
                    400, json={"error": {"code": "Request_BadRequest", "message": "One or more added object references already exist"}}
                )
            mem.add(uid)
            return ok()
        if x := m(r"/groups/([^/]+)/members/([^/]+)/\$ref", path):
            if x[2] not in self.members.get(x[1], set()):
                return httpx.Response(404, json={"error": {"code": "Request_ResourceNotFound", "message": "not a member"}})
            self.members[x[1]].discard(x[2])
            return ok()
        if x := m(r"/groups/([^/]+)/members", path):
            return ok({"value": [{"id": u} for u in self.members.get(x[1], ())]})
        if path == "/users" and req.method == "GET":
            key, val = re.search(r"(\w+) eq '(.*)'", flt).groups()
            return ok({"value": [{"id": u["id"]} for u in self.users.values() if u.get(key) == val]})
        if path == "/users" and req.method == "POST":
            assert body["passwordProfile"]["forceChangePasswordNextSignIn"] is True
            u = {"id": str(uuid.uuid4()), **{k: v for k, v in body.items() if k != "passwordProfile"}}
            self.users[u["id"]] = u
            return ok(u, 201)
        if x := m(r"/users/([^/]+)/revokeSignInSessions", path):
            self.revoked.add(x[1])
            return ok({"value": True})
        if x := m(r"/users/([^/]+)/manager/\$ref", path):
            self.users[x[1]]["manager"] = body["@odata.id"].rsplit("/", 1)[1]
            return ok()
        if x := m(r"/users/([^/]+)", path):
            u = self.users.get(x[1])
            if u is None:
                return httpx.Response(404, json={"error": {"code": "Request_ResourceNotFound", "message": "no such user"}})
            if req.method == "PATCH":
                u.update(body)
                return ok()
            if req.method == "DELETE":
                del self.users[x[1]]
                return ok()
            licensed = any(u["id"] in self.members.get(g["id"], ()) and g["assignedLicenses"] for g in self.groups.values())
            return ok({**u, "licenseAssignmentStates": [{"skuId": SKU, "state": "Active", "assignedByGroup": "g"}] if licensed else []})
        if path == "/identity/conditionalAccess/namedLocations":
            if req.method == "POST":
                loc = {"id": str(uuid.uuid4()), **body}
                self.locations[loc["id"]] = loc
                return ok(loc, 201)
            return ok({"value": list(self.locations.values())})
        if path == "/identity/conditionalAccess/policies":
            if req.method == "POST":
                p = {"id": str(uuid.uuid4()), **body}
                self.ca[p["id"]] = p
                return ok(p, 201)
            return ok({"value": list(self.ca.values())})
        if x := m(r"/identity/conditionalAccess/policies/([^/]+)", path):
            self.ca[x[1]].update(body)
            return ok()
        if path == "/deviceManagement/deviceCompliancePolicies":
            if req.method == "POST":
                p = {"id": str(uuid.uuid4()), **body}
                self.compliance[p["id"]] = p
                return ok(p, 201)
            return ok({"value": list(self.compliance.values())})
        if x := m(r"/deviceManagement/deviceCompliancePolicies/([^/]+)/assign", path):
            self.assignments[x[1]] = body["assignments"]
            return ok({"value": body["assignments"]})
        if x := m(r"/deviceManagement/deviceCompliancePolicies/([^/]+)", path):
            self.compliance[x[1]].update(body)
            return ok()
        if path == "/deviceManagement/managedDevices":
            return ok({"value": []})
        return httpx.Response(404, json={"error": {"code": "NotFound", "message": f"fake has no {req.method} {path}"}})


@pytest.fixture
def fake():
    return FakeGraph()


@pytest.fixture
def tenant(fake):
    return Tenant(Graph("t", http=httpx.Client(transport=httpx.MockTransport(fake)), sleep=lambda s: None))


def kai(**over):
    base = dict(
        sam="kandersen", display_name="Kai Andersen", first="Kai", last="Andersen", title="Field Technician", department="Field Operations"
    )
    return Person(**{**base, **over})


def licence_group(fake):
    return next(g for g in fake.groups.values() if g["displayName"] == LICENSE_GROUP)


def test_joiner_gets_an_account_and_a_licence_through_the_group(tenant, fake):
    res = tenant.sync_user(kai())
    assert res["actions"] == ["created", f"added to {LICENSE_GROUP}"]
    assert res["upn"] == "kandersen@lab.onmicrosoft.com"
    u = fake.users[res["id"]]
    assert u["usageLocation"] == "CA" and u["employeeId"] == "kandersen" and u["accountEnabled"]
    g = licence_group(fake)
    assert g["assignedLicenses"] == [{"skuId": SKU}] and res["id"] in fake.members[g["id"]]


def test_running_again_changes_nothing(tenant):
    tenant.sync_user(kai())
    assert tenant.sync_user(kai())["actions"] == ["already up to date"]


def test_mover_updates_title_department_and_manager(tenant, fake):
    boss = tenant.sync_user(kai(sam="rcardinal", display_name="Rosa Cardinal"))
    res = tenant.sync_user(kai(title="Field Supervisor", department="Engineering", manager="rcardinal"))
    res = tenant.sync_user(kai(title="Field Supervisor", department="Engineering", manager="rcardinal"))
    assert res["actions"] == ["already up to date"]
    u = fake.users[res["id"]]
    assert (u["jobTitle"], u["department"], u["manager"]) == ("Field Supervisor", "Engineering", boss["id"])


def test_leaver_is_disabled_signed_out_and_frees_the_licence(tenant, fake):
    uid = tenant.sync_user(kai())["id"]
    res = tenant.sync_user(kai(enabled=False))
    assert res["actions"] == ["disabled", "signed out everywhere", f"removed from {LICENSE_GROUP} (licence freed)"]
    assert fake.users[uid]["accountEnabled"] is False and uid in fake.revoked
    assert uid not in fake.members[licence_group(fake)["id"]]
    rehired = tenant.sync_user(kai())
    assert rehired["id"] == uid and rehired["actions"][0] == "re-enabled"


def test_someone_never_hired_in_the_cloud_gets_nothing(tenant, fake):
    assert tenant.sync_user(kai(enabled=False))["actions"] == ["already up to date"]
    assert fake.users == {}


def test_policies_go_in_report_only_and_exclude_the_emergency_group(tenant, fake):
    plan = tenant.plan()
    assert {c["change"] for c in plan} == {"create"} and len(plan) == 6
    tenant.apply()
    emergency = next(g for g in fake.groups.values() if g["displayName"] == EMERGENCY_GROUP)
    assert len(fake.ca) == 4
    for p in fake.ca.values():
        assert p["state"] == REPORT_ONLY
        assert p["conditions"]["users"]["excludeGroups"] == [emergency["id"]]
    canada = next(p for p in fake.ca.values() if "Canada" in p["displayName"])
    loc_id = next(iter(fake.locations))
    assert canada["conditions"]["locations"]["excludeLocations"] == [loc_id]
    assert tenant.plan() == []  # applied: nothing left to do
    tenant.apply()
    assert len(fake.ca) == 4 and len(fake.locations) == 1  # re-applying updates, never duplicates


def test_enforcing_only_turns_on_policies_marked_enabled(tenant, fake):
    tenant.apply(enforce=True)
    states = {p["displayName"]: p["state"] for p in fake.ca.values()}
    assert states["Beacon - Require MFA for everyone"] == "enabled"
    assert states["Beacon - Block sign-ins from outside Canada"] == REPORT_ONLY


def test_compliance_policies_are_assigned_to_the_licensed_staff(tenant, fake):
    tenant.apply()
    gid = licence_group(fake)["id"]
    assert {p["@odata.type"] for p in fake.compliance.values()} == {
        "#microsoft.graph.windows10CompliancePolicy",
        "#microsoft.graph.iosCompliancePolicy",
    }
    for a in fake.assignments.values():
        assert a[0]["target"]["groupId"] == gid


def test_status_reports_licences_policies_and_devices(tenant):
    tenant.apply()
    tenant.sync_user(kai())
    st = tenant.status()
    spb = next(x for x in st["licences"] if x["sku"] == "SPB")
    assert spb == {"sku": "SPB", "used": 1, "total": 25} and st["licensed_group"]["members"] == 1
    assert st["security_defaults"] is True and len(st["conditional_access"]) == 4 and st["managed_devices"] == []


def test_throttling_is_retried(tenant, fake):
    fake.throttle_next = 2
    assert tenant.domain == "lab.onmicrosoft.com"


def test_eventually_waits_for_objects_that_were_just_created():
    tries = []

    def flaky():
        tries.append(1)
        if len(tries) < 3:
            raise GraphError(400, "BadRequest", "NamedLocation with id x does not exist in the directory.")
        return "ok"

    assert eventually(flaky, sleep=lambda s: None) == "ok" and len(tries) == 3
    with pytest.raises(GraphError):
        eventually(lambda: (_ for _ in ()).throw(GraphError(403, "Forbidden", "no")), sleep=lambda s: None)


def test_the_recorded_live_run_is_complete():
    from importlib import resources

    rec = json.loads(resources.files("beacon").joinpath("m365_recorded.json").read_text())
    steps = {s["step"]: s for s in rec["scenario"]["steps"]}
    assert steps["licence"]["licensed"] and steps["leaver"]["account_enabled"] is False
    assert all(p["state"] == REPORT_ONLY for p in rec["status"]["conditional_access"])
