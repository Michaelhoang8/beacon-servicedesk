"""End to end over HTTP: portal request -> approval -> workflow -> real AD changes -> ticket resolved."""

import pytest
from fastapi.testclient import TestClient

from beacon.app import create_app


@pytest.fixture
def api(ad, database_url, monkeypatch):
    monkeypatch.setenv("BEACON_API_KEY", "test-key")
    app = create_app(directory=ad, database_url=database_url, step_delay=0, start_engine=False)
    c = TestClient(app)
    c.engine = app.state.engine
    c.headers["X-Api-Key"] = "test-key"
    return c


def run(api):
    api.engine.run_until_idle()


def approve(api, approver):
    run(api)
    for a in api.get(f"/api/approvals?approver={approver}").json():
        assert api.post(f"/api/approvals/{a['id']}", json={"approver": approver, "approve": True}).status_code == 200
    run(api)


def test_api_key_required_for_writes(api):
    r = api.post("/api/catalog/unlock", json={"requester": "x", "inputs": {}}, headers={"X-Api-Key": "wrong"})
    assert r.status_code == 401


def test_onboarding_to_offboarding(api, ad, cleanup, tag):
    last = f"Okoro{tag}"
    r = api.post(
        "/api/catalog/onboard",
        json={
            "requester": "rcardinal",
            "inputs": {
                "first_name": "Tobi",
                "last_name": last,
                "department": "Field Operations",
                "title": "Field Technician",
                "manager": "rcardinal",
                "start_date": "2027-02-01",
                "needs_laptop": True,
            },
        },
    )
    assert r.status_code == 201
    number = r.json()["ticket"]
    approve(api, "rcardinal")
    t = api.get(f"/api/tickets/{number}").json()
    sam = next(s for s in t["run"]["steps"] if s["id"] == "account")["detail"].split()[1]
    cleanup.append(sam)
    u = ad.get_user(sam)
    assert {"GG-Field-Operations", "APP-ArcGIS", "VPN-Users", "MFA-Enforced"} <= set(u.groups) and u.must_change_password
    assert t["state"] == "in_progress" and t["children"][0]["assignment_group"] == "Desktop Support"
    # the temporary password is handed over once, only to the manager
    assert api.get(f"/api/runs/{t['run']['id']}/secret?requester=kandersen").status_code == 403
    first = api.get(f"/api/runs/{t['run']['id']}/secret?requester=rcardinal").json()["secrets"]
    assert first and api.get(f"/api/runs/{t['run']['id']}/secret?requester=rcardinal").json()["secrets"] == []
    api.patch(f"/api/tickets/{t['children'][0]['number']}", json={"actor": "akowalski", "state": "resolved", "resolution": "Imaged"})
    run(api)
    assert api.get(f"/api/tickets/{number}").json()["state"] == "resolved"

    off = api.post(
        "/api/catalog/offboard",
        json={"requester": "rcardinal", "inputs": {"user": sam, "last_day": "2027-06-30", "reason": "End of contract"}},
    ).json()["ticket"]
    approve(api, "aokafor")
    u = ad.get_user(sam)
    assert not u.enabled and u.groups == [] and u.ou.startswith("OU=Disabled Users") and off in u.description


def test_access_request_goes_to_resource_owner(api, ad, cleanup, tag):
    u, _ = ad.create_user("Acc", f"Req{tag}", "Finance", manager="dpatel")
    cleanup.append(u.sam)
    api.post("/api/catalog/access", json={"requester": u.sam, "inputs": {"group": "FS-HR-RW", "justification": "audit"}})
    run(api)
    assert api.get("/api/approvals?approver=aokafor").json()[-1]["requester"] == u.sam  # HR share owner, not the manager
    approve(api, "aokafor")
    assert "FS-HR-RW" in ad.get_user(u.sam).groups


def test_self_service_unlock(api, ad, cleanup, tag):
    u, _ = ad.create_user("Self", f"Unlock{tag}", "IT")
    cleanup.append(u.sam)
    ad.reset_password(u.sam, must_change=False)
    for _ in range(5):
        ad.verify_password(u.sam, "nope")
    assert ad.get_user(u.sam).locked
    number = api.post("/api/catalog/unlock", json={"requester": u.sam, "inputs": {}}).json()["ticket"]
    run(api)
    t = api.get(f"/api/tickets/{number}").json()
    assert t["state"] == "resolved" and t["automated"] and not ad.get_user(u.sam).locked


def test_agent_unlock_from_ticket_is_journaled(api, ad, cleanup, tag):
    u, _ = ad.create_user("Desk", f"Call{tag}", "IT")
    cleanup.append(u.sam)
    for _ in range(5):
        ad.verify_password(u.sam, "nope")
    inc = api.post("/api/tickets", json={"title": "Locked out after holidays", "requester": u.sam}).json()
    assert inc["category"] == "Account & Access" and inc["kb"][0]["id"] == "KB0010"
    r = api.post(f"/api/directory/users/{u.sam}/unlock?actor=nhaddad&ticket={inc['number']}").json()
    assert r["locked"] is False
    events = api.get(f"/api/tickets/{inc['number']}").json()["events"]
    assert any("Unlocked account" in e["text"] and e["kind"] == "work_note" for e in events)


def test_assets_and_stats(api):
    r = api.post(
        "/api/assets", json={"hostname": "PR-TEST01", "os": "Windows 10 Pro", "encrypted": False, "disk_total_gb": 256, "disk_free_gb": 10}
    )
    assert r.status_code == 201 and not r.json()["compliant"] and len(r.json()["issues"]) == 3
    s = api.get("/api/stats").json()
    assert {"open", "sla_met_pct", "automation", "by_day"} <= set(s)
