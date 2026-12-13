"""Access reviews against the real domain controller: who reviews what, decisions, and what closing does."""

import csv
import io

import pytest
from fastapi.testclient import TestClient

from beacon.app import create_app


@pytest.fixture
def api(ad, database_url):
    app = create_app(directory=ad, database_url=database_url, step_delay=0, start_engine=False)
    return TestClient(app)


def start(api, groups):
    r = api.post("/api/reviews", json={"name": "Q4 access review", "created_by": "jnakamura", "groups": groups})
    assert r.status_code == 201, r.text
    return api.get(f"/api/reviews/{r.json()['id']}").json()


def test_owners_review_their_groups_and_nobody_reviews_themselves(api, ad):
    rv = start(api, ["APP-SAP", "IT-Helpdesk-Operators"])
    by = {(i["user"], i["group"]): i for i in rv["items"]}
    sap = [i for i in rv["items"] if i["group"] == "APP-SAP"]
    assert sap and all(i["reviewer"] == "dpatel" or i["user"] == "dpatel" for i in sap)
    if ("dpatel", "APP-SAP") in by:  # the owner's own access goes up a level, never to herself
        assert by[("dpatel", "APP-SAP")]["reviewer"] != "dpatel"
    helpdesk = [i for i in rv["items"] if i["group"] == "IT-Helpdesk-Operators"]
    assert helpdesk and all(i["reviewer"] != i["user"] for i in helpdesk)
    assert {i["user"] for i in helpdesk} == {u.sam for u in ad.group_member_users("IT-Helpdesk-Operators") if u.enabled}


def test_only_the_assigned_reviewer_decides_and_revokes_need_a_reason(api):
    rv = start(api, ["APP-SAP"])
    item = next(i for i in rv["items"] if i["reviewer"] == "dpatel")
    assert api.post(f"/api/reviews/items/{item['id']}", json={"reviewer": "kandersen", "decision": "keep"}).status_code == 403
    assert api.post(f"/api/reviews/items/{item['id']}", json={"reviewer": "dpatel", "decision": "revoke"}).status_code == 422
    ok = api.post(f"/api/reviews/items/{item['id']}", json={"reviewer": "dpatel", "decision": "keep"})
    assert ok.status_code == 200 and ok.json()["decision"] == "keep"
    assert any(i["id"] == item["id"] for i in api.get("/api/reviews/mine", params={"reviewer": "dpatel"}).json())


def test_closing_removes_revoked_access_in_ad_and_leaves_evidence(api, ad, cleanup, tag):
    u, _ = ad.create_user("Rev", f"Iew{tag}", "Finance", "Analyst", "dpatel")
    cleanup.append(u.sam)
    ad.add_to_groups(u.sam, ["APP-SAP", "FS-Finance-RW"])
    rv = start(api, ["APP-SAP", "FS-Finance-RW"])
    mine = [i for i in rv["items"] if i["user"] == u.sam]
    sap = next(i for i in mine if i["group"] == "APP-SAP")
    api.post(
        f"/api/reviews/items/{sap['id']}",
        json={"reviewer": sap["reviewer"], "decision": "revoke", "reason": "Moved to AP, no longer posts journals"},
    )
    for i in rv["items"]:
        if i["user"] != u.sam and i["decision"] == "pending":
            api.post(f"/api/reviews/items/{i['id']}", json={"reviewer": i["reviewer"], "decision": "keep"})
    # FS-Finance-RW for the new user is left unreviewed: closed without auto-revoke, it stays and is flagged
    res = api.post(f"/api/reviews/{rv['id']}/close", json={"actor": "jnakamura"}).json()
    assert res["revoked"] == 1 and res["unreviewed"] == 1 and res["ticket"].startswith("REQ")
    groups = ad.get_user(u.sam).groups
    assert "APP-SAP" not in groups and "FS-Finance-RW" in groups

    rows = list(csv.DictReader(io.StringIO(api.get(f"/api/reviews/{rv['id']}/evidence.csv").text)))
    line = next(r for r in rows if r["user"] == u.sam and r["group"] == "APP-SAP")
    assert line["decision"] == "revoke" and line["outcome"] == "removed from APP-SAP" and "journals" in line["reason"]
    ticket = api.get(f"/api/tickets/{res['ticket']}").json()
    assert ticket["state"] == "resolved" and any(u.sam in e["text"] for e in ticket["events"])
    assert api.post(f"/api/reviews/items/{sap['id']}", json={"reviewer": sap["reviewer"], "decision": "keep"}).status_code == 409


def test_revoke_unreviewed_on_close(api, ad, cleanup, tag):
    u, _ = ad.create_user("Late", f"Rev{tag}", "Finance", "Analyst", "dpatel")
    cleanup.append(u.sam)
    ad.add_to_groups(u.sam, ["FS-Finance-RW"])
    rv = start(api, ["FS-Finance-RW"])
    for i in rv["items"]:
        if i["user"] != u.sam:
            api.post(f"/api/reviews/items/{i['id']}", json={"reviewer": i["reviewer"], "decision": "keep"})
    res = api.post(f"/api/reviews/{rv['id']}/close", json={"actor": "jnakamura", "revoke_unreviewed": True}).json()
    assert res["revoked"] == 1
    assert "FS-Finance-RW" not in ad.get_user(u.sam).groups
    item = next(i for i in api.get(f"/api/reviews/{rv['id']}").json()["items"] if i["user"] == u.sam)
    assert "not reviewed in time" in item["outcome"]


def test_unknown_groups_are_refused(api):
    r = api.post("/api/reviews", json={"name": "bad", "created_by": "jnakamura", "groups": ["Domain Admins"]})
    assert r.status_code == 422
