"""SCIM 2.0: the Fieldbook service speaks the protocol, and Beacon keeps it in step with AD."""

from dataclasses import dataclass, field

import pytest
from fastapi.testclient import TestClient

from beacon.directory import User
from beacon.scim import PATCH, ScimApp, ScimError
from fieldbook.app import create_app

TOKEN = "test-scim-token"


@pytest.fixture
def fb():
    app = create_app(token=TOKEN)
    c = TestClient(app, base_url="http://testserver/scim/v2")
    c.headers.update({"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/scim+json"})
    c.app_state = app.state
    return c


def new_user(fb, name="kandersen@prairieridge.lan", **extra):
    r = fb.post("/Users", json={"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": name, "active": True, **extra})
    assert r.status_code == 201, r.text
    return r


# ------------------------------------------------------------------- protocol
def test_requests_without_the_token_are_refused_with_a_scim_error(fb):
    r = fb.get("/Users", headers={"Authorization": "Bearer wrong"})
    assert r.status_code == 401
    assert r.json()["schemas"] == ["urn:ietf:params:scim:api:messages:2.0:Error"]


def test_create_returns_location_etag_and_scim_media_type(fb):
    r = new_user(fb, externalId="kandersen")
    body = r.json()
    assert r.headers["content-type"].startswith("application/scim+json")
    assert r.headers["location"].endswith(f"/scim/v2/Users/{body['id']}")
    assert r.headers["etag"] == 'W/"1"' and body["meta"]["version"] == 'W/"1"'


def test_user_names_are_unique_ignoring_case(fb):
    new_user(fb)
    r = fb.post("/Users", json={"userName": "KAndersen@prairieridge.lan"})
    assert r.status_code == 409 and r.json()["scimType"] == "uniqueness"


def test_filter_by_user_name_and_external_id_and_reject_other_filters(fb):
    new_user(fb, externalId="kandersen")
    new_user(fb, "msilva@prairieridge.lan", externalId="msilva")
    assert fb.get("/Users", params={"filter": 'userName eq "MSILVA@prairieridge.lan"'}).json()["totalResults"] == 1
    assert (
        fb.get("/Users", params={"filter": 'externalId eq "kandersen"'}).json()["Resources"][0]["userName"] == "kandersen@prairieridge.lan"
    )
    bad = fb.get("/Users", params={"filter": 'userName co "and"'})
    assert bad.status_code == 400 and bad.json()["scimType"] == "invalidFilter"


def test_paging_follows_start_index_and_count(fb):
    for i in range(5):
        new_user(fb, f"u{i}@x")
    page = fb.get("/Users", params={"startIndex": 3, "count": 2}).json()
    assert page["totalResults"] == 5 and page["startIndex"] == 3 and [u["userName"] for u in page["Resources"]] == ["u2@x", "u3@x"]


@pytest.mark.parametrize(
    "op",
    [
        {"op": "replace", "path": "active", "value": False},
        {"op": "Replace", "value": {"active": "False"}},  # how Entra ID sends it: no path, string boolean
    ],
)
def test_patch_deactivates_a_user_either_way_clients_send_it(fb, op):
    uid = new_user(fb).json()["id"]
    r = fb.patch(f"/Users/{uid}", json={"schemas": [PATCH], "Operations": [op]})
    assert r.status_code == 200 and r.json()["active"] is False and r.headers["etag"] == 'W/"2"'


def test_if_match_protects_against_lost_updates(fb):
    uid = new_user(fb).json()["id"]
    ok = fb.patch(
        f"/Users/{uid}",
        headers={"If-Match": 'W/"1"'},
        json={"schemas": [PATCH], "Operations": [{"op": "replace", "path": "title", "value": "Lead"}]},
    )
    assert ok.status_code == 200
    stale = fb.put(f"/Users/{uid}", headers={"If-Match": 'W/"1"'}, json={"userName": "kandersen@prairieridge.lan"})
    assert stale.status_code == 412


def test_group_membership_add_and_remove_by_value_filter(fb):
    a, b = new_user(fb).json()["id"], new_user(fb, "b@x").json()["id"]
    g = fb.post("/Groups", json={"displayName": "Field crews", "members": [{"value": a}]}).json()
    fb.patch(f"/Groups/{g['id']}", json={"schemas": [PATCH], "Operations": [{"op": "add", "path": "members", "value": [{"value": b}]}]})
    r = fb.patch(f"/Groups/{g['id']}", json={"schemas": [PATCH], "Operations": [{"op": "remove", "path": f'members[value eq "{a}"]'}]})
    assert [m["value"] for m in r.json()["members"]] == [b]
    assert fb.get(f"/Users/{b}").json()["groups"][0]["display"] == "Field crews"
    assert fb.post("/Groups", json={"displayName": "Field crews"}).status_code == 409


def test_unknown_resources_and_members_are_clear_errors(fb):
    assert fb.get("/Users/nope").status_code == 404
    g = fb.post("/Groups", json={"displayName": "Crew"}).json()
    r = fb.patch(
        f"/Groups/{g['id']}", json={"schemas": [PATCH], "Operations": [{"op": "add", "path": "members", "value": [{"value": "ghost"}]}]}
    )
    assert r.status_code == 400


def test_discovery_endpoints_describe_what_is_supported(fb):
    spc = fb.get("/ServiceProviderConfig").json()
    assert spc["patch"]["supported"] and spc["etag"]["supported"] and not spc["bulk"]["supported"]
    assert {r["id"] for r in fb.get("/ResourceTypes").json()["Resources"]} == {"User", "Group"}


# --------------------------------------------------------------- reconciling
@dataclass
class _Cfg:
    domain: str = "prairieridge.lan"


@dataclass
class FakeDirectory:
    users: dict = field(default_factory=dict)
    cfg: _Cfg = field(default_factory=_Cfg)

    def get_user(self, sam):
        return self.users[sam]


def person(sam="kandersen", groups=("GG-Field-Operations", "APP-Fieldbook"), enabled=True):
    return User(
        sam=sam,
        dn=f"CN={sam}",
        display_name="Kai Andersen",
        first="Kai",
        last="Andersen",
        title="Field Technician",
        department="Field Operations",
        groups=list(groups),
        enabled=enabled,
    )


@pytest.fixture
def scim_app(fb):
    return ScimApp(
        "fieldbook",
        "Fieldbook",
        "http://testserver/scim/v2",
        TOKEN,
        "APP-Fieldbook",
        {"GG-Field-Operations": "Field crews", "GG-Engineering": "Engineering"},
        client=fb,
    )


def test_joiner_mover_leaver_and_return(fb, scim_app):
    d = FakeDirectory({"kandersen": person()})
    first = scim_app.sync_user(d, "kandersen")
    assert first["actions"] == ["created", "added to Field crews"]
    again = scim_app.sync_user(d, "kandersen")
    assert again["actions"] == ["updated"]  # idempotent: nothing else changes

    d.users["kandersen"] = person(groups=("GG-Engineering", "APP-Fieldbook"))  # mover: Field Ops -> Engineering
    assert scim_app.sync_user(d, "kandersen")["actions"] == ["updated", "added to Engineering", "removed from Field crews"]

    d.users["kandersen"] = person(groups=(), enabled=False)  # leaver
    gone = scim_app.sync_user(d, "kandersen")
    assert gone["actions"] == ["deactivated", "removed from Engineering"] and not gone["entitled"]
    acct = fb.get(f"/Users/{gone['id']}").json()
    assert acct["active"] is False and acct["groups"] == []

    d.users["kandersen"] = person()  # rehired: same Fieldbook account comes back
    back = scim_app.sync_user(d, "kandersen")
    assert back["actions"][0] == "reactivated" and back["id"] == gone["id"]


def test_someone_never_entitled_gets_no_account(fb, scim_app):
    d = FakeDirectory({"dpatel": person("dpatel", groups=("GG-Finance",))})
    assert scim_app.sync_user(d, "dpatel")["actions"] == ["nothing to do"]
    assert fb.get("/Users").json()["totalResults"] == 0


def test_app_errors_surface_as_scim_errors(fb, scim_app):
    scim_app.token = "wrong"
    with pytest.raises(ScimError, match="401"):
        scim_app.sync_user(FakeDirectory({"kandersen": person()}), "kandersen")


def test_onboarding_through_offboarding_reaches_the_cloud_app(ad, cleanup, tag, database_url, fb, monkeypatch):
    """The real workflow engine against the real DC, with Fieldbook as the cloud app."""
    from beacon.app import create_app as beacon_app
    from beacon.scim import ScimApp as App

    api = beacon_app(directory=ad, database_url=database_url, step_delay=0, start_engine=False)
    eng = api.state.engine
    eng.apps = {
        "fieldbook": App(
            "fieldbook", "Fieldbook", "http://testserver/scim/v2", TOKEN, "APP-Fieldbook", {"GG-Field-Operations": "Field crews"}, client=fb
        )
    }
    c = TestClient(api)
    r = c.post(
        "/api/catalog/onboard",
        json={
            "requester": "rcardinal",
            "inputs": {
                "first_name": "Scim",
                "last_name": f"Test{tag}",
                "department": "Field Operations",
                "title": "Field Technician",
                "manager": "rcardinal",
                "start_date": "2027-01-04",
                "needs_laptop": False,
            },
        },
    )
    assert r.status_code == 201, r.text
    eng.run_until_idle()
    appr = c.get("/api/approvals", params={"approver": "rcardinal"}).json()[0]
    c.post(f"/api/approvals/{appr['id']}", json={"approver": "rcardinal", "approve": True})
    eng.run_until_idle()
    run = c.get("/api/runs").json()[0]
    sam = next(st["detail"].split()[1] for st in run["steps"] if st["id"] == "account")
    cleanup.append(sam)
    acct = fb.get("/Users", params={"filter": f'externalId eq "{sam}"'}).json()["Resources"][0]
    assert acct["active"] and acct["groups"][0]["display"] == "Field crews"

    r = c.post(
        "/api/catalog/offboard",
        json={"requester": "rcardinal", "inputs": {"user": sam, "last_day": "2027-02-01", "reason": "End of contract"}},
    )
    eng.run_until_idle()
    appr = c.get("/api/approvals", params={"approver": "aokafor"}).json()[0]
    c.post(f"/api/approvals/{appr['id']}", json={"approver": "aokafor", "approve": True})
    eng.run_until_idle()
    acct = fb.get(f"/Users/{acct['id']}").json()
    assert acct["active"] is False and acct["groups"] == []
