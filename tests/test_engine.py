"""Workflow engine against an in-memory fake directory (no AD needed)."""

from dataclasses import dataclass, field

import pytest

from beacon import workflows as wfm
from beacon.directory import DirectoryError
from beacon.models import Approval, Ticket, make_engine, session_factory
from beacon.workflows import Engine, WorkflowError, load_catalog, render


@dataclass
class FakeUser:
    sam: str
    dn: str
    display_name: str
    manager: str | None = None
    locked: bool = False
    enabled: bool = True
    groups: list = field(default_factory=list)
    bad_password_count: int = 0
    ou: str = "OU=Users"


class FakeDirectory:
    class cfg:
        domain = "lab.test"

    def __init__(self):
        self.users = {
            "boss": FakeUser("boss", "CN=Boss", "Big Boss"),
            "kim": FakeUser("kim", "CN=Kim", "Kim Lee", manager="Big Boss", locked=True, bad_password_count=5),
        }
        self.calls = []

    def get_user(self, sam):
        if sam not in self.users:
            raise DirectoryError(f"no such user: {sam}")
        return self.users[sam]

    def find_users(self, q=""):
        return [u for u in self.users.values() if q.lower() in u.display_name.lower()]

    def create_user(self, first, last, dept, title="", manager=None):
        sam = (first[0] + last).lower()
        self.users[sam] = FakeUser(sam, f"CN={first} {last},OU={dept}", f"{first} {last}", ou=f"OU={dept},OU=Users")
        self.calls.append(("create", sam))
        return self.users[sam], "Temp-Pass-123!"

    def add_to_groups(self, sam, groups):
        self.users[sam].groups += groups
        return groups

    def remove_from_groups(self, sam, groups=None):
        g, self.users[sam].groups = self.users[sam].groups, []
        return g

    def unlock(self, sam):
        self.users[sam].locked = False

    def reset_password(self, sam):
        return "Reset-Pass-456!"

    def set_enabled(self, sam, enabled):
        self.users[sam].enabled = enabled

    def move(self, sam, *ou):
        return self.users[sam]

    def set_attributes(self, sam, **a):
        pass


@pytest.fixture
def eng(tmp_path):
    e = Engine(session_factory(make_engine(f"sqlite:///{tmp_path / 'e.db'}")), FakeDirectory(), step_delay=0)
    return e


def ticket(eng, number):
    with eng.sessions() as s:
        return s.query(Ticket).filter_by(number=number).one()


def pending(eng):
    with eng.sessions() as s:
        return s.query(Approval).filter_by(state="pending").all()


def test_catalog_is_valid():
    cat = load_catalog()
    assert {"onboard", "offboard", "access", "unlock", "password", "software"} <= set(cat)
    for w in cat.values():
        assert w.steps and all(s["type"] in wfm.HANDLERS for s in w.steps)


def test_render_keeps_types():
    ctx = {"a": ["x", "y"], "n": 3, "flag": False, "steps": {"s": {"sam": "bob"}}}
    assert render("{{ a }}", ctx) == ["x", "y"]
    assert render("{{ flag }}", ctx) is False
    assert render({"u": "{{ steps.s.sam }}", "l": ["{{ n }}"]}, ctx) == {"u": "bob", "l": [3]}


def test_self_service_unlock_is_zero_touch(eng):
    t, run = eng.request("unlock", {}, "kim")
    eng.run_until_idle()
    t = ticket(eng, t.number)
    assert t.state == "resolved" and t.automated
    assert eng.directory.users["kim"].locked is False
    assert eng.outbox[-1]["to"] == "kim"


def test_unlock_fails_cleanly_when_not_locked(eng):
    eng.directory.users["kim"].locked = False
    t, _ = eng.request("unlock", {}, "kim")
    eng.run_until_idle()
    t = ticket(eng, t.number)
    assert t.state == "in_progress" and t.assignment_group == "Service Desk"  # handed to a human


def test_approval_by_wrong_person_is_refused(eng):
    eng.request("software", {"software": "Visio", "justification": "diagrams"}, "kim")
    eng.run_until_idle()
    (a,) = pending(eng)
    assert a.approver == "boss"  # requester's manager, looked up in the directory
    with pytest.raises(PermissionError):
        eng.decide(a.id, "kim", True)


def test_rejection_cancels_request_and_skips_remaining_steps(eng):
    t, run = eng.request("software", {"software": "Visio", "justification": "diagrams"}, "kim")
    eng.run_until_idle()
    eng.decide(pending(eng)[0].id, "boss", False, "not in budget")
    eng.run_until_idle()
    t = ticket(eng, t.number)
    assert t.state == "cancelled" and "not in budget" in t.resolution


def test_onboarding_waits_for_task_then_completes(eng):
    t, run = eng.request(
        "onboard",
        {
            "first_name": "Ada",
            "last_name": "Byron",
            "department": "IT",
            "title": "Analyst",
            "manager": "boss",
            "start_date": "2027-01-04",
            "needs_laptop": True,
        },
        "boss",
    )
    eng.run_until_idle()
    eng.decide(pending(eng)[0].id, "boss", True)
    eng.run_until_idle()
    assert "abyron" in eng.directory.users and "VPN-Users" in eng.directory.users["abyron"].groups
    with eng.sessions() as s:
        task = s.query(Ticket).filter_by(kind="task").one()
        assert task.assignment_group == "Desktop Support"
        from beacon import itsm

        itsm.resolve(s, task, "tech", "imaged")
        s.commit()
    eng.run_until_idle()
    t = ticket(eng, t.number)
    assert t.state == "resolved" and not t.automated
    assert eng.take_secrets(run.id)[0]["user"] == "abyron" and eng.take_secrets(run.id) == []


def test_laptop_step_skipped_when_not_needed(eng):
    t, run = eng.request(
        "onboard",
        {
            "first_name": "No",
            "last_name": "Laptop",
            "department": "IT",
            "title": "x",
            "manager": "boss",
            "start_date": "2027-01-04",
            "needs_laptop": False,
        },
        "boss",
    )
    eng.run_until_idle()
    eng.decide(pending(eng)[0].id, "boss", True)
    eng.run_until_idle()
    assert ticket(eng, t.number).automated


@pytest.mark.parametrize(
    "inputs,msg",
    [
        ({"group": "Domain Admins", "justification": "pls"}, "unknown group"),
        ({"group": "APP-SAP"}, "required"),
    ],
)
def test_form_validation(eng, inputs, msg):
    with pytest.raises(WorkflowError, match=msg):
        eng.request("access", inputs, "kim")
