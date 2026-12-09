import time

import pytest

from beacon import itsm
from beacon.models import make_engine, session_factory


@pytest.fixture
def s(tmp_path):
    with session_factory(make_engine(f"sqlite:///{tmp_path / 't.db'}"))() as session:
        yield session


@pytest.mark.parametrize("impact,urgency,expected", [(1, 1, 1), (1, 3, 3), (2, 2, 3), (3, 1, 3), (3, 3, 4), (2, 1, 2)])
def test_priority_matrix(impact, urgency, expected):
    assert itsm.priority(impact, urgency) == expected


@pytest.mark.parametrize(
    "title,category,group",
    [
        ("I'm locked out of my laptop", "Account & Access", "Service Desk"),
        ("Got a phishing email about payroll", "Security", "Security"),
        ("VPN drops from the site trailer", "Network & VPN", "Network"),
        ("Plotter is jammed", "Printing", "Desktop Support"),
        ("Please install Bluebeam", "Software", "Desktop Support"),
        ("Something odd", "General", "Service Desk"),
    ],
)
def test_triage(title, category, group):
    t = itsm.triage(title)
    assert (t["category"], t["assignment_group"]) == (category, group)


def test_security_incidents_are_raised_to_p1(s):
    t = itsm.create_ticket(s, kind="incident", title="Clicked a suspicious link, might be malware", requester="x")
    assert t.priority == 1 and t.assignment_group == "Security"
    assert t.resolve_due - t.created_at == itsm.SLA[1][1]


def test_kb_suggestions():
    ids = [a["id"] for a in itsm.suggest_kb("locked out after password change")]
    assert ids[0] == "KB0010" or "KB0011" in ids


def test_numbers_are_sequential_per_kind(s):
    a = itsm.create_ticket(s, kind="incident", title="one")
    b = itsm.create_ticket(s, kind="incident", title="two")
    r = itsm.create_ticket(s, kind="request", title="three")
    assert (a.number, b.number, r.number) == ("INC0001001", "INC0001002", "REQ0001001")


def test_sla_clock_pauses_on_hold(s):
    t0 = time.time() - 3600
    t = itsm.create_ticket(s, kind="incident", title="Monitor flickers", impact=3, urgency=3, now=t0)
    due = t.resolve_due
    itsm.set_state(s, t, "on_hold", "agent", now=t0 + 600)
    itsm.set_state(s, t, "in_progress", "agent", now=t0 + 600 + 1800)
    assert t.resolve_due == pytest.approx(due + 1800)
    assert t.first_response_at == t0 + 600 + 1800


def test_breach_detection(s):
    t0 = time.time() - 5 * 3600
    t = itsm.create_ticket(s, kind="incident", title="Phishing reported", now=t0)  # P1: 4 h to resolve
    st = itsm.sla_status(t)
    assert st["breached"] and st["remaining"] < 0 and st["response_breached"]
    itsm.resolve(s, t, "agent", "done")
    assert t.state == "resolved" and itsm.sla_status(t)["breached"]


def test_reopen_clears_resolution_time(s):
    t = itsm.create_ticket(s, kind="incident", title="x")
    itsm.resolve(s, t, "a", "fixed")
    itsm.set_state(s, t, "in_progress", "a")
    assert t.resolved_at is None


def test_unknown_state_rejected(s):
    t = itsm.create_ticket(s, kind="incident", title="x")
    with pytest.raises(ValueError):
        itsm.set_state(s, t, "teleported", "a")
