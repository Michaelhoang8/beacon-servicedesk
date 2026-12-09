"""Populate the lab: the Prairie Ridge org in Active Directory, two weeks of ticket history and a device fleet.

python -m beacon.seed directory      # OUs, groups, 21 staff (idempotent)
python -m beacon.seed demo           # directory + ticket history + assets + a few realistic problems
"""

from __future__ import annotations

import random
import sys
import time

from sqlalchemy import func, select

from . import itsm
from .directory import Directory, DirectoryError
from .models import Asset, Ticket, make_engine, session_factory
from .workflows import ORG

LAB_PASSWORD = "Welcome-to-PR-2026!"  # lab only: lets the demo log in as staff and trigger lockouts


def seed_directory(d: Directory, log=print) -> dict[str, str]:
    for dept in ORG["role_groups"]:
        d.ensure_ou("Users", dept)
    for ou in ("Groups", "Workstations", "Disabled Users"):
        d.ensure_ou(ou)
    for name, desc in ORG["groups"].items():
        d.ensure_group(name, desc)
    sams: dict[str, str] = {}
    for first, last, dept, title, manager in ORG["people"]:
        sam = (first[0] + last).lower()
        try:
            d.get_user(sam)
        except DirectoryError:
            u, _ = d.create_user(first, last, dept, title, manager, password=LAB_PASSWORD, must_change=False)
            d.add_to_groups(u.sam, ORG["role_groups"][dept])
            log(f"created {u.sam:12} {dept:18} {title}")
        sams[f"{first} {last}"] = sam
    return sams


def seed_problems(d: Directory) -> None:
    """A few things for the hygiene report to find."""
    # 1. a leaver who was disabled by hand but kept their access
    try:
        d.get_user("ltran")
    except DirectoryError:
        d.create_user("Linh", "Tran", "Finance", "Payroll Analyst (left)", "dpatel", password=LAB_PASSWORD, must_change=False)
        d.add_to_groups("ltran", ["GG-All-Staff", "GG-Finance", "APP-SAP", "FS-Finance-RW"])
        d.set_enabled("ltran", False)
    # 2. a shared kiosk login with a password that never expires
    try:
        d.get_user("skiosk")
    except DirectoryError:
        d.create_user("Shop", "Kiosk", "Field Operations", "Shared shop-floor login", "rcardinal", password=LAB_PASSWORD, must_change=False)
        d.set_attributes("skiosk", userAccountControl=0x200 | 0x10000)
    # 3. somebody fat-fingers their password five times -> real AD lockout
    if not d.get_user("kandersen").locked:
        for _ in range(6):
            d.verify_password("kandersen", "wrong-password")


INCIDENTS = [
    ("VPN keeps disconnecting every 10 minutes", "Working from site trailer, GlobalProtect drops constantly.", 2, 2),
    ("Locked out of my account", "Tried my old password too many times after the weekend.", 3, 1),
    ("Plotter not showing in printer list", "Need to print D-size drawings for the review.", 3, 2),
    ("Suspicious email asking me to confirm payroll details", "Link goes to a weird domain. Didn't click.", 1, 1),
    ("AutoCAD crashes when opening xrefs", "Started after the update yesterday.", 2, 2),
    ("New phone - need MFA moved", "Authenticator was on my old phone.", 3, 1),
    ("Outlook asks for my password over and over", "", 3, 2),
    ("Can't access the Projects shared drive", "P: drive is missing.", 2, 2),
    ("Laptop battery swelling", "Trackpad is lifting up.", 2, 1),
    ("Wi-Fi slow in the east boardroom", "Clients complaining during calls.", 2, 3),
    ("Teams meeting audio cuts out", "", 3, 3),
    ("Second monitor flickers on dock", "", 3, 3),
    ("Need Bluebeam licence for new project", "", 3, 3),
    ("Excel freezes on large estimate workbook", "", 3, 2),
    ("Scanner sends to wrong email", "", 3, 3),
]
AGENTS = {
    "Service Desk": ["nhaddad", "akowalski"],
    "Desktop Support": ["akowalski", "nhaddad"],
    "Network": ["akowalski"],
    "Security": ["jnakamura"],
}


def seed_history(sessions, staff: list[str], days: int = 14, rng: random.Random | None = None) -> None:
    rng = rng or random.Random(26)
    now = time.time()
    with sessions() as s:
        if s.scalar(select(func.count()).select_from(Ticket)):
            return
        for day in range(days, 0, -1):
            for _ in range(rng.randint(3, 7)):
                title, desc, imp, urg = rng.choice(INCIDENTS)
                req = rng.choice(staff)
                t0 = now - day * 86400 + rng.uniform(8, 17) * 3600 - 12 * 3600
                t = itsm.create_ticket(
                    s,
                    kind="incident",
                    title=title,
                    description=desc,
                    requester=req,
                    requester_name=req,
                    impact=imp,
                    urgency=urg,
                    channel=rng.choice(["portal", "email", "phone"]),
                    now=t0,
                )
                agent = rng.choice(AGENTS.get(t.assignment_group, ["nhaddad"]))
                t.assignee = agent
                itsm.set_state(s, t, "in_progress", agent, now=t0 + rng.uniform(0.05, 0.6) * itsm.SLA[t.priority][0] * 1.4)
                target = itsm.SLA[t.priority][1]
                itsm.resolve(s, t, agent, "Resolved remotely; user confirmed working.", now=t0 + rng.uniform(0.1, 1.15) * target)
                t.state = "closed"
        # currently open work in different SLA situations
        open_items = [
            ("Suspicious login alert from an unfamiliar country", "Sign-in from Lagos at 03:12, MFA denied.", 1, 1, 0.55),
            ("Field tablet won't sync inspection forms", "Three techs affected in Grande Prairie.", 2, 1, 0.8),
            ("VPN keeps disconnecting every 10 minutes", "From site trailer 4.", 2, 2, 0.35),
            ("Plotter not showing in printer list", "", 3, 2, 0.2),
            ("Second monitor flickers on dock", "", 3, 3, 0.05),
            ("Can't access the Projects shared drive", "P: drive missing after reimage.", 2, 2, 1.1),
            ("Teams meeting audio cuts out", "", 3, 3, 0.6),
        ]
        for title, desc, imp, urg, frac in open_items:
            p = itsm.priority(imp, urg)
            created = now - frac * itsm.SLA[p][1]
            req = rng.choice(staff)
            t = itsm.create_ticket(
                s,
                kind="incident",
                title=title,
                description=desc,
                requester=req,
                requester_name=req,
                impact=imp,
                urgency=urg,
                channel="portal",
                now=created,
            )
            if frac > 0.1:
                agent = rng.choice(AGENTS.get(t.assignment_group, ["nhaddad"]))
                t.assignee = agent
                itsm.set_state(s, t, "in_progress", agent, now=created + 300)
                itsm.add_event(s, t, agent, "work_note", "Investigating, gathering logs.", ts=created + 600)
        s.commit()


def seed_assets(sessions, staff: list[str], rng: random.Random | None = None) -> None:
    rng = rng or random.Random(7)
    models = [
        ("Dell Latitude 7450", "Intel Core Ultra 7 165U"),
        ("Dell Precision 5690", "Intel Core Ultra 9 185H"),
        ("Lenovo ThinkPad T14 Gen 5", "AMD Ryzen 7 PRO 8840U"),
        ("Panasonic Toughbook 40", "Intel Core i7-1185G7"),
    ]
    with sessions() as s:
        if s.scalar(select(func.count()).select_from(Asset)):
            return
        for i, sam in enumerate(staff):
            model, cpu = rng.choice(models)
            old = rng.random() < 0.12
            total = rng.choice([256, 512, 1024])
            s.add(
                Asset(
                    hostname=f"PR-{'LT' if 'Toughbook' not in model else 'TB'}{1040 + i}",
                    serial=f"{rng.randrange(16**7):07X}",
                    model=model,
                    cpu=cpu,
                    os="Windows 10 Enterprise" if old else "Windows 11 Enterprise",
                    os_version="22H2" if old else rng.choice(["23H2", "24H2"]),
                    ram_gb=rng.choice([16, 32, 64]),
                    disk_total_gb=total,
                    disk_free_gb=round(total * rng.choice([0.04, 0.3, 0.5, 0.62, 0.71]), 1),
                    uptime_days=round(rng.choice([0.4, 1.2, 3, 6, 19, 41]), 1),
                    encrypted=rng.random() > 0.08,
                    antivirus=rng.random() > 0.05,
                    assigned_to=sam,
                    last_seen=time.time() - rng.uniform(0, 4) * 86400,
                    source="seed",
                )
            )
        s.commit()


def seed_runs(sessions, d: Directory) -> None:
    """Workflow runs in every state, executed for real against AD."""
    from .models import WorkflowRun
    from .workflows import Engine

    with sessions() as s:
        if s.scalar(select(func.count()).select_from(WorkflowRun)):
            return
    eng = Engine(sessions, d, step_delay=0)

    def approve_all(approver: str) -> None:
        eng.run_until_idle()
        from .models import Approval

        with sessions() as s:
            ids = list(s.scalars(select(Approval.id).where(Approval.approver == approver, Approval.state == "pending")))
        for i in ids:
            eng.decide(i, approver, True, "OK")
        eng.run_until_idle()

    eng.request("access", {"group": "APP-SAP", "justification": "Covering month-end close"}, "ctremblay", "Chloe Tremblay")
    approve_all("dpatel")
    eng.request("password", {}, "msilva", "Mateo Silva")
    eng.run_until_idle()
    eng.request(
        "onboard",
        {
            "first_name": "Wren",
            "last_name": "Matthews",
            "department": "Field Operations",
            "title": "Field Technician",
            "manager": "jwhitehorse",
            "start_date": time.strftime("%Y-%m-%d", time.localtime(time.time() + 6 * 86400)),
            "needs_laptop": True,
        },
        "jwhitehorse",
        "Jessie Whitehorse",
    )
    approve_all("jwhitehorse")
    eng.request(
        "software", {"software": "ArcGIS Pro", "justification": "Site layout drawings for the Nisku project"}, "hyoshida", "Hana Yoshida"
    )
    eng.request("access", {"group": "VPN-Users", "justification": "Working from the Red Deer site office"}, "lbergeron", "Lucas Bergeron")
    eng.run_until_idle()


def main() -> None:
    what = sys.argv[1] if len(sys.argv) > 1 else "demo"
    d = Directory()
    staff = list(seed_directory(d).values())
    if what == "demo":
        seed_problems(d)
        sessions = session_factory(make_engine())
        seed_history(sessions, staff)
        seed_assets(sessions, staff)
        seed_runs(sessions, d)
    print("seeded", what)


if __name__ == "__main__":
    main()
