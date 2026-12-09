"""ITIL basics: priority matrix, SLA clocks, keyword triage, knowledge suggestions and ticket operations."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass

from sqlalchemy.orm import Session

from .models import Ticket, TicketEvent, next_number

# Impact x urgency -> priority (1 = critical ... 4 = low)
MATRIX = {(1, 1): 1, (1, 2): 2, (1, 3): 3, (2, 1): 2, (2, 2): 3, (2, 3): 4, (3, 1): 3, (3, 2): 4, (3, 3): 4}
# Priority -> (first response, resolution) targets in seconds
SLA = {1: (15 * 60, 4 * 3600), 2: (30 * 60, 8 * 3600), 3: (4 * 3600, 24 * 3600), 4: (8 * 3600, 72 * 3600)}
PRIORITY_NAMES = {1: "Critical", 2: "High", 3: "Moderate", 4: "Low"}
OPEN_STATES = ("new", "in_progress", "on_hold")
STATES = ("new", "in_progress", "on_hold", "resolved", "closed", "cancelled")


def priority(impact: int, urgency: int) -> int:
    return MATRIX[(int(impact), int(urgency))]


@dataclass
class Rule:
    category: str
    group: str
    pattern: re.Pattern
    impact: int | None = None
    urgency: int | None = None


def _r(category, group, words, impact=None, urgency=None) -> Rule:
    return Rule(category, group, re.compile(r"\b(" + "|".join(words) + r")", re.I), impact, urgency)


# First match wins, so the more specific / more serious rules come first.
RULES = [
    _r("Security", "Security", ["phish", "suspicious (email|link|login)", "malware", "virus", "ransom", "compromised", "hacked"], 1, 1),
    _r(
        "Account & Access",
        "Service Desk",
        [
            "locked out",
            "lockout",
            "locked",
            "password",
            "can'?t (log|sign) ?in",
            "mfa",
            "authenticator",
            "access to",
            "permission",
            "shared drive",
            "folder access",
        ],
    ),
    _r("Network & VPN", "Network", ["vpn", "wi-?fi", "wireless", "internet", "network", "slow connection", "remote access"]),
    _r("Email & Collaboration", "Service Desk", ["outlook", "email", "mailbox", "teams", "calendar", "onedrive", "sharepoint"]),
    _r("Printing", "Desktop Support", ["print", "plotter", "scanner"]),
    _r(
        "Hardware",
        "Desktop Support",
        ["laptop", "monitor", "dock", "keyboard", "mouse", "screen", "battery", "headset", "won'?t (boot|start|turn on)"],
    ),
    _r(
        "Software",
        "Desktop Support",
        ["install", "autocad", "bluebeam", "arcgis", "sap", "licen[cs]e", "update", "crash", "excel", "software"],
    ),
]

KB = [
    {
        "id": "KB0010",
        "title": "Unlock your account from the self-service portal",
        "category": "Account & Access",
        "keywords": ["locked", "lockout", "unlock"],
        "summary": "After 5 wrong passwords your account locks for 15 minutes. "
        "Use Self-service > Unlock my account to unlock it instantly.",
    },
    {
        "id": "KB0011",
        "title": "Reset a forgotten password",
        "category": "Account & Access",
        "keywords": ["password", "forgot", "expired"],
        "summary": "Request a reset from the portal; a temporary password is issued and you must change it at next sign-in.",
    },
    {
        "id": "KB0012",
        "title": "Set up Microsoft Authenticator for MFA",
        "category": "Account & Access",
        "keywords": ["mfa", "authenticator", "2fa", "new phone"],
        "summary": "New phone? Ask the Service Desk to clear your MFA registration, then re-register at aka.ms/mysecurityinfo.",
    },
    {
        "id": "KB0020",
        "title": "Connect to the VPN from home",
        "category": "Network & VPN",
        "keywords": ["vpn", "remote", "home"],
        "summary": "Open GlobalProtect, connect to vpn.prairieridge.lan and approve the MFA prompt. Requires VPN-Users membership.",
    },
    {
        "id": "KB0021",
        "title": "Office Wi-Fi: PR-Staff vs PR-Guest",
        "category": "Network & VPN",
        "keywords": ["wifi", "wi-fi", "wireless"],
        "summary": "Company laptops join PR-Staff automatically by certificate. Phones and visitors use PR-Guest.",
    },
    {
        "id": "KB0030",
        "title": "Map the Projects drive (P:)",
        "category": "Account & Access",
        "keywords": ["drive", "shared", "projects", "folder", "mapped"],
        "summary": "P: maps by Group Policy for members of FS-Projects-RW. Run gpupdate /force and sign out and back in.",
    },
    {
        "id": "KB0040",
        "title": "Add the large-format plotter",
        "category": "Printing",
        "keywords": ["plotter", "print", "printer"],
        "summary": "Printers deploy by Group Policy. If the plotter is missing, run gpupdate /force and restart the Print Spooler.",
    },
    {
        "id": "KB0050",
        "title": "Outlook keeps asking for a password",
        "category": "Email & Collaboration",
        "keywords": ["outlook", "password", "prompt", "email"],
        "summary": "Clear cached credentials in Credential Manager, then restart Outlook.",
    },
    {
        "id": "KB0060",
        "title": "Request software through the catalog",
        "category": "Software",
        "keywords": ["install", "software", "licence", "license", "autocad", "bluebeam", "arcgis"],
        "summary": "Licensed apps are assigned by group. Use Catalog > Software request; your manager approves it.",
    },
    {
        "id": "KB0070",
        "title": "Report a phishing email",
        "category": "Security",
        "keywords": ["phish", "suspicious", "scam", "link"],
        "summary": "Don't click anything. Use the Report Phishing button in Outlook, then open a Security incident.",
    },
]


def triage(title: str, description: str = "") -> dict:
    text = f"{title} {description}"
    for r in RULES:
        if r.pattern.search(text):
            return {
                "category": r.category,
                "assignment_group": r.group,
                "impact": r.impact,
                "urgency": r.urgency,
                "matched": r.pattern.search(text).group(0),
            }
    return {"category": "General", "assignment_group": "Service Desk", "impact": None, "urgency": None, "matched": None}


def suggest_kb(title: str, description: str = "", limit: int = 3) -> list[dict]:
    words = set(re.findall(r"[a-z0-9-]+", f"{title} {description}".lower()))
    scored = []
    for a in KB:
        score = sum(1 for k in a["keywords"] if k in words or any(w.startswith(k) for w in words))
        if score:
            scored.append((score, a))
    return [a for _, a in sorted(scored, key=lambda x: -x[0])][:limit]


# ---------------------------------------------------------------------- ticket operations
def add_event(s: Session, t: Ticket, actor: str, kind: str, text: str, ts: float | None = None) -> TicketEvent:
    e = TicketEvent(ticket_id=t.id, actor=actor, kind=kind, text=text, ts=ts or time.time())
    s.add(e)
    t.updated_at = e.ts
    return e


def create_ticket(
    s: Session,
    *,
    kind: str,
    title: str,
    description: str = "",
    requester: str | None = None,
    requester_name: str | None = None,
    impact: int | None = None,
    urgency: int | None = None,
    category: str | None = None,
    assignment_group: str | None = None,
    channel: str = "portal",
    parent: Ticket | None = None,
    workflow: str | None = None,
    now: float | None = None,
) -> Ticket:
    now = now or time.time()
    tri = triage(title, description) if kind == "incident" else {}
    impact = impact or tri.get("impact") or 3
    urgency = urgency or tri.get("urgency") or 3
    p = priority(impact, urgency)
    resp, res = SLA[p]
    t = Ticket(
        number=next_number(s, kind),
        kind=kind,
        title=title[:200],
        description=description,
        requester=requester,
        requester_name=requester_name,
        category=category or tri.get("category") or "Request",
        assignment_group=assignment_group or tri.get("assignment_group") or "Service Desk",
        impact=impact,
        urgency=urgency,
        priority=p,
        channel=channel,
        created_at=now,
        updated_at=now,
        response_due=now + resp,
        resolve_due=now + res,
        parent_id=parent.id if parent else None,
        workflow=workflow,
    )
    s.add(t)
    s.flush()
    note = f"Created via {channel}. Priority P{p} ({PRIORITY_NAMES[p]}) from impact {impact} x urgency {urgency}."
    if tri.get("matched"):
        note += f' Auto-triaged to {t.category} / {t.assignment_group} (matched "{tri["matched"]}").'
    add_event(s, t, "beacon", "system", note, ts=now)
    return t


def respond(s: Session, t: Ticket, now: float | None = None) -> None:
    if t.first_response_at is None:
        t.first_response_at = now or time.time()


def set_state(s: Session, t: Ticket, state: str, actor: str, note: str | None = None, now: float | None = None) -> None:
    if state not in STATES:
        raise ValueError(f"unknown state {state}")
    now = now or time.time()
    old = t.state
    if old == state:
        return
    # SLA pauses while on hold (waiting on the customer or a vendor)
    if old == "on_hold" and t.on_hold_since:
        paused = now - t.on_hold_since
        t.resolve_due += paused
        t.on_hold_since = None
    if state == "on_hold":
        t.on_hold_since = now
    if state in ("in_progress", "resolved"):
        respond(s, t, now)
    if state in ("resolved", "closed", "cancelled") and t.resolved_at is None:
        t.resolved_at = now
    if state in OPEN_STATES:
        t.resolved_at = None
    t.state = state
    add_event(s, t, actor, "state", f"State {old.replace('_', ' ')} → {state.replace('_', ' ')}" + (f": {note}" if note else ""), ts=now)


def resolve(s: Session, t: Ticket, actor: str, resolution: str, automated: bool = False, now: float | None = None) -> None:
    t.resolution = resolution
    t.automated = automated
    set_state(s, t, "resolved", actor, resolution, now=now)


def assign(s: Session, t: Ticket, actor: str, assignee: str | None, group: str | None = None) -> None:
    if group and group != t.assignment_group:
        add_event(s, t, actor, "assign", f"Reassigned group {t.assignment_group} → {group}")
        t.assignment_group = group
    if assignee != t.assignee:
        add_event(s, t, actor, "assign", f"Assigned to {assignee}" if assignee else "Unassigned")
        t.assignee = assignee
    if assignee and t.state == "new":
        set_state(s, t, "in_progress", actor)


def sla_status(t: Ticket, now: float | None = None) -> dict:
    now = now or time.time()
    end = t.resolved_at or now
    paused = (now - t.on_hold_since) if (t.on_hold_since and not t.resolved_at) else 0
    due = t.resolve_due + paused
    total = due - t.created_at
    elapsed = end - t.created_at - paused
    pct = max(0.0, min(1.5, elapsed / total)) if total > 0 else 1.0
    breached = end > due
    response_breached = t.kind != "task" and (t.first_response_at or t.resolved_at or now) > t.response_due
    return {
        "due": due,
        "remaining": due - end,
        "pct": round(pct, 4),
        "breached": breached,
        "paused": bool(paused),
        "response_breached": response_breached,
    }


def ticket_dict(t: Ticket, now: float | None = None, events: bool = False) -> dict:
    d = {
        k: getattr(t, k)
        for k in (
            "id",
            "number",
            "kind",
            "title",
            "description",
            "requester",
            "requester_name",
            "category",
            "impact",
            "urgency",
            "priority",
            "state",
            "assignment_group",
            "assignee",
            "channel",
            "created_at",
            "updated_at",
            "first_response_at",
            "resolved_at",
            "resolution",
            "automated",
            "parent_id",
            "run_id",
            "workflow",
        )
    }
    d["priority_name"] = PRIORITY_NAMES[t.priority]
    d["sla"] = sla_status(t, now)
    if events:
        d["events"] = [{"ts": e.ts, "actor": e.actor, "kind": e.kind, "text": e.text} for e in t.events]
        d["kb"] = suggest_kb(t.title, t.description) if t.kind == "incident" else []
    return d
