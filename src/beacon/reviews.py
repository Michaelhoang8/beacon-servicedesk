"""Access reviews (user access certification).

Every quarter, auditors want proof that someone looked at who holds sensitive access and either
confirmed it or took it away. A campaign snapshots the members of the chosen AD groups and
gives each membership to one reviewer:

* the group's owner (org.yaml `group_owners`), because they know who should be in it;
* otherwise the person's manager;
* never the person themselves: if they'd be reviewing their own access, it goes to their
  manager, and failing that to the IT manager.

Reviewers keep or revoke each line; a revoke needs a reason. Closing the campaign removes revoked
access in AD (and in cloud apps over SCIM), optionally revokes anything nobody reviewed, records
everything on a request ticket and leaves a CSV the auditors can keep.
"""

from __future__ import annotations

import csv
import io
import time

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import itsm
from .directory import Directory, DirectoryError
from .models import AccessReview, ReviewItem, Ticket
from .workflows import ORG, Engine

DEFAULT_GROUPS = sorted(set(ORG["group_owners"]) | {"IT-Helpdesk-Operators", "VPN-Users"})
FALLBACK_REVIEWER = "jnakamura"  # IT manager


class ReviewError(Exception):
    pass


def reviewer_for(user, group: str) -> tuple[str, str]:
    owner = ORG["group_owners"].get(group)
    if owner and owner != user.sam:
        return owner, "owner"
    if user.manager and user.manager != user.sam:
        return user.manager, "manager"
    return FALLBACK_REVIEWER if user.sam != FALLBACK_REVIEWER else "aokafor", "fallback"


def start(s: Session, d: Directory, name: str, created_by: str, groups: list[str] | None = None, due_days: int = 14) -> AccessReview:
    groups = groups or DEFAULT_GROUPS
    unknown = [g for g in groups if g not in ORG["groups"]]
    if unknown:
        raise ReviewError(f"unknown groups: {', '.join(unknown)}")
    r = AccessReview(name=name, groups=groups, created_by=created_by, due_at=time.time() + due_days * 86400)
    s.add(r)
    for g in groups:
        for u in d.group_member_users(g):
            if not u.enabled:  # disabled accounts are the hygiene report's job; nothing to certify
                continue
            reviewer, why = reviewer_for(u, g)
            r.items.append(
                ReviewItem(
                    user=u.sam,
                    user_name=u.display_name,
                    title=u.title,
                    department=u.department,
                    group=g,
                    reviewer=reviewer,
                    reviewer_reason=why,
                    last_logon=u.last_logon,
                )
            )
    if not r.items:
        raise ReviewError("nobody holds the chosen access, so there is nothing to review")
    s.flush()
    return r


def decide(s: Session, item_id: int, reviewer: str, decision: str, reason: str | None) -> ReviewItem:
    it = s.get(ReviewItem, item_id)
    if it is None:
        raise ReviewError("no such review item")
    review = s.get(AccessReview, it.review_id)
    if review.state != "open":
        raise ReviewError("this review is closed")
    if reviewer != it.reviewer:
        raise PermissionError(f"only {it.reviewer} can review this access")
    if decision not in ("keep", "revoke"):
        raise ReviewError("decision must be keep or revoke")
    if decision == "revoke" and not (reason or "").strip():
        raise ReviewError("say why the access should be removed")
    it.decision, it.reason, it.decided_at = decision, (reason or "").strip() or None, time.time()
    return it


def close(s: Session, eng: Engine, review_id: int, actor: str, revoke_unreviewed: bool = False) -> dict:
    r = s.get(AccessReview, review_id)
    if r is None:
        raise ReviewError("no such review")
    if r.state != "open":
        raise ReviewError("already closed")
    d = eng.directory
    t = itsm.create_ticket(
        s,
        kind="request",
        title=f"Access review closed: {r.name}",
        requester=actor,
        requester_name=actor,
        category="Account & Access",
        assignment_group="Service Desk",
        description=f"{len(r.items)} memberships reviewed",
    )
    counts = {"kept": 0, "revoked": 0, "unreviewed": 0, "failed": 0}
    touched: set[str] = set()
    for it in r.items:
        revoke = it.decision == "revoke" or (it.decision == "pending" and revoke_unreviewed)
        if not revoke:
            if it.decision == "keep":
                counts["kept"] += 1
                it.outcome = "kept"
            else:
                counts["unreviewed"] += 1
                it.outcome = "not reviewed; left in place and flagged"
            continue
        try:
            removed = d.remove_from_groups(it.user, [it.group])
            it.outcome = f"removed from {it.group}" if removed else f"was no longer in {it.group}"
            if it.decision == "pending":
                it.outcome += " (not reviewed in time)"
            counts["revoked"] += 1
            touched.add(it.user)
            itsm.add_event(s, t, "beacon", "automation", f"{it.user}: {it.outcome} ({it.reason or 'no review'})")
        except DirectoryError as e:
            counts["failed"] += 1
            it.outcome = f"FAILED: {e}"
            itsm.add_event(s, t, "beacon", "automation", f"{it.user}: could not remove {it.group}: {e}")
    for sam in sorted(touched):  # cloud apps follow AD
        for app in eng.apps.values():
            try:
                res = app.sync_user(d, sam)
                itsm.add_event(s, t, "beacon", "automation", f"{res['app']} for {sam}: {', '.join(res['actions'])}")
            except Exception as e:  # noqa: BLE001 - recorded on the ticket, the review still closes
                itsm.add_event(s, t, "beacon", "automation", f"{app.name} for {sam}: {e}")
    r.state, r.closed_at, r.closed_by, r.ticket_id = "closed", time.time(), actor, t.id
    summary = f"{counts['kept']} kept, {counts['revoked']} revoked, {counts['unreviewed']} not reviewed" + (
        f", {counts['failed']} failed" if counts["failed"] else ""
    )
    if counts["failed"]:
        itsm.add_event(s, t, "beacon", "work_note", "Some removals failed; fix them by hand. " + summary)
    else:
        itsm.resolve(s, t, "beacon", summary, automated=True)
    eng.changed()
    return {**counts, "ticket": t.number, "summary": summary}


def review_dict(r: AccessReview, items: bool = False, now: float | None = None) -> dict:
    now = now or time.time()
    states = [i.decision for i in r.items]
    out = {
        "id": r.id,
        "name": r.name,
        "groups": r.groups,
        "state": r.state,
        "created_by": r.created_by,
        "created_at": r.created_at,
        "due_at": r.due_at,
        "overdue": r.state == "open" and now > r.due_at,
        "closed_at": r.closed_at,
        "total": len(states),
        "kept": states.count("keep"),
        "revoked": states.count("revoke"),
        "pending": states.count("pending"),
        "reviewers": sorted({i.reviewer for i in r.items}),
    }
    if items:
        out["items"] = [item_dict(i) for i in r.items]
    return out


def item_dict(i: ReviewItem) -> dict:
    return {
        k: getattr(i, k)
        for k in (
            "id",
            "review_id",
            "user",
            "user_name",
            "title",
            "department",
            "group",
            "reviewer",
            "reviewer_reason",
            "last_logon",
            "decision",
            "reason",
            "decided_at",
            "outcome",
        )
    }


def evidence_csv(s: Session, r: AccessReview) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(
        ["review", "user", "name", "department", "group", "reviewer", "why_reviewer", "decision", "reason", "decided_utc", "outcome"]
    )
    for i in r.items:
        decided = time.strftime("%Y-%m-%d %H:%M", time.gmtime(i.decided_at)) if i.decided_at else ""
        w.writerow(
            [
                r.name,
                i.user,
                i.user_name,
                i.department or "",
                i.group,
                i.reviewer,
                i.reviewer_reason,
                i.decision,
                i.reason or "",
                decided,
                i.outcome or "",
            ]
        )
    t = s.get(Ticket, r.ticket_id) if r.ticket_id else None
    if t:
        w.writerow([])
        w.writerow(["closed by", r.closed_by, "ticket", t.number])
    return buf.getvalue()


def for_reviewer(s: Session, reviewer: str) -> list[dict]:
    q = select(ReviewItem).join(AccessReview).where(AccessReview.state == "open", ReviewItem.reviewer == reviewer)
    return [item_dict(i) for i in s.scalars(q.order_by(ReviewItem.group, ReviewItem.user_name))]
