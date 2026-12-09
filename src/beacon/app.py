"""Beacon service desk: REST API + agent console + self-service portal."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import time
from collections import Counter as Tally
from contextlib import asynccontextmanager
from importlib import resources

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from . import itsm
from .directory import DEPARTMENTS, Directory, DirectoryError
from .models import Approval, Asset, Ticket, WorkflowRun, make_engine, session_factory
from .workflows import ORG, Engine, WorkflowError, run_dict

log = logging.getLogger("beacon")


class NewIncident(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = ""
    requester: str
    impact: int | None = Field(default=None, ge=1, le=3)
    urgency: int | None = Field(default=None, ge=1, le=3)
    channel: str = "portal"


class CatalogRequest(BaseModel):
    requester: str
    inputs: dict = {}


class Comment(BaseModel):
    actor: str
    text: str = Field(min_length=1)
    internal: bool = False


class Update(BaseModel):
    actor: str
    state: str | None = None
    assignee: str | None = None
    assignment_group: str | None = None
    resolution: str | None = None


class Decision(BaseModel):
    approver: str
    approve: bool
    comment: str | None = None


class AssetReport(BaseModel):
    hostname: str
    serial: str | None = None
    model: str | None = None
    os: str | None = None
    os_version: str | None = None
    cpu: str | None = None
    ram_gb: float | None = None
    disk_total_gb: float | None = None
    disk_free_gb: float | None = None
    uptime_days: float | None = None
    encrypted: bool | None = None
    antivirus: bool | None = None
    assigned_to: str | None = None


def asset_dict(a: Asset) -> dict:
    d = {
        c: getattr(a, c)
        for c in (
            "id",
            "hostname",
            "serial",
            "model",
            "os",
            "os_version",
            "cpu",
            "ram_gb",
            "disk_total_gb",
            "disk_free_gb",
            "uptime_days",
            "encrypted",
            "antivirus",
            "assigned_to",
            "last_seen",
            "source",
        )
    }
    issues = []
    if a.os and "Windows 10" in a.os:
        issues.append("Windows 10 is out of support")
    if a.encrypted is False:
        issues.append("Disk not encrypted (BitLocker off)")
    if a.antivirus is False:
        issues.append("Antivirus not running")
    if a.disk_total_gb and a.disk_free_gb is not None and a.disk_free_gb / a.disk_total_gb < 0.1:
        issues.append("Less than 10% disk free")
    if a.uptime_days and a.uptime_days > 30:
        issues.append(f"Not restarted in {int(a.uptime_days)} days (patches pending)")
    d["issues"] = issues
    d["compliant"] = not issues
    return d


def create_app(
    directory: Directory | None = None, database_url: str | None = None, step_delay: float | None = None, start_engine: bool = True
) -> FastAPI:
    engine_db = make_engine(database_url)
    sessions = session_factory(engine_db)
    directory = directory if directory is not None else Directory()
    wf = Engine(sessions, directory, step_delay=step_delay)
    api_key = os.environ.get("BEACON_API_KEY")

    @asynccontextmanager
    async def lifespan(app):
        if start_engine:
            wf.start()
        yield
        wf.stop()

    app = FastAPI(title="Beacon service desk", lifespan=lifespan)
    app.state.engine = wf
    app.state.sessions = sessions
    app.state.directory = directory

    def require_key(x_api_key: str | None = Header(default=None)):
        if api_key and not (x_api_key and hmac.compare_digest(x_api_key, api_key)):
            raise HTTPException(401, "missing or invalid X-Api-Key")

    def display_name(sam: str) -> str:
        try:
            return directory.get_user(sam).display_name
        except DirectoryError:
            return sam

    # ------------------------------------------------------------------ pages
    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def console():
        return resources.files("beacon").joinpath("static/console.html").read_text()

    @app.get("/portal", response_class=HTMLResponse, include_in_schema=False)
    def portal():
        return resources.files("beacon").joinpath("static/portal.html").read_text()

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "directory": directory.ping()}

    # ------------------------------------------------------------------ meta + live updates
    @app.get("/api/meta")
    def meta():
        return {
            "company": ORG["company"],
            "departments": DEPARTMENTS,
            "groups": ORG["groups"],
            "role_groups": ORG["role_groups"],
            "catalog": [w.public() for w in wf.catalog.values()],
            "priorities": itsm.PRIORITY_NAMES,
            "sla": {p: {"response": r, "resolve": x} for p, (r, x) in itsm.SLA.items()},
            "assignment_groups": ["Service Desk", "Desktop Support", "Network", "Security", "Automation"],
        }

    @app.get("/api/stream")
    async def stream(request: Request):
        async def gen():
            last = -1
            while not await request.is_disconnected():
                if wf.version != last:
                    last = wf.version
                    yield f"data: {json.dumps({'version': last, 'ts': time.time()})}\n\n"
                await asyncio.sleep(0.4)

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/api/kb")
    def kb(q: str = ""):
        return itsm.suggest_kb(q, limit=5) if q.strip() else itsm.KB

    @app.get("/api/triage")
    def triage(title: str, description: str = ""):
        t = itsm.triage(title, description)
        imp, urg = t["impact"] or 3, t["urgency"] or 3
        return {**t, "priority": itsm.priority(imp, urg), "kb": itsm.suggest_kb(title, description)}

    # ------------------------------------------------------------------ tickets
    @app.get("/api/tickets")
    def tickets(state: str = "open", kind: str | None = None, requester: str | None = None, limit: int = 200):
        with sessions() as s:
            q = select(Ticket)
            if state == "open":
                q = q.where(Ticket.state.in_(itsm.OPEN_STATES))
            elif state != "all":
                q = q.where(Ticket.state == state)
            if kind:
                q = q.where(Ticket.kind == kind)
            if requester:
                q = q.where(Ticket.requester == requester)
            rows = s.scalars(q.order_by(Ticket.created_at.desc()).limit(limit)).all()
            now = time.time()
            out = [itsm.ticket_dict(t, now) for t in rows]
        if state == "open":
            out.sort(key=lambda t: (t["priority"], t["sla"]["remaining"]))
        return out

    @app.post("/api/tickets", status_code=201)
    def new_incident(body: NewIncident):
        with sessions() as s:
            t = itsm.create_ticket(
                s,
                kind="incident",
                title=body.title,
                description=body.description,
                requester=body.requester,
                requester_name=display_name(body.requester),
                impact=body.impact,
                urgency=body.urgency,
                channel=body.channel,
            )
            s.commit()
            d = itsm.ticket_dict(t, events=True)
        wf.changed()
        return d

    def _ticket(s, number: str) -> Ticket:
        t = s.scalar(select(Ticket).where(Ticket.number == number))
        if t is None:
            raise HTTPException(404, "no such ticket")
        return t

    @app.get("/api/tickets/{number}")
    def ticket(number: str):
        with sessions() as s:
            t = _ticket(s, number)
            d = itsm.ticket_dict(t, events=True)
            d["children"] = [itsm.ticket_dict(c) for c in s.scalars(select(Ticket).where(Ticket.parent_id == t.id))]
            if t.parent_id:
                d["parent"] = s.get(Ticket, t.parent_id).number
            if t.run_id:
                run = s.get(WorkflowRun, t.run_id)
                d["run"] = run_dict(run, list(s.scalars(select(Approval).where(Approval.run_id == run.id))), wf.catalog.get(run.workflow))
            return d

    @app.post("/api/tickets/{number}/comments")
    def comment(number: str, body: Comment):
        with sessions() as s:
            t = _ticket(s, number)
            itsm.add_event(s, t, body.actor, "work_note" if body.internal else "comment", body.text)
            if body.actor != t.requester:
                itsm.respond(s, t)
            s.commit()
        wf.changed()
        return {"ok": True}

    @app.patch("/api/tickets/{number}")
    def update(number: str, body: Update):
        with sessions() as s:
            t = _ticket(s, number)
            try:
                if body.assignee is not None or body.assignment_group:
                    itsm.assign(s, t, body.actor, body.assignee or t.assignee, body.assignment_group)
                if body.state == "resolved":
                    itsm.resolve(s, t, body.actor, body.resolution or "Resolved")
                elif body.state:
                    itsm.set_state(s, t, body.state, body.actor)
            except ValueError as e:
                raise HTTPException(422, str(e)) from e
            s.commit()
        wf.changed()
        wf.wake()  # a resolved task may unblock a workflow
        return ticket(number)

    # ------------------------------------------------------------------ catalog + workflows
    @app.get("/api/catalog")
    def catalog():
        return [w.public() for w in wf.catalog.values()]

    @app.post("/api/catalog/{item}", status_code=201)
    def order(item: str, body: CatalogRequest, _=Depends(require_key)):
        try:
            t, run = wf.request(item, body.inputs, body.requester, display_name(body.requester))
        except WorkflowError as e:
            raise HTTPException(422, str(e)) from e
        return {"ticket": t.number, "run": run.id}

    @app.get("/api/runs")
    def runs(limit: int = 30, requester: str | None = None):
        with sessions() as s:
            q = select(WorkflowRun).order_by(WorkflowRun.created_at.desc()).limit(limit)
            if requester:
                q = q.where(WorkflowRun.requester == requester)
            out = []
            for r in s.scalars(q):
                d = run_dict(r, list(s.scalars(select(Approval).where(Approval.run_id == r.id))), wf.catalog.get(r.workflow))
                d["ticket"] = s.get(Ticket, r.ticket_id).number
                out.append(d)
            return out

    @app.get("/api/runs/{run_id}/secret")
    def secret(run_id: int, requester: str):
        """One-time handover of a temporary password to the person who asked for it (lab stand-in for a secure message)."""
        with sessions() as s:
            run = s.get(WorkflowRun, run_id)
            if run is None:
                raise HTTPException(404, "no such run")
            allowed = {run.requester, run.inputs.get("manager")}
            if requester not in allowed:
                raise HTTPException(403, "not your request")
        return {"secrets": wf.take_secrets(run_id)}

    @app.get("/api/approvals")
    def approvals(approver: str | None = None, state: str = "pending"):
        with sessions() as s:
            q = select(Approval).where(Approval.state == state)
            if approver:
                q = q.where(Approval.approver == approver)
            out = []
            for a in s.scalars(q.order_by(Approval.created_at)):
                run = s.get(WorkflowRun, a.run_id)
                t = s.get(Ticket, run.ticket_id)
                out.append(
                    {
                        "id": a.id,
                        "approver": a.approver,
                        "summary": a.summary,
                        "ticket": t.number,
                        "title": t.title,
                        "requester": run.requester,
                        "created_at": a.created_at,
                        "workflow": run.workflow,
                    }
                )
            return out

    @app.post("/api/approvals/{approval_id}")
    def decide(approval_id: int, body: Decision):
        try:
            a = wf.decide(approval_id, body.approver, body.approve, body.comment)
        except PermissionError as e:
            raise HTTPException(403, str(e)) from e
        except WorkflowError as e:
            raise HTTPException(409, str(e)) from e
        return {"id": a.id, "state": a.state}

    @app.get("/api/outbox")
    def outbox(limit: int = 30):
        return list(reversed(wf.outbox[-limit:]))

    # ------------------------------------------------------------------ directory
    def _dir(fn, *a, **k):
        try:
            return fn(*a, **k)
        except DirectoryError as e:
            raise HTTPException(404 if "no such" in str(e) else 409, str(e)) from e

    @app.get("/api/directory/tree")
    def tree():
        return _dir(directory.tree)

    @app.get("/api/directory/users")
    def users(q: str = ""):
        return [u.to_dict() for u in _dir(directory.find_users, q)]

    @app.get("/api/directory/users/{sam}")
    def user(sam: str):
        u = _dir(directory.get_user, sam).to_dict()
        with sessions() as s:
            u["tickets"] = [
                itsm.ticket_dict(t)
                for t in s.scalars(select(Ticket).where(Ticket.requester == sam).order_by(Ticket.created_at.desc()).limit(8))
            ]
            u["devices"] = [asset_dict(a) for a in s.scalars(select(Asset).where(Asset.assigned_to == sam))]
        return u

    @app.post("/api/directory/users/{sam}/{action}")
    def user_action(sam: str, action: str, actor: str = "nhaddad", ticket: str | None = None):
        result: dict = {}
        if action == "unlock":
            _dir(directory.unlock, sam)
        elif action == "reset-password":
            result["temporary_password"] = _dir(directory.reset_password, sam)
        elif action == "disable":
            _dir(directory.set_enabled, sam, False)
        elif action == "enable":
            _dir(directory.set_enabled, sam, True)
        else:
            raise HTTPException(404, "unknown action")
        note = {
            "unlock": "Unlocked account",
            "reset-password": "Reset password (change required at next sign-in)",
            "disable": "Disabled account",
            "enable": "Enabled account",
        }[action]
        if ticket:
            with sessions() as s:
                t = _ticket(s, ticket)
                itsm.add_event(s, t, actor, "work_note", f"{note} for {sam} in Active Directory")
                itsm.respond(s, t)
                s.commit()
        wf.changed()
        return {**directory.get_user(sam).to_dict(), **result}

    @app.get("/api/directory/groups")
    def groups():
        return _dir(directory.groups)

    @app.get("/api/directory/health")
    def health():
        return _dir(directory.health_report)

    # ------------------------------------------------------------------ assets (fed by the PowerShell agent)
    @app.get("/api/assets")
    def assets():
        with sessions() as s:
            return [asset_dict(a) for a in s.scalars(select(Asset).order_by(Asset.hostname))]

    @app.post("/api/assets", status_code=201)
    def report_asset(body: AssetReport, _=Depends(require_key)):
        with sessions() as s:
            a = s.scalar(select(Asset).where(Asset.hostname == body.hostname)) or Asset(hostname=body.hostname)
            for k, v in body.model_dump().items():
                if v is not None:
                    setattr(a, k, v)
            a.last_seen = time.time()
            a.source = "agent"
            s.add(a)
            s.commit()
            d = asset_dict(a)
        wf.changed()
        return d

    # ------------------------------------------------------------------ dashboard numbers
    @app.get("/api/stats")
    def stats(days: int = 14):
        now = time.time()
        since = now - days * 86400
        with sessions() as s:
            rows = s.scalars(select(Ticket).where(Ticket.created_at >= since, Ticket.kind != "task")).all()
            open_ = s.scalars(select(Ticket).where(Ticket.state.in_(itsm.OPEN_STATES))).all()
            runs = s.scalars(select(WorkflowRun).where(WorkflowRun.created_at >= since)).all()
            pending = len(s.scalars(select(Approval).where(Approval.state == "pending")).all())
            automation = {
                "runs": len(runs),
                "zero_touch": sum(
                    1 for r in runs if r.state == "completed" and not any(x.type == "task" and x.state == "done" for x in r.steps)
                ),
                "completed": sum(1 for r in runs if r.state == "completed"),
                "failed": sum(1 for r in runs if r.state == "failed"),
                "waiting": sum(1 for r in runs if r.state == "waiting"),
            }
        resolved = [t for t in rows if t.resolved_at]
        met = [t for t in resolved if not itsm.sla_status(t, now)["breached"]]
        by_day = Tally(time.strftime("%Y-%m-%d", time.localtime(t.created_at)) for t in rows)
        days_list = [time.strftime("%Y-%m-%d", time.localtime(now - i * 86400)) for i in range(days - 1, -1, -1)]
        mttr = [((t.resolved_at - t.created_at) / 3600) for t in resolved if t.kind == "incident"]
        open_inc = [t for t in open_ if t.kind != "task"]
        return {
            "open": len(open_inc),
            "open_tasks": len([t for t in open_ if t.kind == "task"]),
            "breaching": sum(1 for t in open_inc if itsm.sla_status(t, now)["breached"]),
            "at_risk": sum(1 for t in open_inc if 0.75 <= itsm.sla_status(t, now)["pct"] < 1),
            "unassigned": sum(1 for t in open_inc if not t.assignee and t.kind == "incident"),
            "sla_met_pct": round(100 * len(met) / len(resolved), 1) if resolved else 100.0,
            "mttr_hours": round(sum(mttr) / len(mttr), 1) if mttr else 0,
            "automation": automation,
            "pending_approvals": pending,
            "by_day": [{"day": d, "count": by_day.get(d, 0)} for d in days_list],
            "by_category": Tally(t.category for t in rows).most_common(),
            "by_priority": {p: sum(1 for t in open_inc if t.priority == p) for p in (1, 2, 3, 4)},
        }

    return app


def main() -> None:
    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    uvicorn.run(create_app(), host=os.environ.get("HOST", "0.0.0.0"), port=int(os.environ.get("PORT", "8000")), log_level="warning")


if __name__ == "__main__":
    main()
