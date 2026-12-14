"""Low-code workflow engine: catalog items are YAML (form + steps), executed against AD and the ticket system.

Step types:
  approval          pause until the approver approves (or rejects, which ends the request)
  task              open a child TASK ticket for a team and wait until it is resolved
  ad.create_user    ad.add_groups  ad.remove_groups  ad.disable  ad.enable  ad.move  ad.set
  ad.reset_password ad.unlock      ad.check
  notify            send a message (recorded in the outbox and on the ticket)
Every value is a Jinja template rendered against the form inputs, `steps.<id>` outputs, `org`, `requester`,
`requester_manager` and `ticket`. A step with `when:` that renders false is skipped.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from jinja2 import StrictUndefined
from jinja2.nativetypes import NativeEnvironment
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from . import itsm, m365
from .directory import Directory, DirectoryError
from .m365 import GraphError, Person
from .models import Approval, StepRun, Ticket, WorkflowRun
from .scim import ScimError, apps_from_org

log = logging.getLogger("beacon.workflows")
CATALOG_DIR = Path(__file__).with_name("catalog")
ORG = yaml.safe_load(Path(__file__).with_name("org.yaml").read_text())
_env = NativeEnvironment(undefined=StrictUndefined)


class WorkflowError(Exception):
    pass


@dataclass
class Workflow:
    id: str
    name: str
    description: str
    steps: list[dict]
    form: list[dict] = field(default_factory=list)
    title: str = "{{ name }}"
    icon: str = "box"
    color: list[str] = field(default_factory=lambda: ["#7c5cff", "#3ad1ff"])
    category: str = "Request"
    audience: str = "everyone"

    def public(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "form": self.form,
            "icon": self.icon,
            "color": self.color,
            "category": self.category,
            "audience": self.audience,
            "steps": [{"id": s["id"], "name": s["name"], "type": s["type"]} for s in self.steps],
        }


def load_catalog(path: Path = CATALOG_DIR) -> dict[str, Workflow]:
    out = {}
    for f in sorted(path.glob("*.yaml")):
        d = yaml.safe_load(f.read_text())
        wf = Workflow(**d)
        ids = [s["id"] for s in wf.steps]
        if len(ids) != len(set(ids)):
            raise WorkflowError(f"{f.name}: duplicate step ids")
        for s in wf.steps:
            if s["type"] not in HANDLERS:
                raise WorkflowError(f"{f.name}: unknown step type {s['type']}")
        out[wf.id] = wf
    return out


def render(value, ctx: dict):
    if isinstance(value, str):
        if "{{" not in value:
            return value
        return _env.from_string(value).render(**ctx)
    if isinstance(value, list):
        return [render(v, ctx) for v in value]
    if isinstance(value, dict):
        return {k: render(v, ctx) for k, v in value.items()}
    return value


def _truthy(v) -> bool:
    if isinstance(v, str):
        return v.strip().lower() not in ("", "false", "0", "no", "none")
    return bool(v)


# ---------------------------------------------------------------------- step handlers
# Each returns (state, output, detail). state: done | waiting | rejected


def h_approval(eng: Engine, s: Session, run: WorkflowRun, sr: StepRun, spec: dict, ctx: dict):
    existing = s.scalar(select(Approval).where(Approval.run_id == run.id, Approval.step_id == sr.step_id))
    if existing is None:
        approver = render(spec["approver"], ctx)
        if not approver:
            raise WorkflowError("no approver could be determined")
        a = Approval(run_id=run.id, step_id=sr.step_id, approver=approver, summary=render(spec.get("summary", ""), ctx))
        s.add(a)
        return "waiting", {"approver": approver}, f"Waiting for {approver}"
    if existing.state == "approved":
        return (
            "done",
            {"approver": existing.approver},
            f"Approved by {existing.approver}" + (f": {existing.comment}" if existing.comment else ""),
        )
    if existing.state == "rejected":
        return (
            "rejected",
            {"approver": existing.approver},
            f"Rejected by {existing.approver}" + (f": {existing.comment}" if existing.comment else ""),
        )
    return "waiting", {"approver": existing.approver}, f"Waiting for {existing.approver}"


def h_task(eng: Engine, s: Session, run: WorkflowRun, sr: StepRun, spec: dict, ctx: dict):
    out = run.outputs.get(sr.step_id) or {}
    parent = s.get(Ticket, run.ticket_id)
    if not out.get("task"):
        w = render(spec.get("with", {}), ctx)
        t = itsm.create_ticket(
            s,
            kind="task",
            title=w["title"],
            description=f"Part of {parent.number}: {parent.title}",
            requester=run.requester,
            requester_name=parent.requester_name,
            impact=2,
            urgency=2,
            category=parent.category,
            assignment_group=w.get("group", "Service Desk"),
            parent=parent,
            channel="workflow",
        )
        itsm.add_event(s, parent, "beacon", "automation", f"Opened {t.number} for {t.assignment_group}: {t.title}")
        return "waiting", {"task": t.number}, f"{t.number} open for {t.assignment_group}"
    t = s.scalar(select(Ticket).where(Ticket.number == out["task"]))
    if t.state in ("resolved", "closed"):
        return "done", out, f"{t.number} completed by {t.assignee or t.assignment_group}"
    if t.state == "cancelled":
        return "rejected", out, f"{t.number} was cancelled"
    return "waiting", out, f"{t.number} open for {t.assignment_group}"


def _ad(eng: Engine) -> Directory:
    if eng.directory is None:
        raise WorkflowError("no directory configured")
    return eng.directory


def h_create_user(eng, s, run, sr, spec, ctx):
    w = render(spec["with"], ctx)
    user, pw = _ad(eng).create_user(w["first"], w["last"], w["department"], w.get("title", ""), w.get("manager"))
    eng.deliver_secret(run, user.sam, pw)
    return (
        "done",
        {"sam": user.sam, "dn": user.dn, "upn": f"{user.sam}@{_ad(eng).cfg.domain}"},
        (f"Created {user.sam} in {user.ou.split(',')[0][3:]} OU (must change password at first sign-in)"),
    )


def h_add_groups(eng, s, run, sr, spec, ctx):
    w = render(spec["with"], ctx)
    groups = [g for g in w["groups"] if g]
    added = _ad(eng).add_to_groups(w["user"], groups)
    return "done", {"added": added}, f"Added to {', '.join(added) or 'nothing new'}"


def h_remove_groups(eng, s, run, sr, spec, ctx):
    w = render(spec["with"], ctx)
    removed = _ad(eng).remove_from_groups(w["user"], w.get("groups"))
    return "done", {"removed": removed}, f"Removed from {len(removed)} groups: {', '.join(removed)}" if removed else "No groups to remove"


def h_disable(eng, s, run, sr, spec, ctx):
    w = render(spec["with"], ctx)
    _ad(eng).set_enabled(w["user"], False)
    return "done", {}, f"Disabled {w['user']}"


def h_enable(eng, s, run, sr, spec, ctx):
    w = render(spec["with"], ctx)
    _ad(eng).set_enabled(w["user"], True)
    return "done", {}, f"Enabled {w['user']}"


def h_move(eng, s, run, sr, spec, ctx):
    w = render(spec["with"], ctx)
    u = _ad(eng).move(w["user"], *w["ou"])
    return "done", {"dn": u.dn}, f"Moved to {' / '.join(w['ou'])}"


def h_set(eng, s, run, sr, spec, ctx):
    w = render(spec["with"], ctx)
    _ad(eng).set_attributes(w["user"], **w["attrs"])
    return "done", {}, "Updated " + ", ".join(f"{k}" for k in w["attrs"])


def h_reset(eng, s, run, sr, spec, ctx):
    w = render(spec["with"], ctx)
    pw = _ad(eng).reset_password(w["user"])
    eng.deliver_secret(run, w["user"], pw)
    return "done", {}, "Temporary password issued; change required at next sign-in"


def h_unlock(eng, s, run, sr, spec, ctx):
    w = render(spec["with"], ctx)
    _ad(eng).unlock(w["user"])
    return "done", {}, f"Unlocked {w['user']}"


def h_check(eng, s, run, sr, spec, ctx):
    w = render(spec["with"], ctx)
    u = _ad(eng).get_user(w["user"])
    expect = w["expect"]
    ok = {"locked": u.locked, "enabled": u.enabled, "disabled": not u.enabled}[expect]
    if not ok:
        raise WorkflowError(f"{u.sam} is not {expect}")
    return (
        "done",
        {},
        f"{u.sam} is {expect} ({u.bad_password_count} bad password attempts)" if expect == "locked" else f"{u.sam} is {expect}",
    )


def h_notify(eng, s, run, sr, spec, ctx):
    w = render(spec["with"], ctx)
    msg = {"ts": time.time(), "to": w["to"], "subject": w["subject"], "body": w.get("body", ""), "run": run.id}
    eng.outbox.append(msg)
    t = s.get(Ticket, run.ticket_id)
    itsm.add_event(s, t, "beacon", "email", f"Email to {w['to']}: {w['subject']}")
    return "done", {}, f"Emailed {w['to']}: {w['subject']}"


def h_scim_sync(eng, s, run, sr, spec, ctx):
    w = render(spec["with"], ctx)
    app = eng.apps.get(w["app"])
    if app is None:
        return "done", {"skipped": True}, f"{w['app']} is not connected (no SCIM URL and token); skipped"
    try:
        res = app.sync_user(_ad(eng), w["user"])
    except ScimError as e:
        raise WorkflowError(f"{w['app']}: {e}") from e
    return "done", res, f"{res['app']}: {', '.join(res['actions']) or 'already up to date'}"


def h_m365_sync(eng, s, run, sr, spec, ctx):
    w = render(spec["with"], ctx)
    if eng.m365 is None:
        return "done", {"skipped": True}, "Microsoft 365 is not connected here (no AZURE_* settings); skipped"
    try:
        res = eng.m365().sync_user(Person.from_ad(_ad(eng).get_user(w["user"])))
    except (GraphError, RuntimeError) as e:
        raise WorkflowError(f"Microsoft 365: {e}") from e
    return "done", res, f"Microsoft 365: {', '.join(res['actions'])}"


HANDLERS = {
    "approval": h_approval,
    "task": h_task,
    "notify": h_notify,
    "ad.create_user": h_create_user,
    "ad.add_groups": h_add_groups,
    "ad.remove_groups": h_remove_groups,
    "ad.disable": h_disable,
    "ad.enable": h_enable,
    "ad.move": h_move,
    "ad.set": h_set,
    "ad.reset_password": h_reset,
    "ad.unlock": h_unlock,
    "ad.check": h_check,
    "scim.sync": h_scim_sync,
    "m365.sync": h_m365_sync,
}
WAITING_TYPES = {"approval", "task"}


# ---------------------------------------------------------------------- engine
class Engine:
    def __init__(
        self,
        sessions: sessionmaker[Session],
        directory: Directory | None,
        catalog: dict[str, Workflow] | None = None,
        step_delay: float | None = None,
    ):
        self.sessions = sessions
        self.directory = directory
        self.catalog = catalog or load_catalog()
        self.step_delay = float(os.environ.get("BEACON_STEP_DELAY", "0.8")) if step_delay is None else step_delay
        self.apps = apps_from_org(ORG)  # cloud apps provisioned over SCIM
        self.m365 = m365.connect if m365.configured() else None  # Microsoft 365 tenant, when connected
        self.outbox: list[dict] = []
        self.secrets: dict[int, list[dict]] = {}  # run id -> one-time secrets (never stored in the database)
        self.version = 0  # bumped on every change; the UI listens for it
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.lock = threading.RLock()

    # -------------------------------------------------- public API
    def changed(self) -> None:
        self.version += 1

    def deliver_secret(self, run: WorkflowRun, user: str, password: str) -> None:
        self.secrets.setdefault(run.id, []).append({"user": user, "password": password, "ts": time.time()})

    def take_secrets(self, run_id: int) -> list[dict]:
        return self.secrets.pop(run_id, [])

    def manager_of(self, sam: str) -> str | None:
        if not self.directory:
            return None
        try:
            mgr = self.directory.get_user(sam).manager
        except DirectoryError:
            return None
        if not mgr:
            return None
        found = [u for u in self.directory.find_users(mgr) if u.display_name == mgr]
        return found[0].sam if found else None

    def request(
        self, workflow_id: str, inputs: dict, requester: str, requester_name: str | None = None, channel: str = "portal"
    ) -> tuple[Ticket, WorkflowRun]:
        wf = self.catalog.get(workflow_id)
        if wf is None:
            raise WorkflowError(f"unknown catalog item {workflow_id}")
        clean = {}
        for f in wf.form:
            v = inputs.get(f["name"], f.get("default"))
            if f.get("required") and (v is None or v == ""):
                raise WorkflowError(f"{f['label']} is required")
            if f.get("type") == "department" and v not in ORG["role_groups"]:
                raise WorkflowError(f"unknown department {v}")
            if f.get("type") == "select" and v not in f["options"]:
                raise WorkflowError(f"{f['label']}: choose one of {', '.join(f['options'])}")
            if f.get("type") == "group" and v not in ORG["groups"]:
                raise WorkflowError(f"unknown group {v}")
            clean[f["name"]] = v
        ctx = self._context(clean, requester, {}, "")
        with self.lock, self.sessions() as s:
            title = render(wf.title, ctx)
            t = itsm.create_ticket(
                s,
                kind="request",
                title=title,
                description=wf.description,
                requester=requester,
                requester_name=requester_name,
                impact=3,
                urgency=2,
                category=wf.category,
                assignment_group="Automation",
                channel=channel,
                workflow=wf.id,
            )
            run = WorkflowRun(workflow=wf.id, ticket_id=t.id, inputs=clean, outputs={}, requester=requester)
            s.add(run)
            s.flush()
            for i, st in enumerate(wf.steps):
                s.add(StepRun(run_id=run.id, idx=i, step_id=st["id"], name=st["name"], type=st["type"]))
            t.run_id = run.id
            itsm.add_event(s, t, "beacon", "automation", f"Workflow “{wf.name}” started ({len(wf.steps)} steps)")
            itsm.set_state(s, t, "in_progress", "beacon")
            s.commit()
            s.refresh(t)
            s.refresh(run)
        self.changed()
        self._wake.set()
        return t, run

    def decide(self, approval_id: int, approver: str, approve: bool, comment: str | None = None) -> Approval:
        with self.lock, self.sessions() as s:
            a = s.get(Approval, approval_id)
            if a is None:
                raise WorkflowError("no such approval")
            if a.state != "pending":
                raise WorkflowError(f"already {a.state}")
            if approver != a.approver:
                raise PermissionError(f"only {a.approver} can decide this approval")
            a.state = "approved" if approve else "rejected"
            a.decided_at = time.time()
            a.comment = comment
            run = s.get(WorkflowRun, a.run_id)
            run.state = "running"
            t = s.get(Ticket, run.ticket_id)
            itsm.add_event(s, t, approver, "automation", f"{'Approved' if approve else 'Rejected'}" + (f": {comment}" if comment else ""))
            s.commit()
        self.changed()
        self._wake.set()
        return a

    def wake(self) -> None:
        self._wake.set()

    # -------------------------------------------------- execution
    def _context(self, inputs: dict, requester: str, outputs: dict, ticket: str) -> dict:
        return {
            **inputs,
            "inputs": inputs,
            "steps": outputs,
            "org": ORG,
            "requester": requester,
            "requester_manager": self.manager_of(requester),
            "ticket": ticket,
        }

    def tick(self) -> bool:
        """Advance every runnable workflow by one step. Returns True if anything happened."""
        progressed = False
        with self.sessions() as s:
            ids = list(s.scalars(select(WorkflowRun.id).where(WorkflowRun.state.in_(("running", "waiting")))))
        for rid in ids:
            progressed |= self._advance(rid)
        return progressed

    def _advance(self, run_id: int) -> bool:
        with self.lock, self.sessions() as s:
            run = s.get(WorkflowRun, run_id)
            wf = self.catalog[run.workflow]
            t = s.get(Ticket, run.ticket_id)
            sr = next((x for x in run.steps if x.state in ("pending", "running", "waiting")), None)
            if sr is None:
                return False
            spec = next(x for x in wf.steps if x["id"] == sr.step_id)
            ctx = self._context(run.inputs, run.requester, run.outputs, t.number)
            if sr.state == "pending":
                if "when" in spec and not _truthy(render(spec["when"], ctx)):
                    sr.state, sr.detail, sr.started_at = "skipped", "Condition not met", time.time()
                    sr.finished_at = sr.started_at
                    self._finish_if_done(s, run, t)
                    s.commit()
                    self.changed()
                    return True
                sr.state, sr.started_at = "running", time.time()
                s.commit()
                self.changed()
                if self.step_delay and sr.type not in WAITING_TYPES:
                    time.sleep(self.step_delay)  # pacing so people can watch the pipeline run
            prev_state = sr.state
            try:
                state, out, detail = HANDLERS[sr.type](self, s, run, sr, spec, ctx)
            except (DirectoryError, WorkflowError, KeyError, ValueError, TypeError) as e:
                log.warning("run %s step %s failed: %s", run.id, sr.step_id, e)
                sr.state, sr.detail, sr.finished_at = "failed", str(e), time.time()
                run.state, run.error = "failed", f"{sr.name}: {e}"
                itsm.add_event(s, t, "beacon", "automation", f"✖ {sr.name} failed: {e}")
                itsm.assign(s, t, "beacon", None, "Service Desk")
                itsm.add_event(s, t, "beacon", "work_note", "Automation failed; routed to the Service Desk for manual handling.")
                s.commit()
                self.changed()
                return True
            run.outputs = {**run.outputs, sr.step_id: out}
            sr.detail = detail
            if state == "waiting":
                changed = prev_state != "waiting"
                sr.state = "waiting"
                run.state = "waiting"
                if changed:
                    itsm.add_event(s, t, "beacon", "automation", f"⏸ {sr.name}: {detail}")
                s.commit()
                if changed:
                    self.changed()
                return changed
            sr.finished_at = time.time()
            if state == "rejected":
                sr.state = "rejected"
                run.state = "rejected"
                for later in run.steps:
                    if later.state == "pending":
                        later.state = "skipped"
                itsm.resolve(s, t, "beacon", f"Not fulfilled: {detail}")
                itsm.set_state(s, t, "cancelled", "beacon")
            else:
                sr.state = "done"
                run.state = "running"
                itsm.add_event(s, t, "beacon", "automation", f"✔ {sr.name}: {detail}")
                self._finish_if_done(s, run, t)
            run.updated_at = time.time()
            s.commit()
        self.changed()
        return True

    def _finish_if_done(self, s: Session, run: WorkflowRun, t: Ticket) -> None:
        if all(x.state in ("done", "skipped") for x in run.steps):
            run.state = "completed"
            manual = any(x.type == "task" and x.state == "done" for x in run.steps)
            itsm.resolve(
                s, t, "beacon", "Fulfilled by workflow" + (" with manual tasks" if manual else " (zero-touch)"), automated=not manual
            )

    def run_until_idle(self, max_steps: int = 500) -> None:
        for _ in range(max_steps):
            if not self.tick():
                return

    def start(self) -> None:
        def loop():
            while not self._stop.is_set():
                try:
                    busy = self.tick()
                except Exception:  # noqa: BLE001
                    log.exception("workflow tick failed")
                    busy = False
                if not busy:
                    self._wake.wait(1.0)
                    self._wake.clear()

        self._thread = threading.Thread(target=loop, name="workflow-engine", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()


def run_dict(run: WorkflowRun, approvals: list[Approval], wf: Workflow | None) -> dict:
    return {
        "id": run.id,
        "workflow": run.workflow,
        "workflow_name": wf.name if wf else run.workflow,
        "state": run.state,
        "inputs": run.inputs,
        "requester": run.requester,
        "created_at": run.created_at,
        "updated_at": run.updated_at,
        "error": run.error,
        "icon": wf.icon if wf else "box",
        "color": wf.color if wf else None,
        "steps": [
            {
                "id": x.step_id,
                "name": x.name,
                "type": x.type,
                "state": x.state,
                "detail": x.detail,
                "started_at": x.started_at,
                "finished_at": x.finished_at,
            }
            for x in run.steps
        ],
        "approvals": [
            {"id": a.id, "step_id": a.step_id, "approver": a.approver, "state": a.state, "summary": a.summary, "comment": a.comment}
            for a in approvals
        ],
    }
