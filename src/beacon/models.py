"""Persistence: tickets, their timelines, workflow runs, approvals and the device inventory."""

from __future__ import annotations

import os
import time

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Integer, String, Text, create_engine, event, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker


class Base(DeclarativeBase):
    pass


class Ticket(Base):
    __tablename__ = "tickets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    number: Mapped[str] = mapped_column(String(16), unique=True, index=True)
    kind: Mapped[str] = mapped_column(String(10))  # incident | request | task
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    requester: Mapped[str | None] = mapped_column(String(64), index=True)
    requester_name: Mapped[str | None] = mapped_column(String(128))
    category: Mapped[str] = mapped_column(String(40), default="General")
    impact: Mapped[int] = mapped_column(Integer, default=3)
    urgency: Mapped[int] = mapped_column(Integer, default=3)
    priority: Mapped[int] = mapped_column(Integer, default=4)
    state: Mapped[str] = mapped_column(String(16), default="new", index=True)
    assignment_group: Mapped[str] = mapped_column(String(40), default="Service Desk")
    assignee: Mapped[str | None] = mapped_column(String(64))
    channel: Mapped[str] = mapped_column(String(16), default="portal")
    created_at: Mapped[float] = mapped_column(Float, default=time.time)
    updated_at: Mapped[float] = mapped_column(Float, default=time.time)
    first_response_at: Mapped[float | None] = mapped_column(Float)
    resolved_at: Mapped[float | None] = mapped_column(Float)
    response_due: Mapped[float] = mapped_column(Float)
    resolve_due: Mapped[float] = mapped_column(Float)
    on_hold_since: Mapped[float | None] = mapped_column(Float)
    resolution: Mapped[str | None] = mapped_column(Text)
    automated: Mapped[bool] = mapped_column(Boolean, default=False)
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("tickets.id"))
    run_id: Mapped[int | None] = mapped_column(Integer)
    workflow: Mapped[str | None] = mapped_column(String(40))
    events: Mapped[list[TicketEvent]] = relationship(back_populates="ticket", order_by="TicketEvent.ts", cascade="all, delete-orphan")


class TicketEvent(Base):
    __tablename__ = "ticket_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ticket_id: Mapped[int] = mapped_column(ForeignKey("tickets.id"), index=True)
    ts: Mapped[float] = mapped_column(Float, default=time.time)
    actor: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16))  # comment | work_note | state | assign | system | automation | email
    text: Mapped[str] = mapped_column(Text)
    ticket: Mapped[Ticket] = relationship(back_populates="events")


class WorkflowRun(Base):
    __tablename__ = "workflow_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workflow: Mapped[str] = mapped_column(String(40))
    ticket_id: Mapped[int] = mapped_column(ForeignKey("tickets.id"))
    state: Mapped[str] = mapped_column(String(16), default="running", index=True)  # running|waiting|completed|failed|rejected
    inputs: Mapped[dict] = mapped_column(JSON, default=dict)
    outputs: Mapped[dict] = mapped_column(JSON, default=dict)
    requester: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[float] = mapped_column(Float, default=time.time)
    updated_at: Mapped[float] = mapped_column(Float, default=time.time)
    error: Mapped[str | None] = mapped_column(Text)
    steps: Mapped[list[StepRun]] = relationship(order_by="StepRun.idx", cascade="all, delete-orphan")


class StepRun(Base):
    __tablename__ = "step_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("workflow_runs.id"), index=True)
    idx: Mapped[int] = mapped_column(Integer)
    step_id: Mapped[str] = mapped_column(String(40))
    name: Mapped[str] = mapped_column(String(120))
    type: Mapped[str] = mapped_column(String(32))
    state: Mapped[str] = mapped_column(String(16), default="pending")  # pending|running|waiting|done|skipped|failed|rejected
    started_at: Mapped[float | None] = mapped_column(Float)
    finished_at: Mapped[float | None] = mapped_column(Float)
    detail: Mapped[str | None] = mapped_column(Text)


class Approval(Base):
    __tablename__ = "approvals"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("workflow_runs.id"), index=True)
    step_id: Mapped[str] = mapped_column(String(40))
    approver: Mapped[str] = mapped_column(String(64), index=True)
    state: Mapped[str] = mapped_column(String(12), default="pending")
    summary: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[float] = mapped_column(Float, default=time.time)
    decided_at: Mapped[float | None] = mapped_column(Float)
    comment: Mapped[str | None] = mapped_column(Text)


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    hostname: Mapped[str] = mapped_column(String(64), unique=True)
    serial: Mapped[str | None] = mapped_column(String(64))
    model: Mapped[str | None] = mapped_column(String(120))
    os: Mapped[str | None] = mapped_column(String(120))
    os_version: Mapped[str | None] = mapped_column(String(64))
    cpu: Mapped[str | None] = mapped_column(String(120))
    ram_gb: Mapped[float | None] = mapped_column(Float)
    disk_total_gb: Mapped[float | None] = mapped_column(Float)
    disk_free_gb: Mapped[float | None] = mapped_column(Float)
    uptime_days: Mapped[float | None] = mapped_column(Float)
    encrypted: Mapped[bool | None] = mapped_column(Boolean)
    antivirus: Mapped[bool | None] = mapped_column(Boolean)
    assigned_to: Mapped[str | None] = mapped_column(String(64))
    last_seen: Mapped[float] = mapped_column(Float, default=time.time)
    source: Mapped[str] = mapped_column(String(32), default="agent")


class AccessReview(Base):
    """A certification campaign: reviewers confirm or revoke who has sensitive access."""

    __tablename__ = "access_reviews"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    groups: Mapped[list] = mapped_column(JSON, default=list)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[float] = mapped_column(Float, default=time.time)
    due_at: Mapped[float] = mapped_column(Float)
    state: Mapped[str] = mapped_column(String(12), default="open")  # open | closed
    closed_at: Mapped[float | None] = mapped_column(Float)
    closed_by: Mapped[str | None] = mapped_column(String(64))
    ticket_id: Mapped[int | None] = mapped_column(ForeignKey("tickets.id"))
    items: Mapped[list[ReviewItem]] = relationship(order_by="ReviewItem.id", cascade="all, delete-orphan")


class ReviewItem(Base):
    __tablename__ = "review_items"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    review_id: Mapped[int] = mapped_column(ForeignKey("access_reviews.id"), index=True)
    user: Mapped[str] = mapped_column(String(64))
    user_name: Mapped[str] = mapped_column(String(128))
    title: Mapped[str | None] = mapped_column(String(128))
    department: Mapped[str | None] = mapped_column(String(64))
    group: Mapped[str] = mapped_column(String(64))
    reviewer: Mapped[str] = mapped_column(String(64), index=True)
    reviewer_reason: Mapped[str] = mapped_column(String(40))  # why this person reviews it: owner | manager | fallback
    last_logon: Mapped[str | None] = mapped_column(String(40))
    decision: Mapped[str] = mapped_column(String(10), default="pending")  # pending | keep | revoke
    reason: Mapped[str | None] = mapped_column(Text)
    decided_at: Mapped[float | None] = mapped_column(Float)
    outcome: Mapped[str | None] = mapped_column(Text)  # what closing the review did about it


class Counter(Base):
    __tablename__ = "counters"
    name: Mapped[str] = mapped_column(String(16), primary_key=True)
    value: Mapped[int] = mapped_column(Integer, default=0)


PREFIX = {"incident": "INC", "request": "REQ", "task": "TASK"}


def next_number(s: Session, kind: str) -> str:
    c = s.get(Counter, kind, with_for_update=True)
    if c is None:
        c = Counter(name=kind, value=1000)
        s.add(c)
    c.value += 1
    s.flush()
    return f"{PREFIX[kind]}{c.value:07d}"


def make_engine(url: str | None = None):
    url = url or os.environ.get("DATABASE_URL", "sqlite:///beacon.db")
    if url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg://", 1)
    eng = create_engine(url, pool_pre_ping=True, connect_args={"check_same_thread": False} if url.startswith("sqlite") else {})
    if url.startswith("sqlite"):

        @event.listens_for(eng, "connect")
        def _fk(conn, _):  # noqa: ANN001
            conn.execute("PRAGMA journal_mode=WAL")

    Base.metadata.create_all(eng)
    return eng


def session_factory(engine) -> sessionmaker[Session]:
    return sessionmaker(engine, expire_on_commit=False)


__all__ = [
    "AccessReview",
    "Approval",
    "ReviewItem",
    "Asset",
    "Base",
    "StepRun",
    "Ticket",
    "TicketEvent",
    "WorkflowRun",
    "make_engine",
    "next_number",
    "select",
    "session_factory",
]
