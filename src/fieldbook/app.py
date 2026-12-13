"""Fieldbook: a stand-in for a cloud app Prairie Ridge buys (crew timesheets), with a SCIM 2.0 API.

Real SaaS apps (Slack, Zoom, Salesforce...) let an identity system create, update and switch off
their accounts through SCIM 2.0 (RFC 7643 / 7644). Fieldbook implements the part of the spec
those integrations use, so Beacon's joiner / mover / leaver workflows can reach past Active
Directory the way they would in a real company:

    /scim/v2/ServiceProviderConfig, /ResourceTypes, /Schemas
    /scim/v2/Users   list (filter: attr eq "value", startIndex, count), create, read, replace, patch, delete
    /scim/v2/Groups  list (filter displayName eq), create, read, patch members, delete

Bearer-token auth, application/scim+json, SCIM error bodies, ETags with If-Match, and
uniqueness on userName. "/" is Fieldbook's own admin page, showing what SCIM did.

    FIELDBOOK_SCIM_TOKEN=... uvicorn fieldbook.app:app --port 8100
"""

from __future__ import annotations

import hmac
import os
import re
import time
import uuid
from collections import deque
from datetime import UTC, datetime
from html import escape

from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

SCIM = "application/scim+json"
USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
FILTER = re.compile(r'^\s*([A-Za-z][\w.]*)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$')
MEMBER_PATH = re.compile(r'^members\[value eq "([^"]+)"\]$')


class ScimError(Exception):
    def __init__(self, status: int, detail: str, scim_type: str | None = None):
        self.status, self.detail, self.scim_type = status, detail, scim_type


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def create_app(token: str | None = None, base_url: str = "") -> FastAPI:
    token = token if token is not None else os.environ.get("FIELDBOOK_SCIM_TOKEN", "")
    users: dict[str, dict] = {}
    groups: dict[str, dict] = {}
    log: deque = deque(maxlen=60)
    app = FastAPI(title="Fieldbook SCIM 2.0")
    app.state.users, app.state.groups, app.state.log = users, groups, log

    def err(e: ScimError) -> JSONResponse:
        body = {"schemas": [ERROR], "status": str(e.status), "detail": e.detail}
        if e.scim_type:
            body["scimType"] = e.scim_type
        return JSONResponse(body, status_code=e.status, media_type=SCIM)

    @app.exception_handler(ScimError)
    async def _scim_error(_: Request, e: ScimError):
        return err(e)

    @app.middleware("http")
    async def auth_and_log(request: Request, call_next):
        if request.url.path.startswith("/scim/"):
            got = request.headers.get("authorization", "")
            if not token or not got.startswith("Bearer ") or not hmac.compare_digest(got[7:], token):
                return err(ScimError(401, "missing or invalid bearer token"))
        response = await call_next(request)
        if request.url.path.startswith("/scim/v2/Users") or request.url.path.startswith("/scim/v2/Groups"):
            if request.method != "GET":
                log.appendleft({"ts": time.time(), "method": request.method, "path": request.url.path, "status": response.status_code})
        return response

    def scim(body: dict, status: int = 200, etag: str | None = None) -> JSONResponse:
        headers = {"ETag": etag} if etag else {}
        if status == 201 and "meta" in body:
            headers["Location"] = body["meta"]["location"]
        return JSONResponse(body, status_code=status, media_type=SCIM, headers=headers)

    def etag(r: dict) -> str:
        return f'W/"{r["meta"]["version"]}"'

    def check_if_match(r: dict, if_match: str | None) -> None:
        if if_match and if_match != "*" and if_match != etag(r):
            raise ScimError(412, "the resource changed since you read it (If-Match does not match)")

    def touch(r: dict) -> None:
        r["meta"]["version"] += 1
        r["meta"]["lastModified"] = now()

    # ------------------------------------------------------------------ users
    def user_out(u: dict) -> dict:
        out = {k: v for k, v in u.items() if k not in ("meta", "_groups")}
        out["groups"] = [
            {"value": gid, "display": groups[gid]["displayName"], "$ref": f"{base_url}/scim/v2/Groups/{gid}"}
            for gid, g in groups.items()
            if any(m["value"] == u["id"] for m in g["members"])
        ]
        out["meta"] = {**u["meta"], "version": etag(u)}
        return out

    def clean_user(body: dict, uid: str, meta: dict) -> dict:
        name = (body.get("userName") or "").strip()
        if not name:
            raise ScimError(400, "userName is required", "invalidValue")
        if any(u["userName"].lower() == name.lower() and u["id"] != uid for u in users.values()):
            raise ScimError(409, f"userName {name} already exists", "uniqueness")
        schemas = [USER] + ([ENTERPRISE] if ENTERPRISE in body else [])
        u = {"schemas": schemas, "id": uid, "userName": name, "active": bool(body.get("active", True)), "meta": meta}
        for k in ("externalId", "displayName", "title", "name", "emails", "userType", "locale"):
            if k in body:
                u[k] = body[k]
        if ENTERPRISE in body:
            u[ENTERPRISE] = {k: v for k, v in body[ENTERPRISE].items() if k in ("department", "manager", "employeeNumber", "organization")}
        return u

    def match(r: dict, attr: str, value: str) -> bool:
        if attr == "emails.value":
            return any(str(e.get("value", "")).lower() == value.lower() for e in r.get("emails", []))
        cur: object = r
        for part in attr.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        # userName is case-insensitive in the core schema; everything else here is compared exactly
        return cur is not None and (str(cur).lower() == value.lower() if attr == "userName" else str(cur) == value)

    def listing(items: list[dict], filter: str | None, start: int, count: int, out) -> JSONResponse:
        if filter:
            m = FILTER.match(filter)
            if not m:
                raise ScimError(400, 'only filters of the form attribute eq "value" are supported', "invalidFilter")
            attr, value = m.group(1), m.group(2).replace('\\"', '"')
            items = [r for r in items if match(r, attr, value)]
        start = max(start, 1)
        count = max(min(count, 200), 0)
        page = items[start - 1 : start - 1 + count]
        return scim(
            {
                "schemas": [LIST],
                "totalResults": len(items),
                "startIndex": start,
                "itemsPerPage": len(page),
                "Resources": [out(r) for r in page],
            }
        )

    @app.get("/scim/v2/Users")
    def list_users(filter: str | None = None, startIndex: int = 1, count: int = 100):  # noqa: N803 - SCIM parameter names
        return listing(sorted(users.values(), key=lambda u: u["meta"]["created"]), filter, startIndex, count, user_out)

    @app.post("/scim/v2/Users", status_code=201)
    async def create_user(request: Request):
        uid = str(uuid.uuid4())
        meta = {
            "resourceType": "User",
            "created": now(),
            "lastModified": now(),
            "location": f"{base_url}/scim/v2/Users/{uid}",
            "version": 1,
        }
        u = clean_user(await request.json(), uid, meta)
        users[uid] = u
        return scim(user_out(u), 201, etag(u))

    def get_user(uid: str) -> dict:
        if uid not in users:
            raise ScimError(404, f"User {uid} not found")
        return users[uid]

    @app.get("/scim/v2/Users/{uid}")
    def read_user(uid: str):
        u = get_user(uid)
        return scim(user_out(u), etag=etag(u))

    @app.put("/scim/v2/Users/{uid}")
    async def replace_user(uid: str, request: Request, if_match: str | None = Header(default=None)):
        u = get_user(uid)
        check_if_match(u, if_match)
        new = clean_user(await request.json(), uid, u["meta"])
        users[uid] = new
        touch(new)
        return scim(user_out(new), etag=etag(new))

    def set_path(r: dict, path: str, value) -> None:
        parts = path.split(".") if not path.startswith(ENTERPRISE) else [ENTERPRISE, path[len(ENTERPRISE) + 1 :]]
        cur = r
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = value

    @app.patch("/scim/v2/Users/{uid}")
    async def patch_user(uid: str, request: Request, if_match: str | None = Header(default=None)):
        u = get_user(uid)
        check_if_match(u, if_match)
        body = await request.json()
        if PATCH not in body.get("schemas", []):
            raise ScimError(400, "expected a PatchOp message", "invalidSyntax")
        for op in body.get("Operations", []):
            kind, path, value = str(op.get("op", "")).lower(), op.get("path"), op.get("value")
            if kind not in ("add", "replace", "remove"):
                raise ScimError(400, f"unsupported op {kind}", "invalidSyntax")
            if path in ("id", "meta", "userName") and kind == "remove":
                raise ScimError(400, f"{path} cannot be removed", "mutability")
            if kind == "remove":
                if path:
                    parts = path.split(".")
                    cur = u
                    for p in parts[:-1]:
                        cur = cur.get(p, {})
                    cur.pop(parts[-1], None)
                continue
            if path:
                if path == "userName" and any(o["userName"].lower() == str(value).lower() and o["id"] != uid for o in users.values()):
                    raise ScimError(409, f"userName {value} already exists", "uniqueness")
                set_path(u, path, value)
            elif isinstance(value, dict):  # no path: value holds attribute -> new value (how Entra ID sends it)
                for k, v in value.items():
                    set_path(u, k, v)
            else:
                raise ScimError(400, "an operation without a path needs an object value", "invalidValue")
        if not isinstance(u.get("active", True), bool):
            u["active"] = str(u["active"]).lower() == "true"  # some clients send "False" as a string
        touch(u)
        return scim(user_out(u), etag=etag(u))

    @app.delete("/scim/v2/Users/{uid}", status_code=204)
    def delete_user(uid: str):
        get_user(uid)
        del users[uid]
        for g in groups.values():
            g["members"] = [m for m in g["members"] if m["value"] != uid]
        return Response(status_code=204)

    # ----------------------------------------------------------------- groups
    def group_out(g: dict) -> dict:
        out = {k: v for k, v in g.items() if k != "meta"}
        out["members"] = [
            {"value": m["value"], "display": users[m["value"]]["userName"], "$ref": f"{base_url}/scim/v2/Users/{m['value']}"}
            for m in g["members"]
            if m["value"] in users
        ]
        out["meta"] = {**g["meta"], "version": etag(g)}
        return out

    def get_group(gid: str) -> dict:
        if gid not in groups:
            raise ScimError(404, f"Group {gid} not found")
        return groups[gid]

    def members_from(value) -> list[dict]:
        vals = value if isinstance(value, list) else [value]
        out = []
        for v in vals:
            mid = v.get("value") if isinstance(v, dict) else None
            if mid not in users:
                raise ScimError(400, f"member {mid} is not a user here", "invalidValue")
            out.append({"value": mid})
        return out

    @app.get("/scim/v2/Groups")
    def list_groups(filter: str | None = None, startIndex: int = 1, count: int = 100):  # noqa: N803
        return listing(sorted(groups.values(), key=lambda g: g["displayName"]), filter, startIndex, count, group_out)

    @app.post("/scim/v2/Groups", status_code=201)
    async def create_group(request: Request):
        body = await request.json()
        name = (body.get("displayName") or "").strip()
        if not name:
            raise ScimError(400, "displayName is required", "invalidValue")
        if any(g["displayName"].lower() == name.lower() for g in groups.values()):
            raise ScimError(409, f"group {name} already exists", "uniqueness")
        gid = str(uuid.uuid4())
        g = {
            "schemas": [GROUP],
            "id": gid,
            "displayName": name,
            "externalId": body.get("externalId"),
            "members": members_from(body.get("members", [])),
            "meta": {
                "resourceType": "Group",
                "created": now(),
                "lastModified": now(),
                "location": f"{base_url}/scim/v2/Groups/{gid}",
                "version": 1,
            },
        }
        groups[gid] = g
        return scim(group_out(g), 201, etag(g))

    @app.get("/scim/v2/Groups/{gid}")
    def read_group(gid: str):
        g = get_group(gid)
        return scim(group_out(g), etag=etag(g))

    @app.patch("/scim/v2/Groups/{gid}")
    async def patch_group(gid: str, request: Request, if_match: str | None = Header(default=None)):
        g = get_group(gid)
        check_if_match(g, if_match)
        body = await request.json()
        if PATCH not in body.get("schemas", []):
            raise ScimError(400, "expected a PatchOp message", "invalidSyntax")
        for op in body.get("Operations", []):
            kind, path, value = str(op.get("op", "")).lower(), op.get("path") or "", op.get("value")
            m = MEMBER_PATH.match(path)
            if kind == "add" and path == "members":
                have = {x["value"] for x in g["members"]}
                g["members"] += [x for x in members_from(value) if x["value"] not in have]
            elif kind == "remove" and m:
                g["members"] = [x for x in g["members"] if x["value"] != m.group(1)]
            elif kind == "remove" and path == "members":
                drop = {x["value"] for x in (value or [])} if value else None
                g["members"] = [x for x in g["members"] if drop is not None and x["value"] not in drop]
            elif kind == "replace" and path == "members":
                g["members"] = members_from(value or [])
            elif kind == "replace" and path == "displayName":
                g["displayName"] = str(value)
            else:
                raise ScimError(400, f"unsupported group operation {kind} {path}", "invalidPath")
        touch(g)
        return scim(group_out(g), etag=etag(g))

    @app.delete("/scim/v2/Groups/{gid}", status_code=204)
    def delete_group(gid: str):
        get_group(gid)
        del groups[gid]
        return Response(status_code=204)

    # ----------------------------------------------------------- discovery
    @app.get("/scim/v2/ServiceProviderConfig")
    def spc():
        return scim(
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
                "patch": {"supported": True},
                "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
                "filter": {"supported": True, "maxResults": 200},
                "changePassword": {"supported": False},
                "sort": {"supported": False},
                "etag": {"supported": True},
                "authenticationSchemes": [
                    {"type": "oauthbearertoken", "name": "Bearer token", "description": "Static bearer token", "primary": True}
                ],
            }
        )

    @app.get("/scim/v2/ResourceTypes")
    def resource_types():
        rts = [
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "User",
                "name": "User",
                "endpoint": "/Users",
                "schema": USER,
                "schemaExtensions": [{"schema": ENTERPRISE, "required": False}],
            },
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "Group",
                "name": "Group",
                "endpoint": "/Groups",
                "schema": GROUP,
            },
        ]
        return scim({"schemas": [LIST], "totalResults": len(rts), "startIndex": 1, "itemsPerPage": len(rts), "Resources": rts})

    @app.get("/scim/v2/Schemas")
    def schemas():
        ids = [USER, GROUP, ENTERPRISE]
        return scim(
            {
                "schemas": [LIST],
                "totalResults": 3,
                "startIndex": 1,
                "itemsPerPage": 3,
                "Resources": [{"id": i, "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"]} for i in ids],
            }
        )

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "users": len(users), "groups": len(groups)}

    @app.get("/", response_class=HTMLResponse)
    def admin():
        return HTMLResponse(render_admin(users, groups, log))

    return app


def render_admin(users: dict, groups: dict, log) -> str:
    def crews(uid):
        return [g["displayName"] for g in groups.values() if any(m["value"] == uid for m in g["members"])]

    rows = (
        "".join(
            f"""<tr class="{"" if u["active"] else "off"}"><td><b>{escape((u.get("name") or {}).get("formatted") or u.get("displayName") or u["userName"])}</b>
        <small>{escape(u["userName"])}</small></td><td>{escape(u.get("title") or "")}</td>
        <td>{"".join(f'<span class="crew">{escape(c)}</span>' for c in crews(u["id"]))}</td>
        <td>{'<span class="st on">Active</span>' if u["active"] else '<span class="st">Deactivated</span>'}</td>
        <td class="ts">{escape(u["meta"]["lastModified"][:16].replace("T", " "))}</td></tr>"""
            for u in sorted(users.values(), key=lambda u: (not u["active"], u["userName"]))
        )
        or '<tr><td colspan="5" class="empty">No crew members yet. They arrive over SCIM.</td></tr>'
    )
    feed = (
        "".join(
            f"""<li><span class="m m-{e["method"].lower()}">{e["method"]}</span><code>{escape(e["path"].replace("/scim/v2", ""))[:40]}</code>
        <span class="c c{str(e["status"])[0]}">{e["status"]}</span><time>{datetime.fromtimestamp(e["ts"], UTC).strftime("%H:%M:%S")}</time></li>"""
            for e in log
        )
        or "<li class='empty'>Waiting for the identity system…</li>"
    )
    active = sum(u["active"] for u in users.values())
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="3">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Fieldbook · Crew admin</title><style>
:root{{--paper:#fbf7ef;--ink:#1f2a1d;--moss:#3f6b3a;--clay:#c8642c;--sand:#efe4cf;--line:#e2d6bd}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--paper);color:var(--ink);font:15px/1.45 "Source Sans 3","Segoe UI",system-ui,sans-serif}}
header{{display:flex;align-items:center;gap:14px;padding:18px 32px;background:var(--moss);color:#fff}}
header b{{font:700 24px Georgia,serif;letter-spacing:.01em}} header span{{opacity:.8}}
header .sync{{margin-left:auto;background:#ffffff22;border-radius:99px;padding:5px 12px;font-size:13px}}
main{{display:grid;grid-template-columns:1fr 340px;gap:28px;padding:26px 32px}}
h2{{font:700 19px Georgia,serif;margin:0 0 10px}} .sub{{color:#6b6a5c;margin:-6px 0 14px;font-size:14px}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:10px;overflow:hidden}}
th{{text-align:left;font-size:12px;color:#6b6a5c;background:var(--sand);padding:9px 14px}} td{{padding:11px 14px;border-top:1px solid var(--line);vertical-align:middle}}
td small{{display:block;color:#7c7a68;font-size:12.5px}} tr.off td{{color:#9a988a}} tr.off b{{text-decoration:line-through}}
.crew{{display:inline-block;background:#e6efe2;color:var(--moss);border-radius:6px;padding:2px 8px;margin:2px 4px 2px 0;font-size:13px;font-weight:600}}
.st{{font-size:13px;font-weight:700;color:#9a988a}} .st.on{{color:var(--moss)}} .ts{{color:#7c7a68;font-size:13px;white-space:nowrap}}
.empty{{color:#7c7a68;text-align:center;padding:26px}}
aside{{background:#fff;border:1px solid var(--line);border-radius:10px;padding:16px 18px}}
aside ul{{list-style:none;margin:0;padding:0}} aside li{{display:grid;grid-template-columns:62px 1fr auto auto;gap:8px;align-items:center;padding:6px 0;border-top:1px dashed var(--line);font-size:13px}}
.m{{font:700 11px ui-monospace,monospace;border-radius:4px;padding:2px 0;text-align:center;color:#fff;background:#8a8875}}
.m-post{{background:var(--moss)}} .m-patch{{background:var(--clay)}} .m-put{{background:#5d7a99}} .m-delete{{background:#a33}}
code{{font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}} time{{color:#7c7a68}} .c{{font:700 12px ui-monospace,monospace}} .c2{{color:var(--moss)}} .c4{{color:#a33}}
.stats{{display:flex;gap:26px;margin:0 0 18px}} .stats div b{{display:block;font:700 30px Georgia,serif;color:var(--moss)}} .stats small{{color:#6b6a5c}}
</style></head><body><header><b>Fieldbook</b><span>Crew timesheets · Prairie Ridge Engineering</span><span class="sync">Accounts managed by your identity system (SCIM 2.0)</span></header>
<main><section><div class="stats"><div><b>{active}</b><small>active crew members</small></div><div><b>{len(users) - active}</b><small>deactivated</small></div><div><b>{len(groups)}</b><small>crews</small></div></div>
<h2>Crew members</h2><p class="sub">Nobody types these in. Joiners appear, movers change crews and leavers are switched off by the company's identity system.</p>
<table><thead><tr><th>Name</th><th>Role</th><th>Crews</th><th>Status</th><th>Last change (UTC)</th></tr></thead><tbody>{rows}</tbody></table></section>
<aside><h2>Provisioning log</h2><ul>{feed}</ul></aside></main></body></html>"""


app = create_app()
