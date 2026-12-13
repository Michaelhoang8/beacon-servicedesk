"""Provision cloud apps from Active Directory over SCIM 2.0 (joiners, movers, leavers).

Each app in org.yaml `apps:` says which AD group entitles someone to an account and how AD
groups map to the app's own groups. `ScimApp.sync_user` reconciles one person: it reads them
from AD and makes the app match, so it is safe to run any number of times.

  entitled and enabled in AD  ->  account exists, active, details current, in the mapped groups
  otherwise                   ->  account (if any) deactivated and removed from every mapped group

Deactivating rather than deleting is deliberate: the app keeps the person's history (their
timesheets) while nobody can sign in as them.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from dataclasses import dataclass, field

import httpx

from .directory import Directory, User

USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


class ScimError(Exception):
    pass


@dataclass
class ScimApp:
    key: str
    name: str
    url: str
    token: str
    access_group: str
    groups: dict[str, str] = field(default_factory=dict)  # AD group -> app group
    client: httpx.Client | None = None  # tests hand in a client bound to an in-process app

    @classmethod
    def from_org(cls, key: str, spec: dict) -> ScimApp | None:
        """None when the app's URL or token isn't configured (the app simply isn't connected)."""
        prefix = key.upper()
        url, token = os.environ.get(f"{prefix}_SCIM_URL"), os.environ.get(f"{prefix}_SCIM_TOKEN")
        if not url or not token:
            return None
        return cls(key, spec.get("name", key), url.rstrip("/"), token, spec["access_group"], dict(spec.get("groups", {})))

    @contextmanager
    def _client(self):
        headers = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/scim+json", "Accept": "application/scim+json"}
        if self.client is not None:
            self.client.headers.update(headers)
            yield self.client
            return
        with httpx.Client(base_url=self.url, timeout=10, headers=headers) as c:
            yield c

    @staticmethod
    def _ok(r: httpx.Response) -> dict:
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail", r.text)
            except ValueError:
                detail = r.text
            raise ScimError(f"{r.request.method} {r.request.url.path}: {r.status_code} {detail}")
        return r.json() if r.content else {}

    def _find(self, c: httpx.Client, kind: str, attr: str, value: str) -> dict | None:
        q = value.replace("\\", "\\\\").replace('"', '\\"')
        res = self._ok(c.get(f"/{kind}", params={"filter": f'{attr} eq "{q}"'})).get("Resources", [])
        return res[0] if res else None

    def user_name(self, u: User, domain: str) -> str:
        return f"{u.sam}@{domain}"

    def payload(self, u: User, domain: str, active: bool) -> dict:
        body = {
            "schemas": [USER, ENTERPRISE],
            "externalId": u.sam,
            "userName": self.user_name(u, domain),
            "active": active,
            "displayName": u.display_name,
            "name": {"givenName": u.first or "", "familyName": u.last or "", "formatted": u.display_name},
            "title": u.title or "",
            "emails": [{"value": u.mail or self.user_name(u, domain), "type": "work", "primary": True}],
            ENTERPRISE: {"department": u.department or ""},
        }
        if u.manager:
            body[ENTERPRISE]["manager"] = {"value": u.manager}
        return body

    def _group(self, c: httpx.Client, name: str, create: bool) -> dict | None:
        g = self._find(c, "Groups", "displayName", name)
        if g is None and create:
            g = self._ok(c.post("/Groups", json={"schemas": [GROUP], "displayName": name, "members": []}))
        return g

    def sync_user(self, d: Directory, sam: str) -> dict:
        u = d.get_user(sam)
        entitled = u.enabled and self.access_group in u.groups
        actions: list[str] = []
        with self._client() as c:
            existing = self._find(c, "Users", "userName", self.user_name(u, d.cfg.domain))
            if existing is None:
                existing = self._find(c, "Users", "externalId", u.sam)  # renamed in AD since the last sync
            if entitled:
                body = self.payload(u, d.cfg.domain, True)
                if existing is None:
                    existing = self._ok(c.post("/Users", json=body))
                    actions.append("created")
                else:
                    was_active = existing.get("active", True)
                    existing = self._ok(c.put(f"/Users/{existing['id']}", json=body))
                    actions.append("updated" if was_active else "reactivated")
            elif existing is not None and existing.get("active", True):
                existing = self._ok(
                    c.patch(
                        f"/Users/{existing['id']}",
                        json={"schemas": [PATCH], "Operations": [{"op": "replace", "path": "active", "value": False}]},
                    )
                )
                actions.append("deactivated")
            if existing is None:
                return {"app": self.name, "user": sam, "entitled": False, "actions": ["nothing to do"], "groups": []}
            want = {app_g for ad_g, app_g in self.groups.items() if entitled and ad_g in u.groups}
            have = {g["display"] for g in existing.get("groups", [])}
            for name in sorted(set(self.groups.values())):
                if name in want and name not in have:
                    g = self._group(c, name, create=True)
                    self._ok(
                        c.patch(
                            f"/Groups/{g['id']}",
                            json={
                                "schemas": [PATCH],
                                "Operations": [{"op": "add", "path": "members", "value": [{"value": existing["id"]}]}],
                            },
                        )
                    )
                    actions.append(f"added to {name}")
                elif name not in want and name in have:
                    g = self._group(c, name, create=False)
                    self._ok(
                        c.patch(
                            f"/Groups/{g['id']}",
                            json={"schemas": [PATCH], "Operations": [{"op": "remove", "path": f'members[value eq "{existing["id"]}"]'}]},
                        )
                    )
                    actions.append(f"removed from {name}")
        return {"app": self.name, "user": sam, "entitled": entitled, "id": existing["id"], "actions": actions, "groups": sorted(want)}

    def accounts(self) -> list[dict]:
        out, start = [], 1
        with self._client() as c:
            while True:
                page = self._ok(c.get("/Users", params={"startIndex": start, "count": 100}))
                out += page.get("Resources", [])
                start += page.get("itemsPerPage", 0)
                if not page.get("itemsPerPage") or start > page.get("totalResults", 0):
                    return out


def apps_from_org(org: dict) -> dict[str, ScimApp]:
    out = {}
    for key, spec in (org.get("apps") or {}).items():
        app = ScimApp.from_org(key, spec)
        if app:
            out[key] = app
    return out


def drift(app: ScimApp, d: Directory) -> dict:
    """Who should and shouldn't have an account, compared with what the app actually has."""
    entitled = {u.sam for u in d.find_users(limit=1000) if u.enabled and app.access_group in u.groups}
    active = {a.get("externalId") or a["userName"].split("@")[0] for a in app.accounts() if a.get("active", True)}
    return {
        "app": app.name,
        "entitled": len(entitled),
        "active": len(active),
        "missing": sorted(entitled - active),
        "orphaned": sorted(active - entitled),
    }
