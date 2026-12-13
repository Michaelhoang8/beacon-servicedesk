"""Active Directory operations over LDAPS (ldap3), run as a delegated service account.

Everything the service desk automates in AD goes through this module: creating accounts in the
right department OU, group membership, password resets that force a change at next logon,
unlocks, disabling leavers, and the hygiene report.
"""

from __future__ import annotations

import os
import re
import secrets
import ssl
import string
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime

import ldap3
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import escape_rdn

# userAccountControl flags
ACCOUNTDISABLE = 0x0002
NORMAL_ACCOUNT = 0x0200
DONT_EXPIRE_PASSWORD = 0x10000

DEPARTMENTS = ["Engineering", "Field Operations", "Finance", "IT", "Human Resources"]

USER_ATTRS = [
    "sAMAccountName",
    "displayName",
    "givenName",
    "sn",
    "title",
    "department",
    "mail",
    "manager",
    "userAccountControl",
    "lockoutTime",
    "memberOf",
    "whenCreated",
    "lastLogonTimestamp",
    "pwdLastSet",
    "distinguishedName",
    "description",
    "badPwdCount",
    "userPrincipalName",
]


class DirectoryError(Exception):
    pass


@dataclass
class ADConfig:
    host: str = "127.0.0.1"
    port: int = 636
    domain: str = "prairieridge.lan"
    bind_user: str = "svc-beacon"
    bind_password: str = ""
    company_ou: str = "Prairie Ridge"
    ca_file: str | None = None  # None = lab mode: TLS without certificate validation

    @property
    def base_dn(self) -> str:
        return ",".join(f"DC={p}" for p in self.domain.split("."))

    @property
    def company_dn(self) -> str:
        return f"OU={self.company_ou},{self.base_dn}"

    @classmethod
    def from_env(cls) -> ADConfig:
        e = os.environ.get
        return cls(
            host=e("AD_HOST", "127.0.0.1"),
            port=int(e("AD_PORT", "636")),
            domain=e("AD_DOMAIN", "prairieridge.lan"),
            bind_user=e("AD_BIND_USER", "svc-beacon"),
            bind_password=e("AD_BIND_PASSWORD", ""),
            ca_file=e("AD_CA_FILE"),
        )


@dataclass
class User:
    sam: str
    dn: str
    display_name: str
    first: str | None = None
    last: str | None = None
    title: str | None = None
    department: str | None = None
    mail: str | None = None
    manager: str | None = None
    enabled: bool = True
    locked: bool = False
    password_never_expires: bool = False
    must_change_password: bool = False
    bad_password_count: int = 0
    groups: list[str] = field(default_factory=list)
    created: str | None = None
    last_logon: str | None = None
    description: str | None = None
    ou: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def cn_of(dn: str) -> str:
    return dn.split(",", 1)[0].split("=", 1)[1]


def generate_password(length: int = 16) -> str:
    """Random password that satisfies AD complexity (upper, lower, digit, symbol)."""
    alphabet = string.ascii_letters + string.digits + "!@#$%*-_=+"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in pw)
            and any(c.isupper() for c in pw)
            and any(c.isdigit() for c in pw)
            and any(c in "!@#$%*-_=+" for c in pw)
        ):
            return pw


def _ts(v) -> str | None:
    if v is None or v == [] or v == "":
        return None
    if isinstance(v, datetime):
        if v.year < 1700:
            return None
        return v.astimezone(UTC).isoformat()
    return str(v)


class Directory:
    def __init__(self, cfg: ADConfig | None = None):
        self.cfg = cfg or ADConfig.from_env()
        tls = ldap3.Tls(
            validate=ssl.CERT_REQUIRED if self.cfg.ca_file else ssl.CERT_NONE,
            ca_certs_file=self.cfg.ca_file,
            version=ssl.PROTOCOL_TLS_CLIENT,
        )
        self.server = ldap3.Server(self.cfg.host, port=self.cfg.port, use_ssl=True, tls=tls, connect_timeout=5)
        self._conn: ldap3.Connection | None = None
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ connection
    @property
    def conn(self) -> ldap3.Connection:
        if self._conn is None or not self._conn.bound:
            self._conn = ldap3.Connection(
                self.server,
                f"{self.cfg.bind_user}@{self.cfg.domain}",
                self.cfg.bind_password,
                auto_bind=True,
                raise_exceptions=False,
                receive_timeout=10,
            )
        return self._conn

    def _check(self, ok: bool, what: str) -> None:
        if not ok:
            r = self.conn.result
            raise DirectoryError(f"{what}: {r.get('description')} {r.get('message', '')}".strip())

    def ping(self) -> bool:
        try:
            with self._lock:
                return self.conn.search(self.cfg.base_dn, "(objectClass=domain)", search_scope=ldap3.BASE)
        except LDAPException:
            self._conn = None
            return False

    def verify_password(self, sam: str, password: str) -> bool:
        """A real bind as the user (each failure increments badPwdCount and can lock the account)."""
        c = ldap3.Connection(self.server, f"{sam}@{self.cfg.domain}", password, raise_exceptions=False)
        try:
            return bool(c.bind())
        finally:
            c.unbind()

    # ------------------------------------------------------------------ structure
    def ou_dn(self, *path: str) -> str:
        """ou_dn("Users", "Engineering") -> OU=Engineering,OU=Users,OU=Prairie Ridge,DC=..."""
        return ",".join([f"OU={p}" for p in reversed(path)] + [self.cfg.company_dn])

    def ensure_ou(self, *path: str) -> str:
        with self._lock:
            for i in range(1, len(path) + 1):
                dn = self.ou_dn(*path[:i])
                if not self.conn.search(dn, "(objectClass=organizationalUnit)", search_scope=ldap3.BASE):
                    self._check(self.conn.add(dn, "organizationalUnit"), f"create OU {dn}")
            return self.ou_dn(*path)

    def ensure_group(self, name: str, description: str = "") -> str:
        dn = f"CN={name},{self.ou_dn('Groups')}"
        with self._lock:
            if not self.conn.search(dn, "(objectClass=group)", search_scope=ldap3.BASE):
                attrs = {"sAMAccountName": name, "groupType": -2147483646}  # global security group
                if description:
                    attrs["description"] = description
                self._check(self.conn.add(dn, ["top", "group"], attrs), f"create group {name}")
        return dn

    def tree(self) -> list[dict]:
        """OU tree under the company OU with user counts."""
        with self._lock:
            self.conn.search(self.cfg.company_dn, "(objectClass=organizationalUnit)", attributes=["distinguishedName"])

            def path(dn: str) -> list[str]:
                rel = dn[: -len(self.cfg.company_dn)].rstrip(",")
                return [p.split("=", 1)[1] for p in reversed(rel.split(","))] if rel else []

            ous = sorted((e.entry_dn for e in self.conn.entries if e.entry_dn != self.cfg.company_dn), key=path)
            out = []
            for dn in ous:
                self.conn.search(dn, "(&(objectCategory=person)(objectClass=user))", search_scope=ldap3.LEVEL, attributes=["cn"])
                users = len(self.conn.entries)
                self.conn.search(dn, "(objectClass=group)", search_scope=ldap3.LEVEL, attributes=["cn"])
                out.append({"dn": dn, "name": cn_of(dn), "depth": len(path(dn)), "users": users, "groups": len(self.conn.entries)})
            return out

    # ------------------------------------------------------------------ users: read
    def _to_user(self, e) -> User:
        a = e.entry_attributes_as_dict
        uac = int((a.get("userAccountControl") or [NORMAL_ACCOUNT])[0])
        lockout = (a.get("lockoutTime") or [None])[0]
        locked = isinstance(lockout, datetime) and lockout.year > 1700
        pls = (a.get("pwdLastSet") or [None])[0]
        dn = e.entry_dn
        g = lambda k: (a.get(k) or [None])[0]  # noqa: E731
        return User(
            sam=g("sAMAccountName"),
            dn=dn,
            display_name=g("displayName") or cn_of(dn),
            first=g("givenName"),
            last=g("sn"),
            title=g("title"),
            department=g("department"),
            mail=g("mail"),
            manager=cn_of(g("manager")) if g("manager") else None,
            enabled=not (uac & ACCOUNTDISABLE),
            locked=locked,
            password_never_expires=bool(uac & DONT_EXPIRE_PASSWORD),
            must_change_password=isinstance(pls, datetime) and pls.year < 1700,
            bad_password_count=int(g("badPwdCount") or 0),
            groups=sorted(cn_of(x) for x in a.get("memberOf", [])),
            created=_ts(g("whenCreated")),
            last_logon=_ts(g("lastLogonTimestamp")),
            description=g("description"),
            ou=dn.split(",", 1)[1],
        )

    def get_user(self, sam: str) -> User:
        with self._lock:
            self.conn.search(
                self.cfg.base_dn, f"(&(objectCategory=person)(sAMAccountName={escape_filter_chars(sam)}))", attributes=USER_ATTRS
            )
            if not self.conn.entries:
                raise DirectoryError(f"no such user: {sam}")
            return self._to_user(self.conn.entries[0])

    def find_users(self, query: str = "", limit: int = 200, base: str | None = None) -> list[User]:
        q = escape_filter_chars(query)
        flt = (
            "(&(objectCategory=person)(objectClass=user)"
            + (f"(|(sAMAccountName=*{q}*)(displayName=*{q}*)(department=*{q}*)(title=*{q}*))" if q else "")
            + ")"
        )
        with self._lock:
            self.conn.search(base or self.cfg.company_dn, flt, attributes=USER_ATTRS, size_limit=limit)
            return sorted((self._to_user(e) for e in self.conn.entries), key=lambda u: u.display_name.lower())

    def group_members(self, group: str) -> list[str]:
        with self._lock:
            self.conn.search(self.cfg.base_dn, f"(&(objectClass=group)(cn={escape_filter_chars(group)}))", attributes=["member"])
            if not self.conn.entries:
                raise DirectoryError(f"no such group: {group}")
            return sorted(cn_of(m) for m in self.conn.entries[0].entry_attributes_as_dict.get("member", []))

    def group_member_users(self, group: str) -> list[User]:
        """Members of a group as full user records (direct membership)."""
        with self._lock:
            self.conn.search(self.cfg.base_dn, f"(&(objectClass=group)(cn={escape_filter_chars(group)}))", attributes=["cn"])
            if not self.conn.entries:
                raise DirectoryError(f"no such group: {group}")
            gdn = self.conn.entries[0].entry_dn
            self.conn.search(
                self.cfg.base_dn,
                f"(&(objectCategory=person)(objectClass=user)(memberOf={escape_filter_chars(gdn)}))",
                attributes=USER_ATTRS,
            )
            return sorted((self._to_user(e) for e in self.conn.entries), key=lambda u: u.display_name.lower())

    def groups(self) -> list[dict]:
        with self._lock:
            self.conn.search(self.ou_dn("Groups"), "(objectClass=group)", attributes=["cn", "description", "member"])
            return sorted(
                (
                    {"name": e.cn.value, "description": e.description.value, "members": len(e.entry_attributes_as_dict.get("member", []))}
                    for e in self.conn.entries
                ),
                key=lambda g: g["name"],
            )

    # ------------------------------------------------------------------ users: write
    def _unique_sam(self, first: str, last: str) -> str:
        stem = re.sub(r"[^a-z]", "", (first[:1] + last).lower())[:18] or "user"
        sam, n = stem, 1
        while True:
            self.conn.search(self.cfg.base_dn, f"(sAMAccountName={sam})", attributes=["cn"])
            if not self.conn.entries:
                return sam
            n += 1
            sam = f"{stem}{n}"

    def create_user(
        self,
        first: str,
        last: str,
        department: str,
        title: str = "",
        manager: str | None = None,
        password: str | None = None,
        enabled: bool = True,
        must_change: bool = True,
    ) -> tuple[User, str]:
        if department not in DEPARTMENTS:
            raise DirectoryError(f"unknown department {department!r}")
        password = password or generate_password()
        with self._lock:
            ou = self.ensure_ou("Users", department)
            sam = self._unique_sam(first, last)
            display = f"{first} {last}"
            cn = display
            self.conn.search(ou, f"(cn={escape_filter_chars(cn)})", search_scope=ldap3.LEVEL)
            if self.conn.entries:
                cn = f"{display} ({sam})"
            dn = f"CN={escape_rdn(cn)},{ou}"
            attrs = {
                "sAMAccountName": sam,
                "userPrincipalName": f"{sam}@{self.cfg.domain}",
                "givenName": first,
                "sn": last,
                "displayName": display,
                "department": department,
                "mail": f"{sam}@{self.cfg.domain}",
                "company": "Prairie Ridge Engineering",
            }
            if title:
                attrs["title"] = title
            if manager:
                attrs["manager"] = self.get_user(manager).dn
            self._check(self.conn.add(dn, ["top", "person", "organizationalPerson", "user"], attrs), f"create user {sam}")
            self._set_password(dn, password)
            changes = {"userAccountControl": [(ldap3.MODIFY_REPLACE, [NORMAL_ACCOUNT | (0 if enabled else ACCOUNTDISABLE)])]}
            if must_change:
                changes["pwdLastSet"] = [(ldap3.MODIFY_REPLACE, [0])]
            self._check(self.conn.modify(dn, changes), f"enable {sam}")
            return self.get_user(sam), password

    def _set_password(self, dn: str, password: str) -> None:
        self._check(self.conn.modify(dn, {"unicodePwd": [(ldap3.MODIFY_REPLACE, [f'"{password}"'.encode("utf-16-le")])]}), "set password")

    def reset_password(self, sam: str, must_change: bool = True) -> str:
        pw = generate_password()
        with self._lock:
            u = self.get_user(sam)
            self._set_password(u.dn, pw)
            changes = {"lockoutTime": [(ldap3.MODIFY_REPLACE, [0])]}
            if must_change:
                changes["pwdLastSet"] = [(ldap3.MODIFY_REPLACE, [0])]
            self._check(self.conn.modify(u.dn, changes), f"reset {sam}")
        return pw

    def unlock(self, sam: str) -> User:
        with self._lock:
            u = self.get_user(sam)
            self._check(self.conn.modify(u.dn, {"lockoutTime": [(ldap3.MODIFY_REPLACE, [0])]}), f"unlock {sam}")
            return self.get_user(sam)

    def set_enabled(self, sam: str, enabled: bool) -> User:
        with self._lock:
            u = self.get_user(sam)
            self.conn.search(u.dn, "(objectClass=user)", search_scope=ldap3.BASE, attributes=["userAccountControl"])
            uac = int(self.conn.entries[0].userAccountControl.value)
            uac = (uac & ~ACCOUNTDISABLE) if enabled else (uac | ACCOUNTDISABLE)
            self._check(self.conn.modify(u.dn, {"userAccountControl": [(ldap3.MODIFY_REPLACE, [uac])]}), f"set enabled {sam}")
            return self.get_user(sam)

    def add_to_groups(self, sam: str, groups: list[str]) -> list[str]:
        added = []
        with self._lock:
            u = self.get_user(sam)
            for g in groups:
                gdn = self.ensure_group(g)
                if g in u.groups:
                    continue
                self._check(self.conn.modify(gdn, {"member": [(ldap3.MODIFY_ADD, [u.dn])]}), f"add {sam} to {g}")
                added.append(g)
        return added

    def remove_from_groups(self, sam: str, groups: list[str] | None = None) -> list[str]:
        """Remove from the given groups, or every group under the company OU when groups is None."""
        removed = []
        with self._lock:
            u = self.get_user(sam)
            for g in u.groups if groups is None else groups:
                self.conn.search(self.cfg.company_dn, f"(&(objectClass=group)(cn={escape_filter_chars(g)}))")
                if not self.conn.entries:
                    continue
                self._check(
                    self.conn.modify(self.conn.entries[0].entry_dn, {"member": [(ldap3.MODIFY_DELETE, [u.dn])]}), f"remove {sam} from {g}"
                )
                removed.append(g)
        return removed

    def move(self, sam: str, *ou_path: str) -> User:
        with self._lock:
            u = self.get_user(sam)
            target = self.ensure_ou(*ou_path)
            rdn = u.dn.split(",", 1)[0]
            self._check(self.conn.modify_dn(u.dn, rdn, new_superior=target), f"move {sam}")
            return self.get_user(sam)

    def set_attributes(self, sam: str, **attrs) -> User:
        with self._lock:
            u = self.get_user(sam)
            self._check(self.conn.modify(u.dn, {k: [(ldap3.MODIFY_REPLACE, [v])] for k, v in attrs.items()}), f"update {sam}")
            return self.get_user(sam)

    def delete_user(self, sam: str) -> None:
        with self._lock:
            self._check(self.conn.delete(self.get_user(sam).dn), f"delete {sam}")

    # ------------------------------------------------------------------ hygiene report
    def health_report(self, stale_days: int = 90) -> dict:
        now = time.time()
        users = self.find_users(base=self.cfg.base_dn, limit=2000)
        people = [u for u in users if u.sam and not u.sam.endswith("$") and u.sam not in ("krbtgt", "Guest")]
        priv = {}
        for g in ("Domain Admins", "Enterprise Admins", "Schema Admins"):
            try:
                priv[g] = self.group_members(g)
            except DirectoryError:
                priv[g] = []

        def age_days(iso):
            return None if not iso else (now - datetime.fromisoformat(iso).timestamp()) / 86400

        managers = {u.manager for u in people if u.manager}
        findings = []
        for u in people:
            if not u.ou.endswith(self.cfg.company_dn):
                continue
            svc = "Service Accounts" in u.ou
            if u.locked:
                findings.append(
                    {"severity": "medium", "check": "Locked out", "user": u.sam, "detail": f"{u.bad_password_count} bad passwords"}
                )
            if not u.enabled and u.groups:
                findings.append(
                    {"severity": "high", "check": "Disabled account still in groups", "user": u.sam, "detail": ", ".join(u.groups)}
                )
            if u.password_never_expires and not svc:
                findings.append({"severity": "medium", "check": "Password never expires", "user": u.sam, "detail": u.title or ""})
            last = age_days(u.last_logon)
            created = age_days(u.created) or 0
            if u.enabled and not svc and ((last is not None and last > stale_days) or (last is None and created > 30)):
                findings.append(
                    {
                        "severity": "low",
                        "check": "Stale account",
                        "user": u.sam,
                        "detail": "never logged on" if last is None else f"last logon {int(last)} days ago",
                    }
                )
            if u.enabled and not u.manager and not svc and "Disabled" not in u.ou and u.display_name not in managers:
                findings.append({"severity": "low", "check": "No manager set", "user": u.sam, "detail": u.department or ""})
        order = {"high": 0, "medium": 1, "low": 2}
        findings.sort(key=lambda f: (order[f["severity"]], f["check"], f["user"]))
        company = [u for u in people if u.ou.endswith(self.cfg.company_dn)]
        return {
            "generated": datetime.now(UTC).isoformat(),
            "totals": {
                "users": len(company),
                "enabled": sum(u.enabled for u in company),
                "disabled": sum(not u.enabled for u in company),
                "locked": sum(u.locked for u in company),
                "must_change_password": sum(u.must_change_password for u in company),
            },
            "privileged": priv,
            "findings": findings,
        }
