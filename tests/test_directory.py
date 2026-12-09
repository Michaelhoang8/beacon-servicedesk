"""Against a real Samba Active Directory domain controller, bound as the delegated svc-beacon account."""

import ldap3
import pytest

from beacon.directory import DirectoryError


def test_service_account_is_least_privilege(ad, cleanup, tag):
    u, _ = ad.create_user("Priv", f"Test{tag}", "IT")
    cleanup.append(u.sam)
    ok = ad.conn.modify(f"CN=Domain Admins,CN=Users,{ad.cfg.base_dn}", {"member": [(ldap3.MODIFY_ADD, [u.dn])]})
    assert not ok and ad.conn.result["description"] == "insufficientAccessRights"
    assert u.sam not in ad.group_members("Domain Admins")


def test_new_user_lands_in_department_ou_and_must_change_password(ad, cleanup, tag):
    u, pw = ad.create_user("Nora", f"Quill{tag}", "Engineering", "Process Engineer", manager="mlindqvist")
    cleanup.append(u.sam)
    assert u.ou.startswith("OU=Engineering,OU=Users,OU=Prairie Ridge")
    assert u.enabled and u.must_change_password and u.manager == "Margaret Lindqvist"
    assert len(pw) >= 16
    assert not ad.verify_password(u.sam, pw)  # AD refuses a normal sign-in until the password is changed


def test_password_reset_and_real_sign_in(ad, cleanup, tag):
    u, _ = ad.create_user("Reset", f"Me{tag}", "Finance")
    cleanup.append(u.sam)
    pw = ad.reset_password(u.sam, must_change=False)
    assert ad.verify_password(u.sam, pw)
    assert not ad.verify_password(u.sam, pw + "x")


def test_lockout_after_five_bad_passwords_then_unlock(ad, cleanup, tag):
    u, _ = ad.create_user("Lock", f"Out{tag}", "Field Operations")
    cleanup.append(u.sam)
    pw = ad.reset_password(u.sam, must_change=False)
    for _ in range(5):
        ad.verify_password(u.sam, "definitely-wrong")
    assert ad.get_user(u.sam).locked
    assert not ad.verify_password(u.sam, pw)  # even the right password is refused while locked
    ad.unlock(u.sam)
    assert not ad.get_user(u.sam).locked and ad.verify_password(u.sam, pw)


def test_group_membership_and_disable(ad, cleanup, tag):
    u, _ = ad.create_user("Grp", f"User{tag}", "Human Resources")
    cleanup.append(u.sam)
    pw = ad.reset_password(u.sam, must_change=False)
    assert ad.add_to_groups(u.sam, ["GG-All-Staff", "FS-HR-RW"]) == ["GG-All-Staff", "FS-HR-RW"]
    assert ad.add_to_groups(u.sam, ["GG-All-Staff"]) == []  # idempotent
    assert u.display_name in ad.group_members("FS-HR-RW")
    ad.set_enabled(u.sam, False)
    assert not ad.verify_password(u.sam, pw)
    report = ad.health_report()
    assert any(f["user"] == u.sam and f["check"] == "Disabled account still in groups" for f in report["findings"])
    assert sorted(ad.remove_from_groups(u.sam)) == ["FS-HR-RW", "GG-All-Staff"]
    moved = ad.move(u.sam, "Disabled Users")
    assert moved.ou.startswith("OU=Disabled Users")


def test_duplicate_names_get_unique_usernames(ad, cleanup, tag):
    a, _ = ad.create_user("Sam", f"Twin{tag}", "IT")
    b, _ = ad.create_user("Sam", f"Twin{tag}", "IT")
    cleanup += [a.sam, b.sam]
    assert a.sam != b.sam and b.sam.endswith("2")


def test_unknown_department_and_user(ad):
    with pytest.raises(DirectoryError):
        ad.create_user("A", "B", "Marketing")
    with pytest.raises(DirectoryError, match="no such user"):
        ad.get_user("nobody-here")


def test_ou_tree(ad):
    names = [o["name"] for o in ad.tree()]
    assert {"Users", "Engineering", "Groups", "Disabled Users", "Service Accounts"} <= set(names)
