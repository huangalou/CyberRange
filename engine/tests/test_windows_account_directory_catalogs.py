"""Windows 帳號與目錄事件:4740、4771、4776、4728/4732/4756、4722/4724/4725/4726、5136。"""
from __future__ import annotations

import json
from functools import cache

import pytest
from jinja2 import UndefinedError

from cyberrange import find_spec, load_spec, render_one


@cache  # find_spec 會解析整個 catalog,每個 log_type 只找一次
def _load(log_type: str):
    return load_spec(find_spec("microsoft", "windows", "2022", log_type))


LOCKOUT = "security.event_id_4740"
PREAUTH = "security.event_id_4771"
NTLM = "security.event_id_4776"
GROUP = "security.group_member_added"
ACCOUNT = "security.account_management"
DIRECTORY = "security.event_id_5136"

DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333"
SUBJECT = ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId"]
TARGET = ["TargetUserName", "TargetDomainName", "TargetSid"]
GROUP_FIELDS = ["MemberName", "MemberSid", *TARGET, *SUBJECT, "PrivilegeList"]

# (log_type, params, event id, action, task, EventData 欄位順序)
EVENTS = [
    (LOCKOUT, {}, 4740, "A user account was locked out",
     "User Account Management", [*TARGET, *SUBJECT]),
    (PREAUTH, {}, 4771, "Kerberos pre-authentication failed",
     "Kerberos Authentication Service",
     ["TargetUserName", "TargetSid", "ServiceName", "TicketOptions", "Status", "PreAuthType",
      "IpAddress", "IpPort", "CertIssuerName", "CertSerialNumber", "CertThumbprint"]),
    (NTLM, {}, 4776, "The computer attempted to validate the credentials for an account",
     "Credential Validation", ["PackageName", "TargetUserName", "Workstation", "Status"]),
    (GROUP, {"event_id": "4728"}, 4728,
     "A member was added to a security-enabled global group",
     "Security Group Management", GROUP_FIELDS),
    (GROUP, {"event_id": "4732"}, 4732,
     "A member was added to a security-enabled local group",
     "Security Group Management", GROUP_FIELDS),
    (GROUP, {"event_id": "4756"}, 4756,
     "A member was added to a security-enabled universal group",
     "Security Group Management", GROUP_FIELDS),
    (ACCOUNT, {"event_id": "4722"}, 4722, "A user account was enabled",
     "User Account Management", [*TARGET, *SUBJECT]),
    (ACCOUNT, {"event_id": "4724"}, 4724,
     "An attempt was made to reset an account's password",
     "User Account Management", [*TARGET, *SUBJECT]),
    (ACCOUNT, {"event_id": "4725"}, 4725, "A user account was disabled",
     "User Account Management", [*TARGET, *SUBJECT]),
    # 四個帳號管理事件裡只有 4726 帶 PrivilegeList
    (ACCOUNT, {"event_id": "4726"}, 4726, "A user account was deleted",
     "User Account Management", [*TARGET, *SUBJECT, "PrivilegeList"]),
    (DIRECTORY, {}, 5136, "A directory service object was modified",
     "Directory Service Changes",
     ["OpCorrelationID", "AppCorrelationID", *SUBJECT, "DSName", "DSType", "ObjectDN",
      "ObjectGUID", "ObjectClass", "AttributeLDAPDisplayName", "AttributeSyntaxOID",
      "AttributeValue", "OperationType"]),
]
# ECS event.category / event.type。5136 依 Elastic 的 Windows security pipeline,
# 其餘依 Winlogbeat security module 的測試資料
ECS = {
    4740: (["iam"], ["user", "change"]),
    4771: (["authentication"], ["start"]),
    4776: (["authentication"], ["start"]),
    4728: (["iam"], ["group", "change"]),
    4732: (["iam"], ["group", "change"]),
    4756: (["iam"], ["group", "change"]),
    4722: (["iam"], ["user", "change"]),
    4724: (["iam"], ["user", "change"]),
    4725: (["iam"], ["user", "deletion"]),
    4726: (["iam"], ["user", "deletion"]),
    5136: (["iam", "configuration"], ["admin", "change"]),
}
LOG_TYPES = [LOCKOUT, PREAUTH, NTLM, GROUP, ACCOUNT, DIRECTORY]


def _doc(log_type: str, params: dict | None = None) -> dict:
    line = render_one(_load(log_type), params)
    assert "\n" not in line
    header, body = line[:line.index("{")], line[line.index("{"):]
    assert header.startswith("<134>") and header.endswith(" WIN-DC01 ")
    return json.loads(body)


def _event_data(log_type: str, params: dict | None = None) -> dict:
    return _doc(log_type, params)["winlog"]["event_data"]


@pytest.mark.parametrize(("log_type", "params", "event_id", "action", "task", "fields"), EVENTS,
                         ids=[str(e[2]) for e in EVENTS])
def test_envelope_and_field_order_match_the_event_schema(
        log_type, params, event_id, action, task, fields) -> None:
    doc = _doc(log_type, params)
    assert (doc["event"]["code"], doc["winlog"]["event_id"]) == (event_id, event_id)
    assert (doc["event"]["action"], doc["winlog"]["task"]) == (action, task)
    assert (doc["event"]["category"], doc["event"]["type"]) == ECS[event_id]
    assert list(doc["winlog"]["event_data"]) == fields
    assert all(isinstance(v, str) for v in doc["winlog"]["event_data"].values())


@pytest.mark.parametrize("log_type", LOG_TYPES)
def test_every_random_variant_is_valid_json_with_consistent_result(log_type) -> None:
    for _ in range(200):
        doc = _doc(log_type)
        assert doc["event"]["code"] == doc["winlog"]["event_id"]
        expected = {"success": ["Audit Success"], "failure": ["Audit Failure"]}
        assert doc["winlog"]["keywords"] == expected[doc["event"]["outcome"]]


@pytest.mark.parametrize("log_type", [LOCKOUT, GROUP, ACCOUNT, DIRECTORY])
def test_success_only_events(log_type) -> None:
    assert {_doc(log_type)["event"]["outcome"] for _ in range(50)} == {"success"}


@pytest.mark.parametrize(("log_type", "event_ids"), [
    (GROUP, {4728, 4732, 4756}), (ACCOUNT, {4722, 4724, 4725, 4726})])
def test_multi_event_files_emit_every_event_by_default(log_type, event_ids) -> None:
    assert {_doc(log_type)["event"]["code"] for _ in range(300)} == event_ids


@pytest.mark.parametrize(("log_type", "param"), [
    (GROUP, "event_id"), (ACCOUNT, "event_id"), (PREAUTH, "failure"),
    (NTLM, "result"), (DIRECTORY, "change"), (DIRECTORY, "operation")])
def test_unknown_selector_value_is_an_error_not_a_half_empty_event(log_type, param) -> None:
    with pytest.raises(UndefinedError):
        render_one(_load(log_type), {param: "no_such_value"})


# ── 4740 ──────────────────────────────────────────────────────────────

def test_4740_caller_computer_is_carried_in_target_domain_name() -> None:
    ed = _event_data(LOCKOUT, {"caller_computer": "WS-TEST-01", "target_user": "bob"})
    assert (ed["TargetUserName"], ed["TargetDomainName"]) == ("bob", "WS-TEST-01")


def test_4740_is_reported_by_the_domain_controller_itself() -> None:
    ed = _event_data(LOCKOUT)
    assert [ed[k] for k in SUBJECT] == ["S-1-5-18", "WIN-DC01$", "LAB", "0x3e7"]


# ── 4771 ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize(("failure", "status", "preauth_type"), [
    ("bad_password", "0x18", "2"),
    ("client_revoked", "0x12", "0"),
    ("smartcard_unsupported", "0x10", "15")])
def test_4771_status_and_preauth_type_follow_failure(failure, status, preauth_type) -> None:
    doc = _doc(PREAUTH, {"failure": failure})
    ed = doc["winlog"]["event_data"]
    assert (ed["Status"], ed["PreAuthType"]) == (status, preauth_type)
    assert doc["event"]["outcome"] == "failure"


def test_4771_client_address_and_empty_certificate_fields() -> None:
    ed = _event_data(PREAUTH, {"src_pool": "198.51.100.5", "target_user": "alice"})
    assert (ed["IpAddress"], ed["TargetUserName"]) == ("::ffff:198.51.100.5", "alice")
    assert ed["ServiceName"] == "krbtgt/LAB"
    assert {ed["CertIssuerName"], ed["CertSerialNumber"], ed["CertThumbprint"]} == {""}


def test_4771_ipv6_source_is_not_mapped() -> None:
    assert _event_data(PREAUTH, {"src_pool": "::1"})["IpAddress"] == "::1"


# ── 4776 ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize(("result", "status", "outcome", "keyword"), [
    ("success", "0x0", "success", "Audit Success"),
    ("bad_password", "0xc000006a", "failure", "Audit Failure"),
    ("unknown_user", "0xc0000064", "failure", "Audit Failure"),
    ("account_disabled", "0xc0000072", "failure", "Audit Failure"),
    ("locked_out", "0xc0000234", "failure", "Audit Failure")])
def test_4776_outcome_keywords_and_status_agree(result, status, outcome, keyword) -> None:
    doc = _doc(NTLM, {"result": result})
    assert doc["winlog"]["event_data"]["Status"] == status
    assert (doc["event"]["outcome"], doc["winlog"]["keywords"]) == (outcome, [keyword])


def test_4776_pinned_status_still_drives_the_outcome() -> None:
    doc = _doc(NTLM, {"result": "success", "status": "0xc0000071"})
    assert (doc["event"]["outcome"], doc["winlog"]["keywords"]) == ("failure", ["Audit Failure"])


def test_4776_workstation_and_package() -> None:
    ed = _event_data(NTLM, {"workstation": "WS-TEST-01", "target_user_pool": "carol"})
    assert (ed["Workstation"], ed["TargetUserName"]) == ("WS-TEST-01", "carol")
    assert ed["PackageName"] == "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0"


# ── 4728 / 4732 / 4756 ────────────────────────────────────────────────

@pytest.mark.parametrize(("event_id", "group", "domain", "sid"), [
    ("4728", "Domain Admins", "LAB", f"{DOMAIN_SID}-512"),
    ("4732", "Administrators", "Builtin", "S-1-5-32-544"),
    ("4756", "Enterprise Admins", "LAB", f"{DOMAIN_SID}-519")])
def test_group_follows_the_event_scope(event_id, group, domain, sid) -> None:
    ed = _event_data(GROUP, {"event_id": event_id})
    assert [ed[k] for k in TARGET] == [group, domain, sid]


def test_group_and_member_can_be_pinned() -> None:
    ed = _event_data(GROUP, {"event_id": "4728", "group_name": "App Operators",
                             "member_user": "carol", "fqdn_suffix": "corp.example.com"})
    assert (ed["TargetUserName"], ed["TargetDomainName"]) == ("App Operators", "LAB")
    assert ed["TargetSid"].startswith(f"{DOMAIN_SID}-")
    assert ed["MemberName"] == "CN=carol,CN=Users,DC=corp,DC=example,DC=com"


# ── 4722 / 4724 / 4725 / 4726 ─────────────────────────────────────────

def test_account_management_users_can_be_pinned() -> None:
    for event_id in ("4722", "4724", "4725", "4726"):
        ed = _event_data(ACCOUNT, {"event_id": event_id, "target_user": "carol",
                                   "subject_user": "Administrator"})
        assert (ed["TargetUserName"], ed["SubjectUserName"]) == ("carol", "Administrator")
        assert ed["SubjectUserSid"] == f"{DOMAIN_SID}-500"


@pytest.mark.parametrize(("log_type", "name_key", "sid_key"), [
    (LOCKOUT, "TargetUserName", "TargetSid"), (PREAUTH, "TargetUserName", "TargetSid"),
    (ACCOUNT, "TargetUserName", "TargetSid"), (ACCOUNT, "SubjectUserName", "SubjectUserSid"),
    (GROUP, "MemberName", "MemberSid"), (GROUP, "SubjectUserName", "SubjectUserSid"),
    (DIRECTORY, "SubjectUserName", "SubjectUserSid")])
def test_same_account_always_has_the_same_sid(log_type, name_key, sid_key) -> None:
    sids: dict[str, set[str]] = {}
    for _ in range(150):
        ed = _event_data(log_type)
        sids.setdefault(ed[name_key], set()).add(ed[sid_key])
    assert len(sids) > 1 and all(len(v) == 1 for v in sids.values())
    assert len({s for v in sids.values() for s in v}) == len(sids)


# ── 5136 ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize(("change", "object_class", "dn", "attribute", "syntax"), [
    ("user_account_control", "user", "CN=svc_backup,CN=Users,DC=lab,DC=local",
     "userAccountControl", "2.5.5.9"),
    ("user_spn", "user", "CN=svc_backup,CN=Users,DC=lab,DC=local",
     "servicePrincipalName", "2.5.5.12"),
    ("gpo_version", "groupPolicyContainer",
     "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=lab,DC=local",
     "versionNumber", "2.5.5.9"),
    ("adminsdholder_acl", "container", "CN=AdminSDHolder,CN=System,DC=lab,DC=local",
     "nTSecurityDescriptor", "2.5.5.15")])
def test_5136_object_and_attribute_follow_change(change, object_class, dn, attribute, syntax) -> None:
    ed = _event_data(DIRECTORY, {"change": change})
    assert (ed["ObjectClass"], ed["ObjectDN"]) == (object_class, dn)
    assert (ed["AttributeLDAPDisplayName"], ed["AttributeSyntaxOID"]) == (attribute, syntax)
    assert (ed["DSName"], ed["DSType"]) == ("lab.local", "%%14676")


def test_5136_operation_type_and_value_follow_operation() -> None:
    for change in ("user_account_control", "user_spn", "gpo_version", "adminsdholder_acl"):
        added, deleted = (_event_data(DIRECTORY, {"change": change, "operation": op})
                          for op in ("value_added", "value_deleted"))
        assert (added["OperationType"], deleted["OperationType"]) == ("%%14674", "%%14675")
        assert added["AttributeValue"] and deleted["AttributeValue"]
        assert added["AttributeValue"] != deleted["AttributeValue"]
        assert added["ObjectGUID"] == deleted["ObjectGUID"]


def test_5136_object_and_attribute_can_be_pinned() -> None:
    ed = _event_data(DIRECTORY, {
        "object_class": "domainDNS", "object_dn": "DC=lab,DC=local", "attribute": "gPLink",
        "attribute_syntax": "2.5.5.12", "attribute_value": "example",
        "op_correlation_id": "{00000000-0000-0000-0000-000000000001}"})
    assert (ed["ObjectClass"], ed["ObjectDN"], ed["AttributeLDAPDisplayName"],
            ed["AttributeSyntaxOID"], ed["AttributeValue"], ed["OpCorrelationID"]) == (
        "domainDNS", "DC=lab,DC=local", "gPLink", "2.5.5.12", "example",
        "{00000000-0000-0000-0000-000000000001}")
