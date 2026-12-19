"""drift live_class: a live-only identity leaves the exit code only when AWS itself made it.

Only a ROLE can be service-linked or aws-reserved. The decision reads only Allow statements, and any statement it cannot
read exactly (NotPrincipal, unknown principals, an effect that is not Allow or Deny, an Allow that names no principal)
makes the role not-in-code. Service-linked: every Allow principal is a Service. Aws-reserved: the role sits under
/aws-reserved/sso.amazonaws.com/ and every Allow principal is the Identity Center SAML provider of the snapshot's own
account. Whatever the class, a live ACC001/ACC002 failure still drives exit 1."""
from __future__ import annotations

import json
import urllib.parse
from typing import Any

import pytest

from infragraph_slicer import drift, iam
from infragraph_slicer.live_model import LivePolicyDoc

from test_drift_cli import ACCT, ESCALATE, _reserved, _sso_by_name, _with_path, classed, role, tree  # noqa: F401  (tree is a fixture)

OTHER = "999999999999"
SLR_PATH = "/aws-service-role/support.amazonaws.com/"
SSO_PATH = "/aws-reserved/sso.amazonaws.com/"
SVC = {"Effect": "Allow", "Principal": {"Service": "support.amazonaws.com"}, "Action": "sts:AssumeRole"}


def saml(account: str = ACCT) -> dict[str, Any]:
    return {"Effect": "Allow", "Principal": {"Federated": f"arn:aws:iam::{account}:saml-provider/AWSSSO_0123abcd_DO_NOT_DELETE"},
            "Action": "sts:AssumeRoleWithSAML"}


def doc(*statements: dict[str, Any]) -> LivePolicyDoc:
    raw = {"Version": "2012-10-17", "Statement": list(statements)}
    return LivePolicyDoc("trust", tuple(iam.parse_policy(raw, {"file": f"live:{ACCT}", "line": 1})), True, raw)


def cls(trust: LivePolicyDoc | None, path: str = SLR_PATH, kind: str = "role") -> str:
    return drift.live_class(kind, path, trust, ACCT)


def test_what_aws_makes_is_classed():
    assert cls(doc(SVC)) == drift.SERVICE_LINKED
    assert cls(doc(saml()), SSO_PATH) == drift.AWS_RESERVED
    assert cls(doc(saml()), SSO_PATH + "us-west-2/") == drift.AWS_RESERVED


@pytest.mark.parametrize("kind", ["user", "group", "policy"])
def test_only_a_role_can_be_service_linked_or_reserved(kind):
    assert cls(doc(SVC), SLR_PATH, kind) == drift.NOT_IN_CODE
    assert cls(doc(saml()), SSO_PATH, kind) == drift.NOT_IN_CODE


def test_deny_statements_do_not_decide_the_class():
    deny_foreign = {"Effect": "Deny", "Principal": {"AWS": f"arn:aws:iam::{OTHER}:root"}, "Action": "sts:AssumeRole"}
    assert cls(doc(SVC, deny_foreign)) == drift.SERVICE_LINKED
    assert cls(doc(deny_foreign | {"Principal": {"Service": "support.amazonaws.com"}})) == drift.NOT_IN_CODE  # no Allow at all


@pytest.mark.parametrize("extra", [
    pytest.param({"Effect": "Allow", "NotPrincipal": {"Service": "x.amazonaws.com"}, "Action": "sts:AssumeRole"}, id="allow-notprincipal"),
    pytest.param({"Effect": "Deny", "NotPrincipal": {"Service": "x.amazonaws.com"}, "Action": "sts:AssumeRole"}, id="deny-notprincipal"),
    pytest.param({"Effect": "Maybe", "Principal": {"Service": "x.amazonaws.com"}, "Action": "sts:AssumeRole"}, id="unknown-effect"),
    pytest.param({"Effect": "Allow", "Action": "sts:AssumeRole"}, id="allow-without-principal"),
    pytest.param({"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}, id="anyone"),
    pytest.param({"Effect": "Allow", "Principal": {"Service": ["x.amazonaws.com", 3]}, "Action": "sts:AssumeRole"}, id="non-string"),
])
def test_a_statement_that_cannot_be_read_exactly_makes_it_not_in_code(extra):
    assert cls(doc(SVC, extra)) == drift.NOT_IN_CODE
    assert cls(doc(saml(), extra), SSO_PATH) == drift.NOT_IN_CODE


def test_unknown_principals_make_it_not_in_code():
    unknown = iam.Statement("Allow", ["sts:AssumeRole"], [], [], [("Service", "x.amazonaws.com")], {}, "live", 1, principals_unknown=True)
    unknown_not = iam.Statement("Deny", ["sts:AssumeRole"], [], [], [], {}, "live", 1, not_principals_unknown=True)
    unknown_effect = iam.Statement("Allow", ["sts:AssumeRole"], [], [], [("Service", "x.amazonaws.com")], {}, "live", 1, effect_unknown=True)
    base = doc(SVC).statements
    for st in (unknown, unknown_not, unknown_effect):
        assert drift.live_class("role", SLR_PATH, LivePolicyDoc("trust", base + (st,), True), ACCT) == drift.NOT_IN_CODE


def test_reserved_needs_the_sso_path_and_the_snapshot_accounts_provider():
    assert cls(doc(saml(OTHER)), SSO_PATH) == drift.NOT_IN_CODE  # another account's Identity Center provider
    assert drift.live_class("role", "/", doc(saml()), ACCT) == drift.NOT_IN_CODE  # AWSReservedSSO_ name alone: path is /
    assert cls(doc(saml()), "/aws-reserved/other.amazonaws.com/") == drift.NOT_IN_CODE
    assert cls(doc(saml(), SVC), SSO_PATH) == drift.NOT_IN_CODE  # a second principal kind
    assert cls(doc(SVC), SSO_PATH) == drift.NOT_IN_CODE


def test_unread_trust_is_not_in_code():
    assert cls(None) == drift.NOT_IN_CODE
    assert cls(LivePolicyDoc("trust", (), False)) == drift.NOT_IN_CODE
    assert cls(doc()) == drift.NOT_IN_CODE


# ---- end to end through `drift --from` ----

def _trust(r: dict[str, Any], *statements: dict[str, Any]) -> dict[str, Any]:
    r["AssumeRolePolicyDocument"] = urllib.parse.quote(json.dumps({"Version": "2012-10-17", "Statement": list(statements)}))
    return r


@pytest.mark.parametrize("make", [
    pytest.param(lambda: _trust(_with_path(role("np", attached=()), SLR_PATH), SVC,
                                {"Effect": "Allow", "NotPrincipal": {"Service": "x.amazonaws.com"}, "Action": "sts:AssumeRole"}), id="notprincipal"),
    pytest.param(lambda: _trust(_with_path(role("nop", attached=()), SLR_PATH), SVC, {"Effect": "Allow", "Action": "sts:AssumeRole"}), id="no-principal"),
    pytest.param(lambda: _trust(_with_path(role("foreign_sso", attached=()), SSO_PATH), saml(OTHER)), id="foreign-sso-provider"),
    pytest.param(lambda: _sso_by_name("AWSReservedSSO_Admin_0123"), id="reserved-name-only"),
])
def test_backdoor_shapes_drive_exit_1(tmp_path, tree, capsys, make):  # noqa: F811
    rc, p = classed(tmp_path, tree, capsys, make())
    assert rc == 1 and p["live_only_classes"] == {"aws-reserved": 0, "service-linked": 0, "not-in-code": 1}


@pytest.mark.parametrize("make", [
    pytest.param(lambda: _reserved("AWSReservedSSO_Admin_0123", inline={"p": ESCALATE}), id="reserved"),
    pytest.param(lambda: _with_path(role("AWSServiceRoleForSupport", attached=(), inline={"p": ESCALATE}), SLR_PATH), id="service-linked"),
])
def test_a_managed_class_role_that_escalates_live_still_exits_1(tmp_path, tree, capsys, make):  # noqa: F811
    rc, p = classed(tmp_path, tree, capsys, make())
    classes = p["live_only_classes"]
    assert classes["not-in-code"] == 0 and classes["aws-reserved"] + classes["service-linked"] == 1  # the class is kept
    assert any(c["rule"] == "ACC001" and c["live"] == "fails" for c in p["controls"])
    assert rc == 1 and p["exit"] == 1
