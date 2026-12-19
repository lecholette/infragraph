"""drift compare + overlay + controls, offline: source graph versus a live IAM snapshot."""
from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import drift, store
from infragraph_slicer.live_model import parse_snapshot
from infragraph_slicer.tf_extractor import sync_root

ACCT = "111122223333"
PROVIDER = f'provider "aws" {{\n  allowed_account_ids = ["{ACCT}"]\n}}\n'
EC2_TRUST = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
S3_DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": "*"}]}
TF_ROLE = f'''
resource "aws_iam_role" "app" {{
  name = "app"
  assume_role_policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Principal={{Service="ec2.amazonaws.com"}}, Action="sts:AssumeRole"}}]}})
}}
resource "aws_iam_role_policy" "s3" {{
  name = "s3"
  role = aws_iam_role.app.id
  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action=["s3:GetObject","s3:ListBucket"], Resource="*"}}]}})
}}
resource "aws_iam_role_policy_attachment" "ro" {{
  role = aws_iam_role.app.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}}
'''


def role(name: str = "app", inline: dict[str, Any] | None = None, attached: list[str] | None = None, trust: Any = None,
         boundary: str | None = None, path: str = "/") -> dict[str, Any]:
    out: dict[str, Any] = {
        "RoleName": name, "Path": path, "Arn": f"arn:aws:iam::{ACCT}:role{path}{name}",
        "AssumeRolePolicyDocument": urllib.parse.quote(json.dumps(trust or EC2_TRUST)),
        "RolePolicyList": [{"PolicyName": n, "PolicyDocument": d} for n, d in (inline or {}).items()],
        "AttachedManagedPolicies": [{"PolicyName": a.rsplit("/", 1)[1], "PolicyArn": a} for a in attached or []],
    }
    if boundary:
        out["PermissionsBoundary"] = {"PermissionsBoundaryArn": boundary}
    return out


def live(roles: list[dict[str, Any]] | None = None, users: list[dict[str, Any]] | None = None,
         groups: list[dict[str, Any]] | None = None, policies: list[dict[str, Any]] | None = None) -> Any:
    return parse_snapshot({"RoleDetailList": roles or [], "UserDetailList": users or [], "GroupDetailList": groups or [],
                           "Policies": policies or []}, ACCT)


def src(tmp_path: Path, tf: str, extra: dict[str, str] | None = None) -> Any:
    root = tmp_path / "tree"
    root.mkdir(exist_ok=True)
    (root / "main.tf").write_text(tf)
    for name, body in (extra or {}).items():
        (root / name).write_text(body)
    db = tmp_path / "g.db"
    sync_root(root, db)
    return store.connect(db)


def run(tmp_path: Path, tf: str, snap: Any) -> drift.DriftReport:
    conn = src(tmp_path, tf)
    try:
        return drift.run(conn, snap, ACCT)
    finally:
        conn.close()


def status(rep: drift.DriftReport, kind: str, name: str, facet: str = "identity") -> str | None:
    for it in rep.items:
        if (it.kind, it.name, it.facet) == (kind, name, facet):
            return it.status
    return None


def good_live() -> Any:
    return live([role(inline={"s3": S3_DOC}, attached=["arn:aws:iam::aws:policy/ReadOnlyAccess"])])


def test_same_code_and_live_matches(tmp_path):
    rep = run(tmp_path, PROVIDER + TF_ROLE, good_live())
    assert status(rep, "role", "app") == "match"
    assert [i for i in rep.items if i.facet != "identity"] == []
    assert rep.exit_code == 0 and rep.summary()["role"]["match"] == 1


def test_normalization_ignores_order_list_vs_scalar_case_and_encoding(tmp_path):
    doc = {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": ["S3:listbucket", "s3:GETOBJECT"], "Resource": ["*"]}}
    snap = live([role(inline={"s3": urllib.parse.quote(json.dumps(doc))}, attached=["arn:aws:iam::aws:policy/ReadOnlyAccess"])])
    assert status(run(tmp_path, PROVIDER + TF_ROLE, snap), "role", "app") == "match"


def test_normalization_guard_mutation(tmp_path, monkeypatch):
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["S3:listbucket", "s3:getobject"], "Resource": "*"}]}
    snap = live([role(inline={"s3": doc}, attached=["arn:aws:iam::aws:policy/ReadOnlyAccess"])])
    monkeypatch.setattr(drift, "canon_statement", lambda s: json.dumps([s.effect, s.actions, s.resources]))
    assert status(run(tmp_path, PROVIDER + TF_ROLE, snap), "role", "app") == "drift"


def test_extra_admin_attachment_is_drift_and_exit_1(tmp_path):
    snap = live([role(inline={"s3": S3_DOC}, attached=["arn:aws:iam::aws:policy/ReadOnlyAccess", "arn:aws:iam::aws:policy/AdministratorAccess"])])
    rep = run(tmp_path, PROVIDER + TF_ROLE, snap)
    assert status(rep, "role", "app") == "drift"
    assert status(rep, "role", "app", "attached:aws:policy/AdministratorAccess") == "live-only"
    assert rep.exit_code == 1


def test_changed_inline_document_is_drift(tmp_path):
    other = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
    snap = live([role(inline={"s3": other}, attached=["arn:aws:iam::aws:policy/ReadOnlyAccess"])])
    rep = run(tmp_path, PROVIDER + TF_ROLE, snap)
    assert status(rep, "role", "app", "inline:s3") == "drift" and rep.exit_code == 1


def test_trust_and_boundary_drift(tmp_path):
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}
    snap = live([role(inline={"s3": S3_DOC}, attached=["arn:aws:iam::aws:policy/ReadOnlyAccess"], trust=trust,
                      boundary=f"arn:aws:iam::{ACCT}:policy/b")])
    rep = run(tmp_path, PROVIDER + TF_ROLE, snap)
    assert status(rep, "role", "app", "trust") == "drift"
    assert status(rep, "role", "app", "boundary") == "drift"


def test_unresolved_source_value_is_never_match(tmp_path):
    tf = PROVIDER + TF_ROLE.replace('Action=["s3:GetObject","s3:ListBucket"]', 'Action=var.acts')
    rep = run(tmp_path, tf, good_live())
    assert status(rep, "role", "app", "inline:s3") == "unresolved"
    assert status(rep, "role", "app") == "unresolved"
    assert rep.exit_code == 3 and rep.incomplete


def test_unresolved_guard_mutation(tmp_path, monkeypatch):
    tf = PROVIDER + TF_ROLE.replace('Action=["s3:GetObject","s3:ListBucket"]', 'Action=var.acts')
    monkeypatch.setattr(drift, "_stmt_unresolved", lambda s: False)
    monkeypatch.setattr(drift, "_src_doc", lambda stmts, present: drift.Doc(drift.canon_policy(stmts)))
    rep = run(tmp_path, tf, good_live())
    assert status(rep, "role", "app", "inline:s3") != "unresolved"  # the guard is what produces `unresolved`


def test_unresolved_inline_name_does_not_make_live_extra_look_live_only(tmp_path):
    tf = PROVIDER + TF_ROLE.replace('  name = "s3"\n', '  name = var.n\n')
    rep = run(tmp_path, tf, good_live())
    assert status(rep, "role", "app", "inline:s3") == "unresolved"
    assert rep.exit_code == 3


def test_code_only_and_live_only_identities(tmp_path):
    snap = live([role("other")])
    rep = run(tmp_path, PROVIDER + TF_ROLE, snap)
    assert status(rep, "role", "app") == "code-only"
    assert status(rep, "role", "other") == "live-only"
    assert rep.exit_code == 1


def test_aws_managed_attachment_compares_arn_only(tmp_path):
    snap = live([role(inline={"s3": S3_DOC}, attached=["arn:aws:iam::aws:policy/PowerUserAccess"])])
    rep = run(tmp_path, PROVIDER + TF_ROLE, snap)
    assert status(rep, "role", "app", "attached:aws:policy/PowerUserAccess") == "live-only"
    assert status(rep, "role", "app", "attached:aws:policy/ReadOnlyAccess") == "code-only"


def test_customer_policy_attachment_and_document(tmp_path):
    tf = PROVIDER + TF_ROLE.replace('"arn:aws:iam::aws:policy/ReadOnlyAccess"', "aws_iam_policy.cp.arn") + '''
resource "aws_iam_policy" "cp" {
  name = "cp"
  path = "/team/"
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="sns:Publish", Resource="*"}]})
}
'''
    pol = {"PolicyName": "cp", "Path": "/team/", "Arn": f"arn:aws:iam::{ACCT}:policy/team/cp",
           "PolicyVersionList": [{"IsDefaultVersion": True, "Document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}]}}]}
    snap = live([role(inline={"s3": S3_DOC}, attached=[f"arn:aws:iam::{ACCT}:policy/team/cp"])], policies=[pol])
    rep = run(tmp_path, tf, snap)
    assert status(rep, "role", "app") == "match" and status(rep, "policy", f"{ACCT}:policy/team/cp") == "match"
    pol["PolicyVersionList"][0]["Document"]["Statement"][0]["Action"] = "sns:*"
    rep = run(tmp_path, tf, live([role(inline={"s3": S3_DOC}, attached=[f"arn:aws:iam::{ACCT}:policy/team/cp"])], policies=[pol]))
    assert status(rep, "policy", f"{ACCT}:policy/team/cp") == "drift"


def test_other_account_and_unplaced_source_identities(tmp_path):
    other = 'provider "aws" {\n  alias = "o"\n  allowed_account_ids = ["222222222222"]\n}\nresource "aws_iam_role" "x" {\n  provider = aws.o\n  name = "x"\n}\n'
    rep = run(tmp_path, PROVIDER + TF_ROLE + other, good_live())
    assert status(rep, "role", "x") is None  # another account's role is not ours to compare
    unplaced = PROVIDER + TF_ROLE + 'resource "aws_iam_role" "y" {\n  name = var.n\n}\n'
    rep = run(tmp_path, unplaced, good_live())
    assert any("aws_iam_role.y" in nid for nid, _ in rep.unplaced) and rep.incomplete


def test_live_only_role_that_grants_itself_access_fails_acc001_live_only(tmp_path):
    selfgrant = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": f"arn:aws:iam::{ACCT}:role/ops"}]}
    snap = live([role(inline={"s3": S3_DOC}, attached=["arn:aws:iam::aws:policy/ReadOnlyAccess"]), role("ops", inline={"selfgrant": selfgrant})])
    rep = run(tmp_path, PROVIDER + TF_ROLE, snap)
    row = next(c for c in rep.controls if c.rule == "ACC001" and c.identity == "role:ops")
    assert (row.live, row.source, row.relation) == ("fails", "absent", "differs")
    assert rep.rules["ACC001"]["live"] == "fails" and rep.exit_code == 1
    assert not any(c.identity == "role:app" for c in rep.controls)


def test_control_failure_in_both_is_same(tmp_path):
    tf = PROVIDER + TF_ROLE.replace('Action=["s3:GetObject","s3:ListBucket"]', 'Action="iam:PutRolePolicy"')
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": "*"}]}
    snap = live([role(inline={"s3": doc}, attached=["arn:aws:iam::aws:policy/ReadOnlyAccess"])])
    rep = run(tmp_path, tf, snap)
    row = next(c for c in rep.controls if c.rule == "ACC001" and c.identity == "role:app")
    assert (row.live, row.source, row.relation) == ("fails", "fails", "same")
    assert status(rep, "role", "app") == "match" and rep.exit_code == 0


def test_live_widening_of_matched_role_differs_from_source(tmp_path):
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": "*"}]}
    snap = live([role(inline={"s3": S3_DOC, "extra": doc}, attached=["arn:aws:iam::aws:policy/ReadOnlyAccess"])])
    rep = run(tmp_path, PROVIDER + TF_ROLE, snap)
    row = next(c for c in rep.controls if c.rule == "ACC001" and c.identity == "role:app")
    assert (row.live, row.source, row.relation) == ("fails", "holds", "differs")


def test_unreadable_live_document_is_unresolved_never_holds(tmp_path):
    snap = live([role(inline={"s3": "%7Bnot json"}, attached=["arn:aws:iam::aws:policy/ReadOnlyAccess"])])
    rep = run(tmp_path, PROVIDER + TF_ROLE, snap)
    assert status(rep, "role", "app", "inline:s3") == "unresolved"


def test_acc002_workload_survives_the_overlay(tmp_path):
    tf = PROVIDER + '''
resource "aws_iam_instance_profile" "ip" {
  role = aws_iam_role.a.name
}
resource "aws_instance" "web" {
  iam_instance_profile = aws_iam_instance_profile.ip.name
}
resource "aws_iam_role" "a" {
  name = "a"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "ap" {
  name = "ap"
  role = aws_iam_role.a.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="sts:AssumeRole", Resource="arn:aws:iam::111122223333:role/b"}]})
}
resource "aws_iam_role" "b" {
  name = "b"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111122223333:role/a"}, Action="sts:AssumeRole"}]})
}
'''
    assume = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{ACCT}:role/b"}]}
    b_trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:role/a"}, "Action": "sts:AssumeRole"}]}
    broad = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": "*"}]}
    snap = live([role("a", inline={"ap": assume}), role("b", inline={"p": broad}, trust=b_trust)])
    rep = run(tmp_path, tf, snap)
    row = next(c for c in rep.controls if c.rule == "ACC002")
    assert row.identity == "workload:aws_instance.web" and row.live in ("fails", "unresolved")
    assert row.source == "holds" and row.relation in ("differs", "unresolved")


def test_user_in_group_inherits_group_policy_live(tmp_path):
    admin = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"}]}
    user = {"UserName": "bob", "Path": "/", "Arn": f"arn:aws:iam::{ACCT}:user/bob", "GroupList": ["ops"]}
    group = {"GroupName": "ops", "Path": "/", "Arn": f"arn:aws:iam::{ACCT}:group/ops",
             "GroupPolicyList": [{"PolicyName": "adm", "PolicyDocument": admin}]}
    rep = run(tmp_path, PROVIDER, live(users=[user], groups=[group]))
    row = next(c for c in rep.controls if c.rule == "ACC001")
    assert row.identity == "user:bob" and row.live == "fails" and row.relation == "differs"


def test_source_kept_attrs_do_not_leak_into_the_live_overlay(tmp_path):
    # source role has an extra inline policy and attachment; live has neither -> the overlay must not borrow them
    tf = PROVIDER + TF_ROLE.replace('Action=["s3:GetObject","s3:ListBucket"]', 'Action="iam:PutRolePolicy"')
    snap = live([role(attached=["arn:aws:iam::aws:policy/ReadOnlyAccess"])])
    rep = run(tmp_path, tf, snap)
    row = next(c for c in rep.controls if c.rule == "ACC001" and c.identity == "role:app")
    assert (row.live, row.source) == ("holds", "fails") and row.relation == "differs"
    assert status(rep, "role", "app", "inline:s3") == "code-only"


def test_two_thousand_identity_snapshot_is_tractable(tmp_path):
    import time
    roles = [role(f"r{i}", inline={"p": S3_DOC}) for i in range(2000)]
    t = time.time()
    rep = run(tmp_path, PROVIDER, live(roles))
    assert time.time() - t < 60
    assert rep.summary()["role"]["live-only"] == 2000


@pytest.mark.parametrize("a,b", [("*", "AWS")])
def test_star_principal_equals_aws_star(a, b):
    from infragraph_slicer import iam
    one = iam.parse_policy({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "x:y", "Resource": "*"}]}, {"file": "f", "line": 1})
    two = iam.parse_policy({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "x:y", "Resource": "*"}]}, {"file": "f", "line": 1})
    assert drift.canon_policy(one) == drift.canon_policy(two)


def test_unresolved_source_path_is_unresolved_not_match(tmp_path):
    tf = PROVIDER + TF_ROLE.replace('  name = "app"\n', '  name = "app"\n  path = var.p\n')
    rep = run(tmp_path, tf, good_live())
    assert status(rep, "role", "app", "path") == "unresolved" and status(rep, "role", "app") == "unresolved"


def test_unreadable_live_document_renders_as_an_unresolved_value_in_the_overlay():
    from infragraph_slicer import drift_overlay
    from infragraph_slicer.live_model import LivePolicyDoc
    assert drift_overlay._policy_text(LivePolicyDoc("x", (), False)) == drift_overlay._UNREADABLE
    assert drift_overlay._policy_text(None) == drift_overlay._UNREADABLE
    assert "${" in drift_overlay._UNREADABLE  # an unresolved reference, never an empty policy


def test_source_group_membership_is_replaced_by_live_membership(tmp_path):
    tf = PROVIDER + '''
resource "aws_iam_user" "bob" {
  name = "bob"
}
resource "aws_iam_group" "ops" {
  name = "ops"
}
resource "aws_iam_group_policy" "adm" {
  name = "adm"
  group = aws_iam_group.ops.name
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="iam:PutUserPolicy", Resource="*"}]})
}
resource "aws_iam_user_group_membership" "m" {
  user = aws_iam_user.bob.name
  groups = [aws_iam_group.ops.name]
}
'''
    admin = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"}]}
    user = {"UserName": "bob", "Path": "/", "Arn": f"arn:aws:iam::{ACCT}:user/bob", "GroupList": []}
    group = {"GroupName": "ops", "Path": "/", "Arn": f"arn:aws:iam::{ACCT}:group/ops",
             "GroupPolicyList": [{"PolicyName": "adm", "PolicyDocument": admin}]}
    rep = run(tmp_path, tf, live(users=[user], groups=[group]))
    bob = [c for c in rep.controls if c.identity == "user:bob" and c.rule == "ACC001"]
    assert bob and bob[0].source == "fails" and bob[0].live == "holds" and bob[0].relation == "differs"


# ---- review round: principals, group membership, policy variables, dropped statements ----

def _trust(principal: Any) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}


def test_bare_account_principal_equals_its_root_arn(tmp_path):
    tf = PROVIDER + """
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="222222222222"}, Action="sts:AssumeRole"}]})
}
"""
    rep = run(tmp_path, tf, live([role(trust=_trust({"AWS": "arn:aws:iam::222222222222:root"}))]))
    assert status(rep, "role", "app") == "match" and rep.exit_code == 0
    rep = run(tmp_path, tf, live([role(trust=_trust({"AWS": "arn:aws:iam::333333333333:root"}))]))
    assert status(rep, "role", "app", "trust") == "drift"  # a different account is still drift


USER_TF = PROVIDER + """
resource "aws_iam_user" "u" {
  name = "u"
}
resource "aws_iam_group" "g" {
  name = "g"
}
resource "aws_iam_group_membership" "m" {
  name = "m"
  users = [aws_iam_user.u.name]
  group = aws_iam_group.g.name
}
"""


def _user(groups: list[str]) -> dict[str, Any]:
    return {"UserName": "u", "Path": "/", "Arn": f"arn:aws:iam::{ACCT}:user/u", "GroupList": groups}


def _group() -> dict[str, Any]:
    return {"GroupName": "g", "Path": "/", "Arn": f"arn:aws:iam::{ACCT}:group/g"}


def test_group_membership_dropped_live_is_drift(tmp_path):
    rep = run(tmp_path, USER_TF, live(users=[_user([])], groups=[_group()]))
    assert status(rep, "user", "u", "group:g") == "code-only" and status(rep, "user", "u") == "drift"
    assert rep.exit_code == 1


def test_group_membership_added_live_is_live_only_drift(tmp_path):
    rep = run(tmp_path, USER_TF, live(users=[_user(["g", "extra"])], groups=[_group()]))
    assert status(rep, "user", "u", "group:extra") == "live-only" and rep.exit_code == 1


def test_group_membership_match_and_unresolved(tmp_path):
    rep = run(tmp_path, USER_TF, live(users=[_user(["g"])], groups=[_group()]))
    assert status(rep, "user", "u") == "match" and rep.exit_code == 0
    tf = USER_TF.replace("group = aws_iam_group.g.name", "group = var.g")
    rep = run(tmp_path, tf, live(users=[_user(["g"])], groups=[_group()]))
    assert status(rep, "user", "u", "group:g") == "unresolved" and status(rep, "user", "u") != "match"


def test_live_policy_variable_is_not_terraform_interpolation(tmp_path):
    tf = PROVIDER + TF_ROLE.split("resource \"aws_iam_role_policy\" \"s3\"")[0] + """
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = aws_iam_role.app.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="s3:GetObject", Resource="arn:aws:s3:::b/$${aws:username}/*"}]})
}
"""
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/${aws:username}/*"}]}
    rep = run(tmp_path, tf, live([role(inline={"p": doc})]))
    assert status(rep, "role", "app") == "match"
    assert not rep.incomplete and all(c.live == "holds" for c in rep.controls)


def test_live_document_with_an_unreadable_statement_is_unresolved(tmp_path):
    good = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
    tf = PROVIDER + TF_ROLE.split("resource \"aws_iam_role_policy\" \"s3\"")[0] + """
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = aws_iam_role.app.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="s3:GetObject", Resource="*"}]})
}
"""
    rep = run(tmp_path, tf, live([role(inline={"p": {"Version": "2012-10-17", "Statement": [good, "oops"]}})]))
    assert status(rep, "role", "app", "inline:p") == "unresolved"
    assert rep.exit_code == 3


# A policy value that is not one whole document (a choice between documents, a document merged from others, a
# statement built by an expression) is not what the statement reader returns: comparing that reading against live
# IAM would call a guess `match`. Each live document below is exactly what the reader returns, so only the
# not-a-whole-document guard keeps it from matching.
DOCS = '''
variable "use_read" {
  default = true
}
locals {
  extra = { Effect = "Allow", Action = "iam:*", Resource = "*" }
}
data "aws_iam_policy_document" "read" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["*"]
  }
}
data "aws_iam_policy_document" "write" {
  statement {
    actions   = ["s3:PutObject"]
    resources = ["*"]
  }
}
data "aws_iam_policy_document" "merged" {
  source_policy_documents = [data.aws_iam_policy_document.read.json]
  statement {
    actions   = ["s3:DeleteObject"]
    resources = ["*"]
  }
}
'''
_GET = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
_PUT = {"Effect": "Allow", "Action": "s3:PutObject", "Resource": "*"}
_DEL = {"Effect": "Allow", "Action": "s3:DeleteObject", "Resource": "*"}
NOT_WHOLE = {
    "choice": ("var.use_read ? data.aws_iam_policy_document.read.json : data.aws_iam_policy_document.write.json",
               [_GET, _PUT], "chooses between"),
    "merged": ("data.aws_iam_policy_document.merged.json", [_DEL], "source_policy_documents"),
    "built": ('jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="s3:GetObject", Resource="*"}, local.extra]})',
              [_GET], "built by an expression"),
}


@pytest.mark.parametrize("case", sorted(NOT_WHOLE))
def test_a_policy_that_is_not_one_whole_document_is_unresolved_never_match(tmp_path, case):
    value, read_as, why = NOT_WHOLE[case]
    tf = PROVIDER + TF_ROLE + DOCS + f'''
resource "aws_iam_role_policy" "pick" {{
  name   = "pick"
  role   = aws_iam_role.app.id
  policy = {value}
}}
resource "aws_iam_policy" "pol" {{
  name   = "pol"
  policy = {value}
}}
'''
    doc = {"Version": "2012-10-17", "Statement": read_as}
    pol = {"PolicyName": "pol", "Path": "/", "Arn": f"arn:aws:iam::{ACCT}:policy/pol",
           "PolicyVersionList": [{"IsDefaultVersion": True, "Document": doc}]}
    snap = live([role(inline={"s3": S3_DOC, "pick": doc}, attached=["arn:aws:iam::aws:policy/ReadOnlyAccess"])], policies=[pol])
    rep = run(tmp_path, tf, snap)
    items = {(i.kind, i.name, i.facet): i for i in rep.items}
    for key in (("role", "app", "inline:pick"), ("policy", f"{ACCT}:policy/pol", "identity")):
        assert items[key].status == "unresolved", key
        assert why in items[key].detail, items[key].detail
        assert not items[key].live_unknown
    assert status(rep, "role", "app") == "unresolved"
    assert rep.exit_code == 3 and rep.incomplete


def test_a_choice_reason_names_both_documents(tmp_path):
    value = NOT_WHOLE["choice"][0]
    tf = PROVIDER + DOCS + f'resource "aws_iam_policy" "pol" {{\n  name   = "pol"\n  policy = {value}\n}}\n'
    rep = run(tmp_path, tf, live(policies=[{"PolicyName": "pol", "Path": "/", "Arn": f"arn:aws:iam::{ACCT}:policy/pol",
                                            "PolicyVersionList": [{"IsDefaultVersion": True, "Document": {"Version": "2012-10-17", "Statement": [_GET, _PUT]}}]}]))
    detail = next(i.detail for i in rep.items if i.kind == "policy" and i.facet == "identity")
    assert "data.aws_iam_policy_document.read" in detail and "data.aws_iam_policy_document.write" in detail


def test_an_inline_policy_block_built_by_an_expression_is_unresolved(tmp_path):
    tf = PROVIDER + DOCS + '''
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
  inline_policy {
    name   = "blk"
    policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="s3:GetObject", Resource="*"}, local.extra]})
  }
}
'''
    rep = run(tmp_path, tf, live([role(inline={"blk": {"Version": "2012-10-17", "Statement": [_GET]}})]))
    assert status(rep, "role", "app", "inline:blk") == "unresolved"
    assert rep.exit_code == 3


def test_an_interpolated_condition_key_is_unresolved_never_compared(tmp_path):
    tf = PROVIDER + '''
variable "issuer" {
  default = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
}
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="sts:AssumeRoleWithWebIdentity",
    Principal={Federated="arn:aws:iam::111122223333:oidc-provider/${var.issuer}"},
    Condition={StringEquals={"${var.issuer}:sub"="system:serviceaccount:app:web"}}}]})
}
'''
    issuer = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
             "Principal": {"Federated": f"arn:aws:iam::111122223333:oidc-provider/{issuer}"},
             "Condition": {"StringEquals": {"${var.issuer}:sub": "system:serviceaccount:app:web"}}}]}
    rep = run(tmp_path, tf, live([role(trust=trust)]))
    assert status(rep, "role", "app", "trust") == "unresolved"
    assert rep.exit_code == 3


def test_a_caller_account_principal_is_unresolved_never_a_statement_without_principal(tmp_path):
    tf = PROVIDER + '''
data "aws_caller_identity" "current" {}
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="sts:AssumeRole",
    Principal={AWS="arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"}}]})
}
'''
    no_principal = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole"}]}
    rep = run(tmp_path, tf, live([role(trust=no_principal)]))
    assert status(rep, "role", "app", "trust") == "unresolved"


def test_unresolved_by_reason_counts_each_identity_once_and_names_its_reason(tmp_path):
    tf = PROVIDER + TF_ROLE.replace('Action=["s3:GetObject","s3:ListBucket"]', 'Action=var.acts')
    rep = run(tmp_path, tf, good_live())
    counts = rep.unresolved_by_reason()
    assert sum(counts.values()) == 1, counts  # the inline facet of an unresolved role is not counted again
    assert all(reason and reason != "unspecified" for reason in counts), counts
    from infragraph_slicer import drift_cmd
    markdown = drift_cmd.render_markdown(rep, "file snapshot")
    reason, n = next(iter(counts.items()))
    assert f"Unresolved by reason: {reason} x{n}." in markdown
