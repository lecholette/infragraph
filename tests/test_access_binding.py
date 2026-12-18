"""ACC001 binding: an action hit alone is POSSIBLE; CERTAIN only when the recipe's operands bind. Delta compares
canonical facts with their confidence from the same analysis."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from infragraph_slicer import store
from infragraph_slicer.delta import delta
from infragraph_slicer.tf_extractor import sync_root
from test_access_graph import _acc, _policy, _role, _run

ACCT = 'provider "aws" {\n  allowed_account_ids = ["111122223333"]\n}\n'
OTHER_ROLE = '"arn:aws:iam::111122223333:role/nobody"'
OTHER_USER = '"arn:aws:iam::111122223333:user/nobody"'
OTHER_POLICY = '"arn:aws:iam::111122223333:policy/nobody"'
USER_U = 'resource "aws_iam_user" "u" { name = "u" }\n'
POLICY_P = '''
resource "aws_iam_policy" "p" {
  name = "p"
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="s3:GetObject", Resource="*"}]})
}
'''
ATTACH_P = 'resource "aws_iam_role_policy_attachment" "pa" {\n  role = aws_iam_role.a.name\n  policy_arn = aws_iam_policy.p.arn\n}\n'


def _conf(tmp_path: Path, tf: str, anchor: str = "aws_iam_role.a") -> str | None:
    hits = [f for f in _acc(_run(tmp_path, ACCT + tf)) if f.anchor == anchor]
    assert len(hits) <= 1, hits
    return hits[0].confidence if hits else None


# ---- Put/Attach: the target must be self or a principal the identity can reach ----

def test_put_on_self_by_reference_is_confirmed(tmp_path):
    assert _conf(tmp_path, _role("a") + _policy("a", '["iam:PutRolePolicy"]', "aws_iam_role.a.arn")) == "confirmed"


def test_only_an_arn_reference_binds_not_an_id_or_an_indexed_one(tmp_path):
    hits = _acc(_run(tmp_path, ACCT + _role("a") + _policy("a", '["iam:PutRolePolicy"]', "aws_iam_role.a.id")))
    assert hits and all(f.confidence == "possible" for f in hits)  # the unresolved Resource keeps every recipe possible


def test_a_reference_to_something_that_is_not_an_identity_stays_unresolved(tmp_path):
    bucket = 'resource "aws_s3_bucket" "b" {\n  bucket = "bk"\n}\n'
    hits = _acc(_run(tmp_path, ACCT + _role("a") + bucket + _policy("a", '["s3:GetObject"]', "aws_s3_bucket.b.arn")))
    assert hits and all(f.confidence == "possible" for f in hits)


def test_put_on_unrelated_role_is_possible_not_dropped(tmp_path):
    assert _conf(tmp_path, _role("a") + _policy("a", '["iam:PutRolePolicy"]', OTHER_ROLE)) == "possible"


def test_put_on_reachable_role_is_confirmed(tmp_path):
    named = '{AWS="arn:aws:iam::111122223333:role/a"}'
    tf = (_role("a") + _role("b", named) + _policy("a", '["sts:AssumeRole"]', "aws_iam_role.b.arn")
          + _policy("a", '["iam:PutRolePolicy"]', "aws_iam_role.b.arn", label="put"))
    assert _conf(tmp_path, tf) == "confirmed"


def test_put_on_role_that_is_not_reachable_is_possible(tmp_path):
    tf = _role("a") + _role("b") + _policy("a", '["iam:PutRolePolicy"]', "aws_iam_role.b.arn")
    assert _conf(tmp_path, tf) == "possible"


def test_put_user_policy_on_a_role_target_does_not_bind(tmp_path):
    assert _conf(tmp_path, _role("a") + _policy("a", '["iam:PutUserPolicy"]', "aws_iam_role.a.arn")) == "possible"


# ---- policy versions: the target must be a policy attached to self or a reachable identity ----

def test_policy_version_star_without_an_attached_policy_is_possible(tmp_path):
    assert _conf(tmp_path, _role("a") + _policy("a", '["iam:CreatePolicyVersion"]')) == "possible"


def test_policy_version_on_attached_policy_is_confirmed(tmp_path):
    tf = _role("a") + POLICY_P + ATTACH_P + _policy("a", '["iam:CreatePolicyVersion"]', "aws_iam_policy.p.arn")
    assert _conf(tmp_path, tf) == "confirmed"


def test_policy_version_on_unattached_policy_is_possible(tmp_path):
    tf = _role("a") + POLICY_P + ATTACH_P + _policy("a", '["iam:SetDefaultPolicyVersion"]', OTHER_POLICY)
    assert _conf(tmp_path, tf) == "possible"


def test_policy_version_on_a_policy_nobody_here_carries_is_possible(tmp_path):
    q = POLICY_P.replace('"p"', '"q"').replace('name = "p"', 'name = "q"')
    other = _role("c") + 'resource "aws_iam_role_policy_attachment" "qa" {\n  role = aws_iam_role.c.name\n  policy_arn = aws_iam_policy.q.arn\n}\n'
    tf = _role("a") + POLICY_P + q + ATTACH_P + other + _policy("a", '["iam:CreatePolicyVersion"]', "aws_iam_policy.q.arn")
    assert _conf(tmp_path, tf) == "possible"


# ---- trust policy rewrite: the target must be a role ----

def test_update_assume_role_policy_on_a_role_is_confirmed(tmp_path):
    assert _conf(tmp_path, _role("a") + _policy("a", '["iam:UpdateAssumeRolePolicy"]', "aws_iam_role.a.arn")) == "confirmed"


def test_update_assume_role_policy_on_nothing_known_is_possible(tmp_path):
    assert _conf(tmp_path, _role("a") + _policy("a", '["iam:UpdateAssumeRolePolicy"]', OTHER_ROLE)) == "possible"


# ---- credentials for another user: the target must match a user ----

def test_create_access_key_without_any_user_is_possible(tmp_path):
    assert _conf(tmp_path, _role("a") + _policy("a", '["iam:CreateAccessKey"]')) == "possible"


def test_create_access_key_on_a_user_is_confirmed(tmp_path):
    tf = _role("a") + USER_U + _policy("a", '["iam:CreateAccessKey"]', "aws_iam_user.u.arn")
    assert _conf(tmp_path, tf) == "confirmed"


def test_create_access_key_on_the_role_itself_does_not_bind(tmp_path):
    assert _conf(tmp_path, _role("a") + USER_U + _policy("a", '["iam:CreateAccessKey"]', "aws_iam_role.a.arn")) == "possible"


# ---- PassRole: a role AND a compute-create action ----

def test_passrole_on_a_role_with_compute_create_in_another_statement_is_confirmed(tmp_path):
    tf = (_role("a") + _role("b") + _policy("a", '["iam:PassRole"]', "aws_iam_role.b.arn")
          + _policy("a", '["lambda:CreateFunction"]', label="mk"))
    assert _conf(tmp_path, tf) == "confirmed"


def test_passrole_binding_ignores_where_the_compute_action_points(tmp_path):
    fn = '"arn:aws:lambda:us-east-1:111122223333:function:f"'
    tf = _role("a") + _role("b") + _policy("a", '["iam:PassRole"]', "aws_iam_role.b.arn") + _policy("a", '["lambda:CreateFunction"]', fn, "mk")
    assert _conf(tmp_path, tf) == "confirmed"


def test_assume_on_a_role_reference_makes_no_edge_to_other_roles(tmp_path):
    from infragraph_slicer.access import build_access_graph
    from infragraph_slicer.exposure import _Graph

    root_trust = '{AWS="arn:aws:iam::111122223333:root"}'
    tf = (ACCT + _role("a") + _role("b", root_trust) + _role("c", root_trust) + _policy("a", '["sts:AssumeRole"]', "aws_iam_role.b.arn"))
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "main.tf").write_text(tf)
    sync_root(tmp_path / "t", tmp_path / "g.db")
    conn = store.connect(tmp_path / "g.db")
    try:
        ag = build_access_graph(_Graph(conn))
    finally:
        conn.close()
    from infragraph_slicer.access import reach

    reached = set(reach(ag, "aws_iam_role.a").paths)
    assert "aws_iam_role.b" in reached and "aws_iam_role.c" not in reached


def test_passrole_on_unknown_role_is_possible(tmp_path):
    tf = _role("a") + _policy("a", '["iam:PassRole"]', OTHER_ROLE) + _policy("a", '["lambda:CreateFunction"]', label="mk")
    assert _conf(tmp_path, tf) == "possible"


def test_passrole_without_compute_create_is_no_finding(tmp_path):
    assert _conf(tmp_path, _role("a") + _role("b") + _policy("a", '["iam:PassRole"]', "aws_iam_role.b.arn")) is None


# ---- statement shape ----

def _raw_policy(role: str, statement: str, label: str = "raw") -> str:
    return (f'resource "aws_iam_role_policy" "{label}" {{\n  role = aws_iam_role.{role}.id\n'
            f'  policy = jsonencode({{Version="2012-10-17", Statement=[{statement}]}})\n}}\n')


def test_a_condition_keeps_a_bound_hit_possible(tmp_path):
    st = '{Effect="Allow", Action="iam:PutRolePolicy", Resource="*", Condition={StringEquals={"aws:RequestTag/x"="y"}}}'
    assert _conf(tmp_path, _role("a") + _raw_policy("a", st)) == "possible"


def test_not_resource_never_binds(tmp_path):
    st = '{Effect="Allow", Action="iam:PutRolePolicy", NotResource="arn:aws:iam::111122223333:role/nobody"}'
    assert _conf(tmp_path, _role("a") + _raw_policy("a", st)) == "possible"


def test_resource_next_to_not_resource_never_binds(tmp_path):
    st = '{Effect="Allow", Action="iam:PutRolePolicy", Resource="*", NotResource="arn:aws:iam::111122223333:role/nobody"}'
    assert _conf(tmp_path, _role("a") + _raw_policy("a", st)) == "possible"


def test_a_user_with_no_other_user_cannot_bind_create_access_key(tmp_path):
    tf = USER_U + ('resource "aws_iam_user_policy" "up" {\n  user = aws_iam_user.u.name\n'
                   '  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="iam:CreateAccessKey", Resource="*"}]})\n}\n')
    assert _conf(tmp_path, tf, "aws_iam_user.u") == "possible"
    tf2 = tf + 'resource "aws_iam_user" "v" { name = "v" }\n'
    (tmp_path / "second").mkdir()
    assert _conf(tmp_path / "second", tf2, "aws_iam_user.u") == "confirmed"


# ---- delta ----

def _db(tmp_path: Path, name: str, tf: str) -> Path:
    root = tmp_path / name
    root.mkdir()
    (root / "main.tf").write_text(ACCT + tf)
    db = tmp_path / f"{name}.db"
    sync_root(root, db)
    return db


def _growth(tmp_path: Path, base_tf: str, head_tf: str) -> list[dict[str, Any]]:
    b, h = store.connect(_db(tmp_path, "base", base_tf)), store.connect(_db(tmp_path, "head", head_tf))
    try:
        return delta(b, h)["reach_growth"]
    finally:
        b.close()
        h.close()


def _esc(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [i for i in items if i["tier"] == "escalation"]


def test_delta_possible_to_certain_escalation_is_growth(tmp_path):
    base = _role("a") + _policy("a", '["iam:PutRolePolicy"]', OTHER_ROLE)
    head = _role("a") + _policy("a", '["iam:PutRolePolicy"]', "aws_iam_role.a.arn")
    [item] = _esc(_growth(tmp_path, base, head))
    assert item["possible"] is False and item["identity"] == "aws_iam_role.a"


def test_delta_certain_to_possible_is_not_growth(tmp_path):
    base = _role("a") + _policy("a", '["iam:PutRolePolicy"]', "aws_iam_role.a.arn")
    head = _role("a") + _policy("a", '["iam:PutRolePolicy"]', OTHER_ROLE)
    assert _esc(_growth(tmp_path, base, head)) == []


def test_delta_capability_through_a_possible_path_is_possible(tmp_path):
    # b's trust carries an unresolved condition, so a may assume b only possibly: b's certain capability is possible for a
    b = '''
resource "aws_iam_role" "b" {
  name = "b"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111122223333:role/a"}, Action="sts:AssumeRole", Condition={StringEquals={"sts:ExternalId"=var.who}}}]})
}
'''
    base = 'variable "who" {}\n' + _role("a") + b
    head = base + _policy("b", '["iam:PutRolePolicy"]', label="esc")
    mine = [i for i in _esc(_growth(tmp_path, base, head)) if i["identity"] == "aws_iam_role.a"]
    assert mine and all(i["possible"] for i in mine)


def test_malformed_resource_next_to_an_arn_reference_keeps_the_hit_possible(tmp_path):
    # A Resource list with a proven reference and a value we can't read as text: the unreadable entry could be
    # any ARN, so the reference alone does not explain the unknown and the recipe cannot be confirmed.
    tf = _role("a") + _policy("a", '["iam:PutRolePolicy"]', "[aws_iam_role.a.arn, {k = 1}]")
    hits = _acc(_run(tmp_path, ACCT + tf))
    assert hits and all(f.confidence == "possible" for f in hits)
