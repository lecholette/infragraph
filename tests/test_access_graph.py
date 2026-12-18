"""ACC001 and the identity access graph, through the exposure entry point on small .tf trees."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import access, store
from infragraph_slicer.exposure import ExposureResult, _Graph, evaluate
from infragraph_slicer.tf_extractor import sync_root


def _run(tmp_path: Path, tf: str, extra: dict[str, str] | None = None) -> ExposureResult:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "main.tf").write_text(tf)
    for name, body in (extra or {}).items():
        (root / name).write_text(body)
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def _graph(tmp_path: Path, tf: str) -> tuple[_Graph, Any]:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "main.tf").write_text(tf)
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    g = _Graph(conn)
    return g, conn


def _acc(result: ExposureResult) -> list[Any]:
    return [f for f in result.findings if f.rule_id == "ACC001"]


def _role(name: str, trust: str = "") -> str:
    trust = trust or '{Service="ec2.amazonaws.com"}'
    return f'''
resource "aws_iam_role" "{name}" {{
  name = "{name}"
  assume_role_policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Principal={trust}, Action="sts:AssumeRole"}}]}})
}}
'''


def _policy(role: str, actions: str, resource: str = '"*"', label: str = "") -> str:
    return f'''
resource "aws_iam_role_policy" "{label or role}_p" {{
  role = aws_iam_role.{role}.id
  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action={actions}, Resource={resource}}}]}})
}}
'''


def test_safe_role_no_acc001(tmp_path):
    r = _run(tmp_path, _role("a") + _policy("a", '["s3:GetObject"]'))
    assert _acc(r) == []


def test_put_role_policy_star_is_confirmed(tmp_path):
    r = _run(tmp_path, _role("a") + _policy("a", '["iam:PutRolePolicy"]'))
    [f] = _acc(r)
    assert f.confidence == "confirmed" and f.severity == "high"
    assert f.anchor == "aws_iam_role.a"
    assert f.title == "Identity can grant itself more access"
    assert "ESC-PUT-POLICY" in f.path[0].why
    assert f.path[-1].file == "main.tf" and f.path[-1].line > 0


def test_unresolved_policy_is_possible_not_dropped(tmp_path):
    tf = 'variable "pol" {}\n' + _role("a") + '''
resource "aws_iam_role_policy" "p" {
  role = aws_iam_role.a.id
  policy = var.pol
}
'''
    r = _acc(_run(tmp_path, tf))
    assert r and all(f.confidence == "possible" for f in r)


def test_administrator_access_attachment(tmp_path):
    tf = _role("a") + '''
resource "aws_iam_role_policy_attachment" "adm" {
  role = aws_iam_role.a.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
'''
    r = _acc(_run(tmp_path, tf))
    assert r and r[0].anchor == "aws_iam_role.a"
    assert any("AdministratorAccess" in h.why for h in r[0].path)
    assert any(h.line > 0 and h.file == "main.tf" for h in r[0].path[1:])


PROV = 'provider "aws" { allowed_account_ids=["111122223333"] }\n'  # an ARN naming an account is only certain once the role's account is known


def test_two_hop_chain_reports_on_caller(tmp_path):
    tf = PROV + _role("a") + _role("b", '{AWS="arn:aws:iam::111122223333:role/a"}') + _policy("b", '["iam:AttachRolePolicy"]')
    r = _acc(_run(tmp_path, tf))
    anchors = {f.anchor: f for f in r}
    assert set(anchors) == {"aws_iam_role.a", "aws_iam_role.b"}
    assert anchors["aws_iam_role.a"].confidence == "confirmed"
    hops = " | ".join(h.why for h in anchors["aws_iam_role.a"].path)
    assert "trust policy of aws_iam_role.b" in hops and "iam:AttachRolePolicy" in hops
    assert len(anchors["aws_iam_role.a"].path) > len(anchors["aws_iam_role.b"].path)


def test_account_root_trust_without_identity_half_no_edge(tmp_path):
    tf = (_role("a") + _role("b", '{AWS="arn:aws:iam::111122223333:root"}')
          + _policy("b", '["iam:PutRolePolicy"]') + _policy("a", '["s3:GetObject"]'))
    anchors = {f.anchor for f in _acc(_run(tmp_path, tf))}
    assert anchors == {"aws_iam_role.b"}


def test_account_root_trust_with_identity_half(tmp_path):
    tf = (_role("a") + _role("b", '{AWS="arn:aws:iam::111122223333:root"}')
          + _policy("b", '["iam:PutRolePolicy"]')
          + _policy("a", '["sts:AssumeRole"]', '"arn:aws:iam::111122223333:role/b"'))
    anchors = {f.anchor: f for f in _acc(_run(tmp_path, tf))}
    assert set(anchors) == {"aws_iam_role.a", "aws_iam_role.b"}
    assert anchors["aws_iam_role.a"].confidence == "possible"  # a's account is unknown


def test_account_root_trust_known_account_is_confirmed(tmp_path):
    tf = ('provider "aws" {\n  allowed_account_ids = ["111122223333"]\n}\n'
          + _role("a") + _role("b", '{AWS="arn:aws:iam::111122223333:root"}')
          + _policy("b", '["iam:PutRolePolicy"]')
          + _policy("a", '["sts:AssumeRole"]', '"arn:aws:iam::111122223333:role/b"'))
    anchors = {f.anchor: f for f in _acc(_run(tmp_path, tf))}
    assert anchors["aws_iam_role.a"].confidence == "confirmed"


def test_account_root_trust_other_account_no_edge(tmp_path):
    tf = ('provider "aws" {\n  allowed_account_ids = ["999999999999"]\n}\n'
          + _role("a") + _role("b", '{AWS="arn:aws:iam::111122223333:root"}')
          + _policy("b", '["iam:PutRolePolicy"]')
          + _policy("a", '["sts:AssumeRole"]', '"*"'))
    assert {f.anchor for f in _acc(_run(tmp_path, tf))} == {"aws_iam_role.b"}


def test_account_root_half_with_wildcard_resource(tmp_path):
    tf = (_role("a") + _role("b", '{AWS="111122223333"}') + _policy("b", '["iam:PutRolePolicy"]')
          + _policy("a", '["sts:*"]', '"*"'))
    assert "aws_iam_role.a" in {f.anchor for f in _acc(_run(tmp_path, tf))}


def test_account_root_half_scoped_to_other_role_no_edge(tmp_path):
    tf = (_role("a") + _role("b", '{AWS="111122223333"}') + _policy("b", '["iam:PutRolePolicy"]')
          + _policy("a", '["sts:AssumeRole"]', '"arn:aws:iam::111122223333:role/other"'))
    assert {f.anchor for f in _acc(_run(tmp_path, tf))} == {"aws_iam_role.b"}


def test_unresolved_half_is_possible_edge(tmp_path):
    tf = ('variable "r" {}\n' + _role("a") + _role("b", '{AWS="111122223333"}') + _policy("b", '["iam:PutRolePolicy"]')
          + _policy("a", '["sts:AssumeRole"]', "var.r"))
    anchors = {f.anchor: f for f in _acc(_run(tmp_path, tf))}
    assert anchors["aws_iam_role.a"].confidence == "possible"


def test_reference_trust_is_explicit_edge(tmp_path):
    tf = (_role("a") + _role("b", "{AWS=aws_iam_role.a.arn}") + _policy("b", '["iam:PutRolePolicy"]'))
    anchors = {f.anchor: f for f in _acc(_run(tmp_path, tf))}
    assert anchors["aws_iam_role.a"].confidence == "confirmed"


def test_interpolated_arn_trust_is_possible(tmp_path):
    tf = ('variable "acct" {}\n' + _role("a") + _role("b", '{AWS="arn:aws:iam::${var.acct}:role/a"}')
          + _policy("b", '["iam:PutRolePolicy"]'))
    anchors = {f.anchor: f for f in _acc(_run(tmp_path, tf))}
    assert anchors["aws_iam_role.a"].confidence == "possible"


def test_group_policy_expands_to_members(tmp_path):
    tf = '''
resource "aws_iam_user" "u" { name = "u" }
resource "aws_iam_group" "g" { name = "g" }
resource "aws_iam_group_membership" "m" {
  name = "m"
  group = aws_iam_group.g.name
  users = [aws_iam_user.u.name]
}
resource "aws_iam_group_policy" "gp" {
  group = aws_iam_group.g.name
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="iam:CreateAccessKey", Resource="*"}]})
}
'''
    assert {f.anchor for f in _acc(_run(tmp_path, tf))} == {"aws_iam_user.u"}


def test_passrole_composed_across_statements_is_possible(tmp_path):
    tf = _role("a") + '''
resource "aws_iam_role_policy" "p" {
  role = aws_iam_role.a.id
  policy = jsonencode({Version="2012-10-17", Statement=[
    {Effect="Allow", Action="iam:PassRole", Resource="*"},
    {Effect="Allow", Action="lambda:CreateFunction", Resource="*"}]})
}
'''
    [f] = _acc(_run(tmp_path, tf))
    assert f.confidence == "possible" and len(f.path) >= 3


def test_deny_statement_does_not_grant(tmp_path):
    tf = _role("a") + '''
resource "aws_iam_role_policy" "p" {
  role = aws_iam_role.a.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Deny", Action="iam:PutRolePolicy", Resource="*"}]})
}
'''
    assert _acc(_run(tmp_path, tf)) == []


def test_depth_cap_yields_possible_and_gap(tmp_path):
    names = [f"r{i}" for i in range(9)]
    tf = PROV + _role(names[0])
    for prev, cur in zip(names, names[1:]):
        tf += _role(cur, f'{{AWS="arn:aws:iam::111122223333:role/{prev}"}}')
    tf += _policy(names[-1], '["iam:PutRolePolicy"]')
    r = _run(tmp_path, tf)
    by = {f.anchor: f for f in _acc(r)}
    assert by["aws_iam_role.r8"].confidence == "confirmed"
    assert by["aws_iam_role.r2"].confidence == "confirmed"  # 6 hops, within the cap
    assert by["aws_iam_role.r1"].confidence == "possible"  # 7 hops, past the cap
    assert by["aws_iam_role.r0"].confidence == "possible"
    assert any("exceeds depth" in u.get("reason", u.get("why", str(u))) for u in r.unknown_values)


# ---- pure functions ----

def test_arn_to_identity_matches_by_name_and_account(tmp_path):
    g, conn = _graph(tmp_path, PROV + _role("a") + _role("b"))
    try:
        ag = access.build_access_graph(g)
    finally:
        conn.close()
    res = access.arn_to_identity(ag, "arn:aws:iam::111122223333:role/a")
    assert [(m.identity.id, m.possible) for m in res.matches] == [("aws_iam_role.a", False)]
    assert access.arn_to_identity(ag, "arn:aws:iam::111122223333:user/a").matches == []
    assert access.arn_to_identity(ag, "arn:aws:iam::111122223333:role/zzz").matches == []
    poss = access.arn_to_identity(ag, "arn:aws:iam::${var.x}:role/a")
    assert [(m.identity.id, m.possible) for m in poss.matches] == [("aws_iam_role.a", True)]


def test_arn_to_identity_collision_is_possible(tmp_path):
    tf = _role("a") + '''
module "m" { source = "./m" }
'''
    (tmp_path / "tree").mkdir()
    (tmp_path / "tree" / "m").mkdir()
    (tmp_path / "tree" / "m" / "main.tf").write_text('resource "aws_iam_role" "dup" {\n  name = "a"\n}\n')
    (tmp_path / "tree" / "main.tf").write_text(tf)
    db = tmp_path / "g.db"
    sync_root(tmp_path / "tree", db)
    conn = store.connect(db)
    try:
        ag = access.build_access_graph(_Graph(conn))
    finally:
        conn.close()
    res = access.arn_to_identity(ag, "arn:aws:iam::111122223333:role/a")
    assert len(res.matches) == 2 and all(m.possible for m in res.matches)


def test_arn_to_identity_overflow_over_20(tmp_path):
    tf = "".join(_role(f"svc{i}") for i in range(25))
    g, conn = _graph(tmp_path, tf)
    try:
        ag = access.build_access_graph(g)
    finally:
        conn.close()
    res = access.arn_to_identity(ag, "arn:aws:iam::111122223333:role/svc${var.n}")
    assert res.overflow and len(res.matches) == 25


def test_overflow_trust_records_gap_and_keeps_possible_edges(tmp_path):
    tf = 'variable "n" {}\n' + "".join(_role(f"svc{i}") for i in range(25)) + _role(
        "t", '{AWS="arn:aws:iam::111122223333:role/svc${var.n}"}') + _policy("t", '["iam:PutRolePolicy"]')
    r = _run(tmp_path, tf)
    assert "aws_iam_role.t" in {f.anchor for f in _acc(r)}
    assert any("more than" in str(u) for u in r.unknown_values)


def test_reach_prefers_certain_path():
    ident = lambda i: access.Identity(i, "role", None, i, "", None)  # type: ignore[arg-type]
    ag = access.AccessGraph(identities={i: ident(i) for i in "abc"})
    ag.add_edge(access.Edge("a", "c", True, (("f", 1, "p"),)))
    ag.add_edge(access.Edge("a", "b", False, (("f", 2, "x"),)))
    ag.add_edge(access.Edge("b", "c", False, (("f", 3, "y"),)))
    rc = access.reach(ag, "a")
    assert [e.dst for e in rc.paths["c"]] == ["b", "c"] and not rc.truncated


def test_reach_cycle_terminates():
    ag = access.AccessGraph(identities={i: access.Identity(i, "role", None, i, "", None) for i in "ab"})  # type: ignore[arg-type]
    ag.add_edge(access.Edge("a", "b", False, ()))
    ag.add_edge(access.Edge("b", "a", False, ()))
    assert set(access.reach(ag, "a").paths) == {"a", "b"}


def test_unknown_customer_managed_attachment_is_possible(tmp_path):
    tf = _role("a") + '''
resource "aws_iam_role_policy_attachment" "x" {
  role = aws_iam_role.a.name
  policy_arn = "arn:aws:iam::123456789012:policy/custom"
}
'''
    r = _acc(_run(tmp_path, tf))
    assert r and all(f.confidence == "possible" for f in r)


def test_read_only_managed_policy_is_safe(tmp_path):
    tf = _role("a") + '''
resource "aws_iam_role_policy_attachment" "x" {
  role = aws_iam_role.a.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
'''
    assert _acc(_run(tmp_path, tf)) == []
