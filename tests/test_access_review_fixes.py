"""Fail-open and over-report cases found in review of ACC001/ACC002, each through the exposure entry point."""
from __future__ import annotations

from typing import Any

from infragraph_slicer import access
from test_access_graph import _acc, _graph, _policy, _role, _run

ACCT = 'provider "aws" { allowed_account_ids=["123456789012"] }\n'
ESC = _policy("adm", '["iam:PutRolePolicy"]')


def _trust(principal: str) -> str:
    return f'{{AWS="{principal}"}}'


def _anchors(r: Any) -> dict[str, str]:
    """anchor -> confidence of its surest ACC001 finding (one anchor holds one finding per catalog entry)."""
    out: dict[str, str] = {}
    for f in _acc(r):
        if out.get(f.anchor) != "confirmed":
            out[f.anchor] = f.confidence
    return out


_LAMBDA = '''
resource "aws_iam_role" "r" {
  name = "r"
  %s
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="lambda.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_ssm_parameter" "p" {
  name = "/db/pw"
  type = "SecureString"
  value = "x"
}
resource "aws_lambda_function" "f" {
  function_name = "f"
  role = aws_iam_role.r.arn
}
'''


def _acc002(r: Any) -> list[Any]:
    return [f for f in r.findings if f.rule_id == "ACC002"]


def test_read_only_attachment_is_not_treated_as_granting_nothing(tmp_path):
    tf = _LAMBDA % "" + '''
resource "aws_iam_role_policy_attachment" "a" {
  role = aws_iam_role.r.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
'''
    found = _acc002(_run(tmp_path, tf))
    assert found and all(f.confidence == "possible" for f in found)


def test_read_only_managed_policy_arns_is_not_treated_as_granting_nothing(tmp_path):
    tf = _LAMBDA % 'managed_policy_arns = ["arn:aws:iam::aws:policy/SecurityAudit"]'
    assert _acc002(_run(tmp_path, tf))


def test_assume_resource_account_wildcard_still_reaches_target(tmp_path):
    tf = ACCT + _role("a", _trust("arn:aws:iam::123456789012:root")) + _role("adm", _trust("arn:aws:iam::123456789012:root")) + ESC
    tf += _policy("a", '["sts:AssumeRole"]', '"arn:aws:iam::123456789012:*"')
    assert "aws_iam_role.a" in _anchors(_run(tmp_path, tf))


def test_assume_resource_partition_wildcard_still_reaches_target(tmp_path):
    tf = ACCT + _role("a", _trust("arn:aws:iam::123456789012:root")) + _role("adm", _trust("arn:aws:iam::123456789012:root")) + ESC
    tf += _policy("a", '["sts:AssumeRole"]', '"arn:*:iam::123456789012:role/adm"')
    assert "aws_iam_role.a" in _anchors(_run(tmp_path, tf))


def test_assume_resource_other_account_wildcard_does_not_reach(tmp_path):
    tf = ACCT + _role("a", _trust("arn:aws:iam::123456789012:root")) + _role("adm", _trust("arn:aws:iam::123456789012:root")) + ESC
    tf += _policy("a", '["sts:AssumeRole"]', '"arn:aws:iam::999999999999:*"')
    assert "aws_iam_role.a" not in _anchors(_run(tmp_path, tf))


def test_unresolved_path_gives_possible_edge(tmp_path):
    tf = ACCT + 'variable "p" {}\n' + _role("a", _trust("arn:aws:iam::123456789012:root")).replace('name = "a"', 'name = "a"\n  path = var.p')
    tf += _role("adm", _trust("arn:aws:iam::123456789012:role/svc/a")) + ESC
    assert _anchors(_run(tmp_path, tf)).get("aws_iam_role.a") == "possible"


def test_literal_path_still_exact(tmp_path):
    tf = ACCT + _role("a", _trust("arn:aws:iam::123456789012:root")).replace('name = "a"', 'name = "a"\n  path = "/other/"')
    tf += _role("adm", _trust("arn:aws:iam::123456789012:role/svc/a")) + ESC
    assert "aws_iam_role.a" not in _anchors(_run(tmp_path, tf))


def test_aliased_provider_account_is_used(tmp_path):
    tf = ('provider "aws" { allowed_account_ids=["111111111111"] }\n'
          'provider "aws" {\n  alias = "b"\n  allowed_account_ids=["222222222222"]\n}\n')
    x = _role("x", _trust("arn:aws:iam::222222222222:root")).replace('name = "x"', 'name = "x"\n  provider = aws.b')
    tf += x + _role("adm", _trust("arn:aws:iam::222222222222:role/x")) + ESC
    tf += _policy("x", '["sts:AssumeRole"]', '"*"', "x_assume")  # cross-account: x's own policy is the caller half
    assert "aws_iam_role.x" in _anchors(_run(tmp_path, tf))


def test_assumed_role_principal_is_not_dropped(tmp_path):
    tf = ACCT + _role("a", _trust("arn:aws:iam::123456789012:root")) + _policy("a", '["sts:AssumeRole"]')
    tf += _role("adm", _trust("arn:aws:sts::123456789012:assumed-role/a/sess")) + ESC
    assert "aws_iam_role.a" in _anchors(_run(tmp_path, tf))


def test_over_twenty_candidates_still_give_possible_findings(tmp_path):
    users = "".join(f'resource "aws_iam_user" "u{i}" {{ name = "u{i}" }}\n' for i in range(21))
    tf = ACCT + 'variable "who" {}\n' + users + _role("adm", _trust("arn:aws:iam::123456789012:user/${var.who}")) + ESC
    got = _anchors(_run(tmp_path, tf))
    assert got.get("aws_iam_user.u0") == "possible" and got.get("aws_iam_user.u20") == "possible"


def test_arn_to_identity_over_twenty_reports_overflow_and_keeps_candidates(tmp_path):
    g, conn = _graph(tmp_path, "".join(_role(f"svc{i}") for i in range(25)))
    try:
        ag = access.build_access_graph(g)
    finally:
        conn.close()
    res = access.arn_to_identity(ag, "arn:aws:iam::111122223333:role/svc${var.n}")
    assert res.overflow and len(res.matches) == 25 and all(m.possible for m in res.matches)


_TRUST_ROOT = _role("adm", _trust("arn:aws:iam::123456789012:root")) + ESC


def _user(policy_statements: str) -> str:
    return ('resource "aws_iam_user" "u" { name = "u" }\n'
            'resource "aws_iam_user_policy" "up" {\n  user = aws_iam_user.u.name\n'
            f'  policy = jsonencode({{Version="2012-10-17", Statement=[{policy_statements}]}})\n}}\n')


def test_deny_of_assume_downgrades_to_possible(tmp_path):
    tf = ACCT + _user('{Effect="Allow", Action="*", Resource="*"}, {Effect="Deny", Action="sts:AssumeRole", Resource="*"}') + _TRUST_ROOT
    assert _anchors(_run(tmp_path, tf)).get("aws_iam_user.u") == "possible"


def test_unrelated_deny_keeps_confirmed(tmp_path):
    tf = ACCT + _user('{Effect="Allow", Action="*", Resource="*"}, {Effect="Deny", Action="s3:DeleteBucket", Resource="*"}') + _TRUST_ROOT
    assert _anchors(_run(tmp_path, tf)).get("aws_iam_user.u") == "confirmed"


def test_reach_is_memoised_and_invalidated_by_new_edges():
    ident = lambda i: access.Identity(i, "role", None, i, "", None)  # type: ignore[arg-type]
    ag = access.AccessGraph(identities={i: ident(i) for i in "abc"})
    ag.add_edge(access.Edge("a", "b", False, ()))
    first = access.reach(ag, "a")
    assert access.reach(ag, "a") is first
    ag.add_edge(access.Edge("b", "c", False, ()))
    assert "c" in access.reach(ag, "a").paths


def test_add_edge_keeps_certain_over_possible_for_same_pair():
    ag = access.AccessGraph()
    ag.add_edge(access.Edge("a", "b", True, ()))
    ag.add_edge(access.Edge("a", "b", False, ()))
    ag.add_edge(access.Edge("a", "b", True, ()))
    assert [e.possible for e in ag.edges["a"]] == [False]


def _sub(tmp_path, name):
    (tmp_path / name).mkdir()
    return tmp_path / name


def _hop_possible(tmp_path, grant: str) -> bool:
    g, conn = _graph(tmp_path, _LAMBDA % "" + grant)
    try:
        ag = access.build_access_graph(g)
        hops = access.identity_reach(g, ag, "aws_iam_role.r").credential_hops
    finally:
        conn.close()
    assert hops
    return all(h.possible for h in hops.values())


def test_read_only_class_credential_read_is_possible_but_explicit_grant_is_certain(tmp_path):
    inline = _policy("r", '["ssm:GetParameter"]', '"*"')
    managed = '''
resource "aws_iam_role_policy_attachment" "a" {
  role = aws_iam_role.r.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
'''
    assert _hop_possible(_sub(tmp_path, "m"), managed)
    assert not _hop_possible(_sub(tmp_path, "i"), inline)
