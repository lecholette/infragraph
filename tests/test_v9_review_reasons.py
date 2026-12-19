"""Tester review of v9: a possible finding names the unresolved thing that is really unresolved, and its settle step fits it."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from infragraph_slicer import store
from infragraph_slicer.exposure import Finding, evaluate
from infragraph_slicer.tf_extractor import sync_root

PROVIDER = 'provider "aws" {\n  region = "us-east-1"\n  allowed_account_ids = ["111122223333"]\n}\n'
LAMBDA_ROLE = '''
resource "aws_iam_role" "a" {
  name = "a"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="lambda.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role = aws_iam_role.a.arn
  handler = "x.y"
  runtime = "python3.12"
  filename = "x.zip"
}
'''
ADMIN_ROLE = '''
resource "aws_iam_role" "admin" {
  name = "admin"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111122223333:root"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy_attachment" "admin" {
  role = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
'''


def _possible(tmp_path: Path, tf: str, extra: dict[str, str] | None = None) -> list[Finding]:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "main.tf").write_text(tf)
    for name, text in (extra or {}).items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        return [f for f in evaluate(conn).findings if f.confidence == "possible"]
    finally:
        conn.close()


def _by_rule(found: list[Finding], rule: str) -> list[Finding]:
    return [f for f in found if f.rule_id == rule]


def _settle_text(f: Finding) -> str:
    return " | ".join(s.render() for s in f.settle)


def test_unresolved_assume_role_resource_names_the_expression_not_a_sentinel(tmp_path):
    tf = PROVIDER + 'variable "target" {}\n' + LAMBDA_ROLE + ADMIN_ROLE + '''
resource "aws_iam_role_policy" "p" {
  role = aws_iam_role.a.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="sts:AssumeRole", Resource=var.target}]})
}
'''
    acc2 = _by_rule(_possible(tmp_path, tf), "ACC002")
    assert acc2
    for f in acc2:
        assert "${unresolved}" not in f.possible_reason and "${unresolved}" not in _settle_text(f)
        assert "var.target" in f.possible_reason
        assert "hub::" not in _settle_text(f)


SECRET = '''
resource "aws_secretsmanager_secret" "db" {
  name = "prod/db"
}
'''


def _secret_policy(extra: str = "") -> str:
    return f'''
resource "aws_iam_role_policy" "p" {{
  role = aws_iam_role.a.id
  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action=["secretsmanager:GetSecretValue"], Resource="*"{extra}}}]}})
}}
'''


def test_proven_secret_grant_does_not_say_the_grant_is_unproven(tmp_path):
    acc2 = _by_rule(_possible(tmp_path, PROVIDER + LAMBDA_ROLE + SECRET + _secret_policy()), "ACC002")
    assert acc2
    for f in acc2:
        assert "read not proven" not in f.possible_reason
        assert "what it opens" in f.possible_reason and "secret" in f.possible_reason
        text = _settle_text(f)
        assert "grant not proven" not in text and "grant" in text and "no read-only command" in text


def test_secret_with_an_unresolved_key_still_says_the_read_is_not_proven(tmp_path):
    secret = 'variable "k" {}\nresource "aws_secretsmanager_secret" "db" {\n  name = "prod/db"\n  kms_key_id = var.k\n}\n'
    acc2 = _by_rule(_possible(tmp_path, PROVIDER + LAMBDA_ROLE + secret + _secret_policy()), "ACC002")
    assert acc2 and any("read not proven" in f.possible_reason for f in acc2)


def _iam_star(resource: str) -> str:
    return PROVIDER + LAMBDA_ROLE.replace("lambda.amazonaws.com", "ec2.amazonaws.com") + f'''
resource "aws_iam_role_policy" "p" {{
  role = aws_iam_role.a.id
  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action="iam:*", Resource={resource}}}]}})
}}
'''


def test_wildcard_resource_is_not_described_as_naming_nothing(tmp_path):
    found = [f for f in _by_rule(_possible(tmp_path, _iam_star('"*"')), "ACC001") if "ESC-POLICY-VERSION" in f.possible_reason]
    assert found
    for f in found:
        assert "wildcard" in f.possible_reason
        text = _settle_text(f)
        assert "names nothing" not in text
        assert any(s.cmd == ("aws", "iam", "list-policies", "--scope", "Local") for s in f.settle), text


def test_literal_resource_with_no_matching_target_keeps_the_none(tmp_path):
    found = [f for f in _by_rule(_possible(tmp_path, _iam_star('"arn:aws:iam::111122223333:policy/elsewhere"')), "ACC001")
             if "ESC-POLICY-VERSION" in f.possible_reason]
    for f in found:
        assert "wildcard" not in f.possible_reason
        assert all(s.kind == "none" for s in f.settle if "target" in s.on)


FIX = Path(__file__).parent / "fixtures" / "sec_regressions"


def _possible_dir(tmp_path: Path, name: str) -> list[Finding]:
    db = tmp_path / "g.db"
    sync_root(FIX / name, db)
    conn = store.connect(db)
    try:
        return [f for f in evaluate(conn).findings if f.confidence == "possible"]
    finally:
        conn.close()


def test_module_output_reason_keeps_the_iteration_index_and_settle_is_not_terragrunt_output(tmp_path):
    found = [f for f in _possible_dir(tmp_path, "p8cfix_module_output_pos") if "module.profile" in f.possible_reason]
    assert found
    for f in found:
        assert "module.profile[each.key]" in f.possible_reason, f.possible_reason
        assert "output not resolved" not in f.possible_reason  # the output is a plain conditional; the index is what is unbound
        for s in f.settle:
            assert s.cmd[:2] != ("terragrunt", "output"), s
            assert "terragrunt output" not in s.render()


def test_malformed_policy_value_names_the_field_and_type_not_the_value(tmp_path):
    found = [f for f in _possible_dir(tmp_path, "gap7_malformed_policy") if f.rule_id == "ACC001"]
    assert found
    for f in found:
        assert "Action is an object" in f.possible_reason or "wrong type" in f.possible_reason
        assert "{'a'" not in f.possible_reason and "not an expression" not in f.possible_reason
        assert "wrong type" in _settle_text(f)


def test_omitted_targets_reason_names_the_count_and_the_json_lists_them(tmp_path):
    import json as _json

    from infragraph_slicer import access as _access
    roles = ""
    for i in range(_access.MAX_TARGETS_PER_WORKLOAD + 3):
        roles += f'''
resource "aws_iam_role" "t{i}" {{
  name = "t{i}"
  assume_role_policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Principal={{AWS="arn:aws:iam::111122223333:root"}}, Action="sts:AssumeRole"}}]}})
}}
resource "aws_iam_role_policy_attachment" "t{i}" {{
  role = aws_iam_role.t{i}.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}}
'''
    tf = PROVIDER + LAMBDA_ROLE + roles + '''
resource "aws_iam_role_policy" "p" {
  role = aws_iam_role.a.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="sts:AssumeRole", Resource="*"}]})
}
'''
    found = [f for f in _by_rule(_possible(tmp_path, tf), "ACC002") if "omitted" in (f.access or {})]
    assert found
    f = found[0]
    access: dict[str, Any] = f.access or {}
    n = access["omitted"]
    assert f.possible_reason.startswith(f"{n} more") and "from rendering" not in f.possible_reason
    listed = access["omitted_targets"]
    assert len(listed) == n and all(isinstance(x, str) for x in listed)
    assert any("omitted_targets" in s.render() for s in f.settle)
    assert _json.dumps(f.to_dict())  # serialisable
