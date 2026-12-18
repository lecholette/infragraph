"""B3: ACC001/ACC002 findings carry a simulate-principal-policy line, built from a fixed template with validated values."""
from __future__ import annotations

from pathlib import Path

import pytest

from infragraph_slicer import access, store
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.tf_extractor import sync_root

ARN = "arn:aws:iam::111122223333:role/svc-a"
ACCT = 'provider "aws" {\n  allowed_account_ids = ["111122223333"]\n}\n'
TRUST = 'jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})'
ROLE = f'''
resource "aws_iam_role" "a" {{
  name = "svc-a"
  assume_role_policy = {TRUST}
}}
resource "aws_iam_role_policy" "a_p" {{
  role = aws_iam_role.a.id
  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action=["iam:PutRolePolicy"], Resource="*"}}]}})
}}
'''


def _acc001(tmp_path: Path, tf: str):
    root = tmp_path / "t"
    root.mkdir()
    (root / "main.tf").write_text(tf)
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        return [f for f in evaluate(conn).findings if f.rule_id == "ACC001"]
    finally:
        conn.close()


@pytest.mark.parametrize("arn,actions,expected", [
    (ARN, ["iam:PutRolePolicy"], ("aws", "iam", "simulate-principal-policy", "--policy-source-arn", ARN,
                                  "--action-names", "iam:PutRolePolicy", "--resource-arns", "*")),
    (ARN, ["iam:A", "sts:B*"], ("aws", "iam", "simulate-principal-policy", "--policy-source-arn", ARN,
                                "--action-names", "iam:A", "sts:B*", "--resource-arns", "*")),
    ("-" + ARN, ["iam:A"], None),
    (ARN + " x", ["iam:A"], None),
    ("arn:aws:iam::111122223333:role/$(id)", ["iam:A"], None),
    ("arn:aws:s3:::bucket", ["iam:A"], None),
    (ARN, ["--evil"], None),
    (ARN, ["iam:A b"], None),
    (ARN, [], None),
    (ARN, [f"iam:A{i}" for i in range(21)], None),
    (None, ["iam:A"], None),
])
def test_simulate_cmd_template(arn, actions, expected):
    assert access.simulate_cmd(arn, actions) == expected


def test_acc001_with_known_account_carries_simulate_cmd(tmp_path):
    [f] = [f for f in _acc001(tmp_path, ACCT + ROLE) if f.anchor == "aws_iam_role.a"]
    cmd = f.to_dict()["access"]["simulate_cmd"]
    assert cmd[:6] == ["aws", "iam", "simulate-principal-policy", "--policy-source-arn", ARN, "--action-names"]
    assert "iam:PutRolePolicy" in cmd and cmd[-2:] == ["--resource-arns", "*"]


def test_acc001_without_account_has_no_simulate_cmd_and_stays_reported(tmp_path):
    fs = [f for f in _acc001(tmp_path, ROLE) if f.anchor == "aws_iam_role.a"]
    assert fs
    for f in fs:
        assert "simulate_cmd" not in (f.to_dict().get("access") or {})


def test_hostile_name_has_no_simulate_cmd(tmp_path):
    tf = ACCT + ROLE.replace('"svc-a"', '"x y"')
    for f in _acc001(tmp_path, tf):
        assert "simulate_cmd" not in (f.to_dict().get("access") or {})


CHAIN = '''
resource "aws_iam_role" "ci" {
  name = "ci"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "ci" {
  role = aws_iam_role.ci.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="sts:AssumeRole", Resource="arn:aws:iam::111122223333:role/admin"}]})
}
resource "aws_iam_role" "admin" {
  name = "admin"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111122223333:root"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "admin" {
  role = aws_iam_role.admin.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="iam:PutRolePolicy", Resource="*"}]})
}
'''


def test_escalation_through_an_assume_chain_names_the_role_that_holds_the_action(tmp_path):
    """The settle line must test the role whose policy grants the action, not the one that merely reaches it."""
    ci = [f for f in _acc001(tmp_path, ACCT + CHAIN) if f.anchor == "aws_iam_role.ci" and f.confidence == "confirmed"]
    assert ci
    for f in ci:
        cmd = f.to_dict()["access"]["simulate_cmd"]
        assert cmd[cmd.index("--policy-source-arn") + 1] == "arn:aws:iam::111122223333:role/admin"
