"""One condition shape at L1: an aws_iam_policy_document `condition` block parses to IAM's {test: {variable: values}},
the same shape a JSON / jsonencode policy carries. Drift, emulator seeding and every guard read that one shape."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from infragraph_slicer import drift, store
from infragraph_slicer import emulator_smoke as es
from infragraph_slicer.exposure import _Graph, evaluate
from infragraph_slicer.live_model import parse_snapshot
from infragraph_slicer.tf_extractor import sync_root

ACCT = "111122223333"
PROVIDER = f'provider "aws" {{\n  allowed_account_ids = ["{ACCT}"]\n}}\n'
TRUST = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
ROLE = '''
resource "aws_iam_role" "r" {
  name               = "r"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}
'''
DOC_X = '''
data "aws_iam_policy_document" "p" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::b/*"]
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/team"
      values   = ["ops"]
    }
  }
}
resource "aws_iam_role_policy" "x" {
  name   = "x"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.p.json
}
'''
JSON_Y = '''
resource "aws_iam_role_policy" "y" {
  name   = "y"
  role   = aws_iam_role.r.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::b/*", Condition = { StringEquals = { "aws:PrincipalTag/team" = "ops" } } }] })
}
'''


def _conn(tmp_path: Path, tf: str, name: str = "t") -> Any:
    root = tmp_path / name
    root.mkdir()
    (root / "main.tf").write_text(PROVIDER + tf)
    db = tmp_path / f"{name}.db"
    sync_root(root, db)
    return store.connect(db)


def _seeded_conditions(tmp_path: Path, tf: str) -> dict[str, Any]:
    conn = _conn(tmp_path, tf)
    try:
        plan = es.build_plan(_Graph(conn, set()))
    finally:
        conn.close()
    (seed,) = plan.identities
    return {name: json.loads(doc)["Statement"][0].get("Condition") for name, doc in seed.inline.items()}


def test_data_document_condition_parses_to_the_iam_shape_of_its_jsonencode_twin(tmp_path: Path) -> None:
    conds = _seeded_conditions(tmp_path, ROLE + DOC_X + JSON_Y)
    assert conds["x"] == {"StringEquals": {"aws:PrincipalTag/team": ["ops"]}}
    assert drift._norm_condition(conds["x"]) == drift._norm_condition(conds["y"])


def test_repeated_test_and_variable_blocks_append_values_like_the_provider(tmp_path: Path) -> None:
    # terraform-provider-aws IAMPolicyStatementConditionSet.MarshalJSON appends values of a repeated test+variable.
    tf = ROLE + '''
data "aws_iam_policy_document" "p" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/team"
      values   = ["ops"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/team"
      values   = ["dev"]
    }
    condition {
      test     = "StringLike"
      variable = "aws:PrincipalTag/team"
      values   = ["o*"]
    }
  }
}
resource "aws_iam_role_policy" "x" {
  name   = "x"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.p.json
}
'''
    assert _seeded_conditions(tmp_path, tf)["x"] == {
        "StringEquals": {"aws:PrincipalTag/team": ["ops", "dev"]},
        "StringLike": {"aws:PrincipalTag/team": ["o*"]},
    }


def test_drift_reads_match_for_a_data_document_condition_equal_to_live(tmp_path: Path) -> None:
    live_doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*",
                                                        "Condition": {"StringEquals": {"aws:PrincipalTag/team": "ops"}}}]}
    snap = parse_snapshot({"RoleDetailList": [{
        "RoleName": "r", "Path": "/", "Arn": f"arn:aws:iam::{ACCT}:role/r", "AssumeRolePolicyDocument": json.dumps(TRUST),
        "RolePolicyList": [{"PolicyName": "x", "PolicyDocument": live_doc}], "AttachedManagedPolicies": []}],
        "UserDetailList": [], "GroupDetailList": [], "Policies": []}, ACCT)
    conn = _conn(tmp_path, ROLE + DOC_X)
    try:
        rep = drift.run(conn, snap, ACCT)
    finally:
        conn.close()
    statuses = {(i.kind, i.name, i.facet): i.status for i in rep.items}
    assert statuses[("role", "r", "identity")] == "match", statuses
    assert rep.exit_code == 0


BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "bkt"\n}\n'


def _exp002(tmp_path: Path, name: str, policy_tf: str) -> list[tuple[str, str, str | None]]:
    conn = _conn(tmp_path, BUCKET + policy_tf, name)
    try:
        result = evaluate(conn)
    finally:
        conn.close()
    return [(f.status, f.confidence, f.mitigation.why if f.mitigation else None) for f in result.findings if f.rule_id == "EXP002"]


def _doc_policy(test: str, variable: str, value: str) -> str:
    return f'''
data "aws_iam_policy_document" "d" {{
  statement {{
    principals {{
      type        = "Service"
      identifiers = ["cloudfront.amazonaws.com"]
    }}
    actions   = ["s3:GetObject"]
    resources = ["${{aws_s3_bucket.b.arn}}/*"]
    condition {{
      test     = "{test}"
      variable = "{variable}"
      values   = ["{value}"]
    }}
  }}
}}
resource "aws_s3_bucket_policy" "p" {{
  bucket = aws_s3_bucket.b.id
  policy = data.aws_iam_policy_document.d.json
}}
'''


def _json_policy(test: str, variable: str, value: str) -> str:
    return f'''
resource "aws_s3_bucket_policy" "p" {{
  bucket = aws_s3_bucket.b.id
  policy = jsonencode({{ Version = "2012-10-17", Statement = [{{ Effect = "Allow", Principal = {{ Service = "cloudfront.amazonaws.com" }},
    Action = "s3:GetObject", Resource = "${{aws_s3_bucket.b.arn}}/*", Condition = {{ {test} = {{ "{variable}" = "{value}" }} }} }}] }})
}}
'''


def test_service_principal_guard_reads_the_same_in_data_document_and_jsonencode(tmp_path: Path) -> None:
    for i, (test, variable, value) in enumerate((
        ("StringEquals", "aws:SourceAccount", "123456789012"),
        ("ArnEquals", "aws:SourceArn", "arn:aws:cloudfront::123456789012:distribution/EDFDVBD6EXAMPLE"),
    )):
        doc = _exp002(tmp_path, f"doc{i}", _doc_policy(test, variable, value))
        js = _exp002(tmp_path, f"json{i}", _json_policy(test, variable, value))
        assert doc == js and len(doc) == 1, (variable, doc, js)
    # The pin is recognized from a data-document block (the guard reads `test` as the operator).
    assert _exp002(tmp_path, "docpin", _doc_policy("StringEquals", "aws:SourceAccount", "123456789012"))[0][0] == "mitigated"
