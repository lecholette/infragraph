"""Round-2 review of access.py: unresolved provider region, colon in an S3 key, ACC002 to an unknown-account identity,
and the account capability's `lacking` flag."""
from __future__ import annotations

from typing import Any

from infragraph_slicer import access
from test_access_acc002 import _acc2, _run as _run2
from test_access_graph import _acc, _graph, _policy, _role, _run

ROOT = "arn:aws:iam::123456789012:root"
ACCT = 'provider "aws" { allowed_account_ids=["123456789012"] }\n'
SECRET = "arn:aws:secretsmanager:us-east-1:123456789012:secret:db/pw-AbCdEf"


def _principal(arn: str) -> str:
    return f'{{AWS="{arn}"}}'


def _hops(tmp_path: Any, tf: str) -> dict[str, Any]:
    g, conn = _graph(tmp_path, tf)
    try:
        return access.identity_reach(g, access.build_access_graph(g), "aws_iam_role.r").credential_hops
    finally:
        conn.close()


def _secret_tf(region: str, prelude: str = "") -> str:
    return (prelude + f'provider "aws" {{\n region = {region}\n allowed_account_ids=["123456789012"]\n}}\n'
            + 'resource "aws_secretsmanager_secret" "s" { name = "db/pw" }\n'
            + _role("r", _principal(ROOT)) + _policy("r", '["secretsmanager:GetSecretValue"]', f'"{SECRET}"'))


def test_unresolved_region_variable_keeps_credential_hop(tmp_path):
    assert _hops(tmp_path, _secret_tf("var.r", 'variable "r" {}\n'))


def test_unresolved_region_variable_with_default_keeps_credential_hop(tmp_path):
    assert _hops(tmp_path, _secret_tf("var.r", 'variable "r" { default = "us-east-1" }\n'))


def test_literal_other_region_still_no_hop(tmp_path):
    assert not _hops(tmp_path, _secret_tf('"us-west-2"'))


def test_unresolved_region_makes_partition_unknown_so_cn_assume_is_an_edge(tmp_path):
    esc = _policy("adm", '["iam:PutRolePolicy"]')
    tf = (ACCT.replace("}", "region = var.r\n}") + 'variable "r" {}\n' + _role("a", _principal(ROOT)) + _role("adm", _principal(ROOT)) + esc
          + _policy("a", '["sts:AssumeRole"]', '"arn:aws-cn:iam::123456789012:role/adm"'))
    assert any(f.anchor.endswith("aws_iam_role.a") for f in _acc(_run(tmp_path, tf)))


def _bucket_entries(tmp_path: Any, resource: str) -> list[Any]:
    tf = ('resource "aws_s3_bucket" "b" { bucket = "b" }\n'
          'resource "aws_s3_bucket_policy" "bp" {\n bucket = aws_s3_bucket.b.id\n'
          ' policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::123456789012:role/r"}, Action="s3:*", Resource=["' + resource + '"]}]})\n}\n'
          + ACCT + _role("r", _principal(ROOT)))
    g, conn = _graph(tmp_path, tf)
    try:
        return access.identity_reach(g, access.build_access_graph(g), "aws_iam_role.r").resources
    finally:
        conn.close()


def test_bucket_policy_resource_with_colon_in_key_keeps_grant(tmp_path):
    assert _bucket_entries(tmp_path, "arn:aws:s3:::b/a:b/*")


def test_bucket_policy_resource_with_colon_in_other_bucket_is_no_grant(tmp_path):
    assert not _bucket_entries(tmp_path, "arn:aws:s3:::zzz/a:b/*")


_ACC2_BASE = ('provider "aws" { allowed_account_ids=["111111111111"] }\n'
              'provider "aws" { alias="b"\n region="us-east-1" }\n'
              + _role("a", _principal("arn:aws:iam::111111111111:root"))
              + 'resource "aws_lambda_function" "f" { function_name="f"\n role=aws_iam_role.a.arn }\n'
              + _policy("a", '["sts:AssumeRole"]', '"*"'))


def _b_role(provider: str) -> str:
    return (f'resource "aws_iam_role" "b" {{ name="b"\n {provider}\n assume_role_policy = jsonencode({{Version="2012-10-17", '
            'Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111111111111:role/a"}, Action="sts:AssumeRole"}]})\n}\n')


def test_acc002_reports_reachable_identity_in_unknown_account(tmp_path):
    for i, prov in enumerate(("provider = aws.b", "provider = aws.zz")):
        sub = tmp_path / str(i)
        sub.mkdir()
        fs = _acc2(_run2(sub, _ACC2_BASE + _b_role(prov)))
        assert any(f.access["target"] == "aws_iam_role.b" and f.confidence == "possible" for f in fs), prov


def test_acc002_same_account_reachable_identity_without_capability_is_silent(tmp_path):
    assert not _acc2(_run2(tmp_path, _ACC2_BASE + _b_role("")))


def test_unresolved_a_statement_does_not_claim_broader_for_account_hop(tmp_path):
    base = ('provider "aws" { allowed_account_ids=["111111111111"] }\nprovider "aws" { alias="b"\n allowed_account_ids=["222222222222"] }\n'
            'variable "unk" {}\n' + _role("a", _principal("arn:aws:iam::111111111111:root"))
            + 'resource "aws_lambda_function" "f" { function_name="f"\n role=aws_iam_role.a.arn }\n' + _b_role("provider = aws.b"))
    labels = {}
    for name, res in (("resolved", '"arn:aws:iam::222222222222:role/b"'), ("unresolved", "var.unk")):
        sub = tmp_path / name
        sub.mkdir()
        stmts = ('{Effect="Allow", Action="sts:AssumeRole", Resource="arn:aws:iam::222222222222:role/b"}'
                 + ('' if name == "resolved" else ', {Effect="Allow", Action="s3:GetObject", Resource=var.unk}'))
        tf = base + ('resource "aws_iam_role_policy" "ap" { role=aws_iam_role.a.id\n policy = jsonencode({Version="2012-10-17", Statement=[' + stmts + ']}) }\n')
        [f] = [x for x in _acc2(_run2(sub, tf)) if x.access["target"] == "aws_iam_role.b"]
        labels[name] = f.access["label"]
    assert labels["resolved"] == access.LABEL_BROADER
    assert labels["unresolved"] == access.LABEL_REACHABLE
