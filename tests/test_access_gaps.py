"""Phase 4: typed gap records, settle commands built from fixed templates, on-path ranking, coverage causes."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import access, coverage, store
from infragraph_slicer.access import GapQuestion as Q
from infragraph_slicer.exposure import _Graph, evaluate  # pyright: ignore[reportPrivateUsage]
from infragraph_slicer.tf_extractor import sync_root

ARN_OK = "arn:aws:iam::123456789012:policy/team-ro"


@pytest.mark.parametrize("question,value,kind,expected", [
    (Q.TRUST_UNRESOLVED, "deploy", "role", ("aws", "iam", "get-role", "--role-name", "deploy")),
    (Q.TRUST_UNRESOLVED, "a+b=c,d.e@f-g", "role", ("aws", "iam", "get-role", "--role-name", "a+b=c,d.e@f-g")),
    (Q.PERMISSION_UNRESOLVED, "deploy", "role", ("aws", "iam", "list-attached-role-policies", "--role-name", "deploy")),
    (Q.PERMISSION_UNRESOLVED, "bob", "user", ("aws", "iam", "list-attached-user-policies", "--user-name", "bob")),
    (Q.MANAGED_POLICY_UNKNOWN, ARN_OK, "", ("aws", "iam", "get-policy", "--policy-arn", ARN_OK)),
    (Q.MANAGED_POLICY_UNKNOWN, "arn:aws:iam::aws:policy/Foo", "", ("aws", "iam", "get-policy", "--policy-arn", "arn:aws:iam::aws:policy/Foo")),
    (Q.RESOURCE_POLICY_UNRESOLVED, "my-bucket.logs", "bucket", None),  # owner unknown: no command
    (Q.RESOURCE_POLICY_UNRESOLVED, "alias/app", "key", ("aws", "kms", "get-key-policy", "--key-id", "alias/app", "--policy-name", "default")),
    (Q.RESOURCE_POLICY_UNRESOLVED, "1234abcd-12ab-34cd-56ef-1234567890ab", "key",
     ("aws", "kms", "get-key-policy", "--key-id", "1234abcd-12ab-34cd-56ef-1234567890ab", "--policy-name", "default")),
])
def test_gap_cmd_builds_from_fixed_templates(question, value, kind, expected):
    assert access.gap_cmd(question, value, kind) == expected


HOSTILE = ["file:///etc/passwd", "https://x", "$(id)", "`id`", "-–endpoint-url", "--endpoint-url", "-x", "a b", "a;b", "", "x" * 65,
           "role\n", "ro/le", "röle"]


@pytest.mark.parametrize("value", HOSTILE)
@pytest.mark.parametrize("question,kind", [
    (Q.TRUST_UNRESOLVED, "role"), (Q.PERMISSION_UNRESOLVED, "role"), (Q.PERMISSION_UNRESOLVED, "user"),
    (Q.MANAGED_POLICY_UNKNOWN, ""), (Q.RESOURCE_POLICY_UNRESOLVED, "bucket"), (Q.RESOURCE_POLICY_UNRESOLVED, "key"),
])
def test_gap_cmd_refuses_hostile_values(question, kind, value):
    assert access.gap_cmd(question, value, kind, "123456789012") is None


def test_gap_cmd_arn_pattern_and_no_template_questions():
    assert access.gap_cmd(Q.MANAGED_POLICY_UNKNOWN, "arn:aws:ec2::123456789012:x", "") is None
    assert access.gap_cmd(Q.MANAGED_POLICY_UNKNOWN, ARN_OK + " --endpoint-url x", "") is None
    assert access.gap_cmd(Q.ARN_UNRESOLVED, "deploy", "role") is None
    assert access.gap_cmd(Q.CHAIN_TRUNCATED, "deploy", "role") is None
    assert access.gap_cmd(Q.TRUST_UNRESOLVED, "deploy", "user") is None
    assert access.gap_cmd(Q.RESOURCE_POLICY_UNRESOLVED, "UPPER", "bucket") is None


def _sync(tmp_path: Path, tf: str) -> Path:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "main.tf").write_text(tf)
    db = tmp_path / "g.db"
    sync_root(root, db)
    return db


def _role(label: str, name: str, trust: str) -> str:
    return f'''
resource "aws_iam_role" "{label}" {{
  name = "{name}"
  assume_role_policy = {trust}
}}
'''


PUT = '''
resource "aws_iam_role_policy" "{l}_p" {{
  role = aws_iam_role.{l}.id
  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action=["iam:PutRolePolicy"], Resource="*"}}]}})
}}
'''
GOOD_TRUST = 'jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})'
UNRES_TRUST = "var.trust"


def _records(db: Path) -> list[Any]:
    conn = store.connect(db)
    try:
        return access.gap_records(_Graph(conn))
    finally:
        conn.close()


def test_unresolved_trust_gives_get_role_gap(tmp_path):
    tf = 'variable "trust" {}\n' + _role("b", "svc-b", UNRES_TRUST)
    [rec] = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.TRUST_UNRESOLVED]
    assert rec.settle_cmd == ("aws", "iam", "get-role", "--role-name", "svc-b")
    assert rec.resource == "aws_iam_role.b" and rec.file.endswith("main.tf") and rec.line > 0
    assert "aws iam get-role --role-name svc-b" in rec.evidence_needed


def test_hostile_role_name_gets_no_command(tmp_path):
    tf = 'variable "trust" {}\n' + _role("b", "x y$(id)", UNRES_TRUST)
    recs = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.TRUST_UNRESOLVED]
    assert recs and all(r.settle_cmd is None for r in recs)
    assert "no command" in recs[0].evidence_needed or "not a plain AWS name" in recs[0].evidence_needed


def test_computed_role_name_gets_no_command_and_says_why(tmp_path):
    tf = 'variable "trust" {}\nvariable "n" {}\n' + _role("b", "${var.n}", UNRES_TRUST)
    recs = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.TRUST_UNRESOLVED]
    assert recs and all(r.settle_cmd is None for r in recs)
    assert "not a literal" in recs[0].evidence_needed


def test_gap_attached_to_acc001_finding(tmp_path):
    tf = 'variable "trust" {}\n' + _role("b", "svc-b", UNRES_TRUST) + PUT.format(l="b")
    db = _sync(tmp_path, tf)
    conn = store.connect(db)
    try:
        found = [f for f in evaluate(conn).findings if f.rule_id == "ACC001" and f.anchor == "aws_iam_role.b"]
    finally:
        conn.close()
    assert found
    gaps = found[0].to_dict()["access"]["gaps"]
    assert any(g["question"] == "trust_unresolved" and g["settle_cmd"] == ["aws", "iam", "get-role", "--role-name", "svc-b"] for g in gaps)


def test_unresolved_attached_policy_is_permission_gap(tmp_path):
    tf = _role("a", "svc-a", GOOD_TRUST) + '''
variable "pol" {}
resource "aws_iam_role_policy" "a_p" {
  role = aws_iam_role.a.id
  policy = var.pol
}
'''
    recs = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.PERMISSION_UNRESOLVED]
    assert [r.settle_cmd for r in recs] == [("aws", "iam", "list-attached-role-policies", "--role-name", "svc-a")]


def test_customer_managed_policy_arn_is_managed_gap(tmp_path):
    tf = _role("a", "svc-a", GOOD_TRUST) + f'''
resource "aws_iam_role_policy_attachment" "x" {{
  role = aws_iam_role.a.name
  policy_arn = "{ARN_OK}"
}}
'''
    recs = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.MANAGED_POLICY_UNKNOWN]
    assert [r.settle_cmd for r in recs] == [("aws", "iam", "get-policy", "--policy-arn", ARN_OK)]


def test_unresolved_bucket_policy_gap_names_bucket(tmp_path):
    tf = '''
variable "pol" {}
resource "aws_s3_bucket" "b" { bucket = "data-bkt" }
resource "aws_s3_bucket_policy" "p" {
  bucket = aws_s3_bucket.b.id
  policy = var.pol
}
'''
    recs = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.RESOURCE_POLICY_UNRESOLVED]
    assert recs and recs[0].settle_cmd is None and "bucket owner is unknown" in recs[0].evidence_needed  # who owns data-bkt is not in the code
    (tmp_path / "owned").mkdir()
    owned = 'provider "aws" { allowed_account_ids = ["123456789012"] }\n' + tf
    recs = [r for r in _records(_sync(tmp_path / "owned", owned)) if r.question is Q.RESOURCE_POLICY_UNRESOLVED]
    assert recs and recs[0].settle_cmd == ("aws", "s3api", "get-bucket-policy", "--bucket", "data-bkt",
                                           "--expected-bucket-owner", "123456789012")


def test_on_path_gaps_sort_first(tmp_path):
    # b can escalate (on path); z has an unresolved trust but nothing to reach (off path)
    tf = ('variable "trust" {}\n' + _role("z", "aaa-z", UNRES_TRUST) + _role("b", "zzz-b", UNRES_TRUST) + PUT.format(l="b"))
    recs = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.TRUST_UNRESOLVED]
    assert [r.on_path for r in recs] == [True, False]
    assert recs[0].resource == "aws_iam_role.b"  # sorts after z by name, first only because it is on path
    assert recs[0].rank_key < recs[1].rank_key


def test_coverage_json_has_access_causes_and_settle_action(tmp_path):
    tf = 'variable "trust" {}\n' + _role("b", "svc-b", UNRES_TRUST) + PUT.format(l="b")
    db = _sync(tmp_path, tf)
    conn = store.connect(db)
    try:
        payload = json.loads(coverage.render_coverage_json(coverage.build_coverage(conn)))
        md = coverage.render_coverage_markdown(payload)
    finally:
        conn.close()
    groups = {g["cause"]: g for g in payload["access_gaps"]["by_cause"]}
    assert groups["access_trust_unresolved"]["on_path"] >= 1
    assert "aws iam get-role --role-name svc-b" in groups["access_trust_unresolved"]["commands"]
    assert payload["best_action"]["cause"] == "access_trust_unresolved"
    assert "aws iam get-role --role-name svc-b" in payload["best_action"]["action"]
    assert "access_trust_unresolved" in md and "settle: aws iam get-role" in md
    assert all(c["cause"] in coverage.CAUSES for c in payload["access_gaps"]["by_cause"])


ACCT = 'provider "aws" {\n  allowed_account_ids = ["111122223333"]\n}\n'


def _two_accounts() -> dict[str, str]:
    a = (ACCT + _role("a", "svc-a", UNRES_TRUST) + 'variable "trust" {}\n'
         + PUT.format(l="a").replace("iam:PutRolePolicy", "sts:AssumeRole").replace('Resource="*"', 'Resource="arn:aws:iam::999988887777:role/svc-b"')
         .replace("a_p", "a_assume"))
    b = ('provider "aws" {\n  allowed_account_ids = ["999988887777"]\n}\n'
         + _role("b", "svc-b", 'jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111122223333:role/svc-a"}, Action="sts:AssumeRole"}]})'))
    return {"main.tf": a + ('module "bm" {\n  source = "./bm"\n}\n'), "bm/main.tf": b}


def test_account_crossing_makes_gap_on_path(tmp_path):
    root = tmp_path / "tree"
    for name, body in _two_accounts().items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(body)
    db = tmp_path / "g.db"
    sync_root(root, db)
    recs = [r for r in _records(db) if r.resource == "aws_iam_role.a" and r.question is Q.TRUST_UNRESOLVED]
    assert recs and recs[0].on_path
