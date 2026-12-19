"""AWS-managed policy documents kept from a drift IAM snapshot: overlay, access evaluation and drift comparison."""
from __future__ import annotations

import pytest

import json
import urllib.parse
from typing import Any

from infragraph_slicer import drift, store
from infragraph_slicer.live_model import parse_snapshot
from test_exposure_live import (
    ACCT, READ, _acc001, _db, _exposure_json, _role, _snapshot_raw, _write_snapshot,
)

LIVE_ONLY = "arn:aws:iam::aws:policy/NotInTheBuiltInTable"
RO_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"  # in the built-in table as read-only
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"  # in the built-in table as escalating
ESCALATE = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}]}


def _managed(arn: str, document: Any) -> dict[str, Any]:
    return {
        "PolicyName": arn.rsplit("/", 1)[-1], "Path": "/", "Arn": arn,
        "PolicyVersionList": [
            {"VersionId": "v1", "IsDefaultVersion": False, "Document": urllib.parse.quote(json.dumps(READ))},
            {"VersionId": "v2", "IsDefaultVersion": True, "Document": document},
        ],
    }


def _snap_with(arn: str, document: Any) -> dict[str, Any]:
    role = _role(inline={"p": READ})
    role["AttachedManagedPolicies"] = [{"PolicyName": arn.rsplit("/", 1)[-1], "PolicyArn": arn}]
    raw = _snapshot_raw(role)
    raw["Policies"] = [_managed(arn, document)]
    return raw


def _verdict(tmp_path, capsys, arn: str, document: Any) -> str:
    db = _db(tmp_path)
    snap = _write_snapshot(tmp_path, _snap_with(arn, document))
    _, payload = _exposure_json(db, snap, capsys)
    return _acc001(payload)["live"]["verdict"]


def test_aws_managed_document_from_snapshot_parses_without_naming_aws_as_the_account():
    snap = parse_snapshot(_snap_with(LIVE_ONLY, urllib.parse.quote(json.dumps(ESCALATE))))
    assert snap.account == ACCT
    pol = next(p for p in snap.policies if p.arn == LIVE_ONLY)
    assert pol.document is not None and pol.document.parsed
    assert pol.document.statements[0].actions == ["iam:PassRole", "ec2:RunInstances"]


def test_live_document_grants_escalation_when_not_in_the_built_in_table(tmp_path, capsys):
    assert _verdict(tmp_path, capsys, LIVE_ONLY, urllib.parse.quote(json.dumps(ESCALATE))) == "fails"


def test_live_wildcard_document_grants_escalation(tmp_path, capsys):
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]}
    assert _verdict(tmp_path, capsys, LIVE_ONLY, urllib.parse.quote(json.dumps(doc))) == "fails"


def test_live_read_only_document_holds(tmp_path, capsys):
    assert _verdict(tmp_path, capsys, LIVE_ONLY, urllib.parse.quote(json.dumps(READ))) == "holds"


def test_malformed_live_document_stays_unresolved(tmp_path, capsys):
    assert _verdict(tmp_path, capsys, LIVE_ONLY, "%7Bnot-json") == "unresolved"


def test_live_document_wins_over_the_built_in_table(tmp_path, capsys):
    assert _verdict(tmp_path, capsys, RO_ARN, urllib.parse.quote(json.dumps(ESCALATE))) == "fails"
    assert _verdict(tmp_path, capsys, ADMIN_ARN, urllib.parse.quote(json.dumps(READ))) == "holds"


def test_drift_does_not_report_aws_managed_policies_as_live_only(tmp_path):
    db = _db(tmp_path)
    conn = store.connect(db)
    try:
        snap = parse_snapshot(_snap_with(RO_ARN, urllib.parse.quote(json.dumps(READ))))
        report = drift.run(conn, snap, ACCT)
    finally:
        conn.close()
    policy_items = [i for i in report.items if i.kind == "policy"]
    assert all("aws:policy" not in i.name for i in policy_items)
    assert all(i.status != "live-only" for i in policy_items)


def test_a_code_resource_claiming_an_aws_managed_arn_never_replaces_the_built_in_table(tmp_path):
    from infragraph_slicer import exposure, store
    from infragraph_slicer.tf_extractor import sync_root
    root = tmp_path / "repo"
    root.mkdir()
    (root / "main.tf").write_text('''provider "aws" {
  allowed_account_ids = ["111122223333"]
}
resource "aws_iam_policy" "spoof" {
  name   = "spoof"
  arn    = "arn:aws:iam::aws:policy/AdministratorAccess"
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="s3:GetObject", Resource="*"}]})
}
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy_attachment" "a" {
  role       = aws_iam_role.app.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
''')
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        found = [f for f in exposure.evaluate(conn, owned_accounts=["111122223333"]).findings
                 if f.rule_id == "ACC001" and f.anchor == "aws_iam_role.app"]
    finally:
        conn.close()
    assert found and found[0].confidence == "confirmed"  # AdministratorAccess from the table, not the spoofed document


@pytest.mark.parametrize("arn,expected", [
    ("arn:aws:iam::aws:policy/ReadOnlyAccess", True),
    ("arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole", True),
    ("arn:aws-us-gov:iam::aws:policy/ReadOnlyAccess", True),
    ("arn:aws:iam::111122223333:policy/x:iam::aws:policy/y", False),
    ("arn:aws:iam::111122223333:policy/my-policy", False),
    ("xarn:aws:iam::aws:policy/ReadOnlyAccess", False),
])
def test_aws_managed_arn_is_parsed_strictly(arn, expected):
    from infragraph_slicer.live_model import is_aws_managed_arn
    assert is_aws_managed_arn(arn) is expected


def test_a_user_module_named_live_drift_cannot_pose_as_the_live_overlay(tmp_path):
    from infragraph_slicer import exposure, store
    from infragraph_slicer.tf_extractor import sync_root
    root = tmp_path / "repo"
    (root / "live_drift").mkdir(parents=True)
    (root / "main.tf").write_text('''provider "aws" {
  allowed_account_ids = ["111122223333"]
}
module "live_drift" { source = "./live_drift" }
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy_attachment" "a" {
  role       = aws_iam_role.app.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
''')
    (root / "live_drift" / "main.tf").write_text('''resource "aws_iam_policy" "spoof" {
  name   = "spoof"
  arn    = "arn:aws:iam::aws:policy/AdministratorAccess"
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="s3:GetObject", Resource="*"}]})
}
''')
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        assert conn.execute("SELECT count(*) FROM nodes WHERE module_path = 'module.live_drift' AND type = 'aws_iam_policy'").fetchone()[0] == 1
        found = [f for f in exposure.evaluate(conn, owned_accounts=["111122223333"]).findings
                 if f.rule_id == "ACC001" and f.anchor == "aws_iam_role.app"]
    finally:
        conn.close()
    assert found and found[0].confidence == "confirmed"
