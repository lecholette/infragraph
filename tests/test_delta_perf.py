"""Scale: the PR delta over thousands of roles that all reach each other through one hub must not search per identity."""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from infragraph_slicer import store
from infragraph_slicer.delta import delta
from infragraph_slicer.tf_extractor import sync_root

MOD = '''variable "n" {}
resource "aws_iam_role" "app" {
  name = "app-${var.n}"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::123456789012:root"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "p" {
  role = aws_iam_role.app.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action=ACTIONS, Resource="*"}]})
}
'''


def _snapshot(root: Path, n: int, actions: str) -> Path:
    (root / "m").mkdir(parents=True)
    (root / "m" / "main.tf").write_text(MOD.replace("ACTIONS", actions))
    (root / "main.tf").write_text('provider "aws" {\n  allowed_account_ids = ["123456789012"]\n}\n' + "".join(
        f'module "s{i}" {{\n  source = "./m"\n  n = "{i}"\n}}\n' for i in range(n)))
    db = root.parent / f"{root.name}.db"
    sync_root(root, db)
    return db


@pytest.mark.perf
def test_delta_over_2400_roles_reaching_each_other_stays_fast(tmp_path):
    n = 2400
    base = store.connect(_snapshot(tmp_path / "base", n, '["sts:AssumeRole","s3:GetObject"]'))
    head = store.connect(_snapshot(tmp_path / "head", n, '["sts:AssumeRole","s3:GetObject","iam:PassRole","lambda:CreateFunction"]'))
    try:
        t = time.perf_counter()
        full = delta(base, head, full=True)
        elapsed = time.perf_counter() - t
    finally:
        base.close()
        head.close()
    assert elapsed < 20, f"delta took {elapsed:.1f}s"
    growth = full["reach_growth"]
    # every role newly holds PassRole + CreateFunction on "*": one escalation and two new resource entries each, and
    # nothing it could already reach (the other roles, s3:GetObject, sts:AssumeRole) is listed again
    assert full["widening"] is True
    assert {i["kind"] for i in growth} == {"escalation", "resource"}
    assert len({i["identity"] for i in growth}) == n
    assert len([i for i in growth if i["kind"] == "resource"]) == 2 * n
    assert {i["what"] for i in growth if i["kind"] == "resource"} == {"iam:PassRole on *", "lambda:CreateFunction on *"}
