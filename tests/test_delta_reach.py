"""PR reach growth in delta: what each identity can newly reach in head, through the delta entry point and the CLI."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from infragraph_slicer import store
from infragraph_slicer.cli import main
from infragraph_slicer.delta import compute_delta, delta, render_delta
from infragraph_slicer.tf_extractor import sync_root

ACCT = 'provider "aws" {\n  allowed_account_ids = ["111122223333"]\n}\n'
LAMBDA = '''
resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role = aws_iam_role.a.arn
}
'''
ROLE_A = '''
resource "aws_iam_role" "a" {
  name = "a"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="lambda.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
'''


def _pol(label: str, actions: str, resource: str = '"*"', role: str = "a") -> str:
    return f'''
resource "aws_iam_role_policy" "{label}" {{
  role = aws_iam_role.{role}.id
  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action={actions}, Resource={resource}}}]}})
}}
'''


def _db(tmp_path: Path, name: str, tf: str) -> Path:
    root = tmp_path / name
    root.mkdir()
    (root / "main.tf").write_text(tf)
    db = tmp_path / f"{name}.db"
    sync_root(root, db)
    return db


def _payload(base: Path, head: Path, full: bool = False) -> dict[str, Any]:
    b, h = store.connect(base), store.connect(head)
    try:
        return delta(b, h, full=full)
    finally:
        b.close()
        h.close()


BASE = ACCT + LAMBDA + ROLE_A + _pol("base", '["s3:GetObject"]', '"arn:aws:s3:::data/*"')

BASE_NO_WORKLOAD = ACCT + ROLE_A + _pol("base", '["s3:GetObject"]', '"arn:aws:s3:::data/*"')


def test_passrole_plus_create_function_is_widening(tmp_path):
    base = _db(tmp_path, "base", BASE)
    head = _db(tmp_path, "head", BASE + _pol("esc", '["iam:PassRole","lambda:CreateFunction"]'))
    p = _payload(base, head)
    esc = [i for i in p["reach_growth"] if i["tier"] == "escalation"]
    assert esc and esc[0]["identity"] == "aws_iam_role.a"
    assert p["widening"] is True


def test_log_bucket_read_is_listed_but_not_widening(tmp_path):
    base = _db(tmp_path, "base", BASE)
    head = _db(tmp_path, "head", BASE + _pol("logs", '["s3:GetObject"]', '"arn:aws:s3:::app-logs/*"'))
    p = _payload(base, head)
    assert any("app-logs" in i["what"] for i in p["reach_growth"])
    assert all(i["tier"] == "other" for i in p["reach_growth"])
    assert p["widening"] is False


def test_no_change_is_empty(tmp_path):
    base = _db(tmp_path, "base", BASE)
    head = _db(tmp_path, "head", BASE)
    p = _payload(base, head)
    assert p["reach_growth"] == [] and p["widening"] is False


ROLE_B_TRUST = '''
resource "aws_iam_role" "b" {{
  name = "b"
  assume_role_policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Principal={principal}, Action="sts:AssumeRole"}}]}})
}}
'''


def test_new_assume_edge_and_newly_reachable_identity(tmp_path):
    base = _db(tmp_path, "base", BASE + ROLE_B_TRUST.format(principal='{Service="ec2.amazonaws.com"}'))
    head = _db(tmp_path, "head", BASE + ROLE_B_TRUST.format(principal='{AWS="arn:aws:iam::111122223333:role/a"}'))
    p = _payload(base, head)
    kinds = {i["kind"] for i in p["reach_growth"]}
    assert {"can_assume", "identity"} <= kinds
    assert any(i["kind"] == "identity" and i["identity"] == "aws_lambda_function.fn" for i in p["reach_growth"])


def _tree(tmp_path: Path, name: str, root_tf: str, child_tf: str) -> Path:
    root = tmp_path / name
    (root / "bm").mkdir(parents=True)
    (root / "main.tf").write_text(root_tf)
    (root / "bm" / "main.tf").write_text(child_tf)
    db = tmp_path / f"{name}.db"
    sync_root(root, db)
    return db


def test_cross_account_assume_is_widening(tmp_path):
    # no workload and no escalation: only reach growth can set widening here
    prov = 'provider "aws" {\n  allowed_account_ids = ["999988887777"]\n}\n'
    mod = 'module "bm" {\n  source = "./bm"\n}\n'
    # a cross-account assume needs both halves: a's own policy allows it, and b's trust names a
    caller = _pol("assume", '["sts:AssumeRole"]', '"arn:aws:iam::999988887777:role/b"')
    base = _tree(tmp_path, "base", BASE_NO_WORKLOAD + caller + mod, prov + ROLE_B_TRUST.format(principal='{Service="ec2.amazonaws.com"}'))
    head = _tree(tmp_path, "head", BASE_NO_WORKLOAD + caller + mod, prov + ROLE_B_TRUST.format(principal='{AWS="arn:aws:iam::111122223333:role/a"}'))
    p = _payload(base, head)
    assert p["widening"] is True
    assert any(i["tier"] == "account" and i["kind"] == "can_assume" for i in p["reach_growth"])


def test_summary_limit_logs_omitted_and_full_keeps_all(tmp_path):
    many = "".join(_pol(f"p{i}", '["s3:GetObject"]', f'"arn:aws:s3:::b{i}/*"') for i in range(12))
    base = _db(tmp_path, "base", BASE)
    head = _db(tmp_path, "head", BASE + many)
    p = _payload(base, head)
    assert len(p["reach_growth"]) == 8 and p["omitted"]["reach_growth"] == 4
    assert len(_payload(base, head, full=True)["reach_growth"]) == 12


def test_markdown_and_cli(tmp_path, capsys):
    base = _db(tmp_path, "base", BASE)
    head = _db(tmp_path, "head", BASE + _pol("esc", '["iam:PassRole","lambda:CreateFunction"]'))
    b, h = store.connect(base), store.connect(head)
    try:
        md = render_delta(compute_delta(b, h), "markdown")
    finally:
        b.close()
        h.close()
    assert "## Reach growth" in md and "aws_iam_role.a" in md
    assert main(["delta", "--base-db", str(base), "--head-db", str(head), "--fail-on", "widening"]) == 1


def test_already_covered_access_is_not_growth(tmp_path):
    base = _db(tmp_path, "base", ACCT + LAMBDA + ROLE_A + _pol("wide", '["s3:*"]'))
    head = _db(tmp_path, "head", ACCT + LAMBDA + ROLE_A + _pol("wide", '["s3:*"]') + _pol("narrow", '["s3:GetObject"]', '"arn:aws:s3:::x/*"'))
    assert _payload(base, head)["reach_growth"] == []


def test_credential_hop_alone_sets_widening(tmp_path):
    # no workload, no escalation, no cross-account trust: no finding fires, so only reach growth can widen
    secret = 'resource "aws_ssm_parameter" "s" {\n  name = "/app/db"\n  type = "String"\n  value = "x"\n}\n'
    base = _db(tmp_path, "base", BASE_NO_WORKLOAD + secret)
    head = _db(tmp_path, "head", BASE_NO_WORKLOAD + secret + _pol("sec", '["ssm:GetParameter"]', '"arn:aws:ssm:us-east-1:111122223333:parameter/app/*"'))
    p = _payload(base, head)
    assert p["findings_new"] == []
    assert any(i["kind"] == "credential" for i in p["reach_growth"])
    assert p["widening"] is True


def test_entry_inside_a_wider_base_entry_is_not_growth_but_a_spelling_match_is_not_proof(tmp_path):
    base = _db(tmp_path, "base", ACCT + LAMBDA + ROLE_A + _pol("base", '["s3:*"]', '"arn:aws:s3:::data/*"') + _pol("w", '["s3:GetObject"]', '"arn:aws:s3:::*/x"'))
    head = _db(tmp_path, "head", ACCT + LAMBDA + ROLE_A + _pol("base", '["s3:*"]', '"arn:aws:s3:::data/*"') + _pol("w", '["s3:GetObject"]', '"arn:aws:s3:::*/x"')
               + _pol("n", '["s3:GetObject"]', '"arn:aws:s3:::data/deep/*"') + _pol("c", '["s3:GetObject"]', '"arn:aws:s3:::Data/*"')
               + _pol("u", '["s3:GetObject"]', '"arn:aws:s3:::d*/x"'))
    got = {i["resource"]: i for i in _payload(base, head)["reach_growth"] if i["kind"] == "resource"}
    assert "arn:aws:s3:::data/deep/*" not in got  # proven inside `data/*`
    assert got["arn:aws:s3:::Data/*"]["possible"] is False  # case differs: proven not covered
    assert got["arn:aws:s3:::d*/x"]["possible"] is True  # may or may not be inside `*/x`: not decided by spelling
