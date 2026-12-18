"""Item 8: scope tag prod|nonprod|unknown with evidence. --prod/--nonprod filter markdown only; JSON keeps all."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from infragraph_slicer.cli import main
from infragraph_slicer.scope import infer_scope
from infragraph_slicer.tf_extractor import sync_root

ADMIN_TF = '''
resource "aws_iam_role" "admin" {
  name = "admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_role_policy_attachment" "a" {
  role = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
'''

DIRS = {
    "prod": "aws/prod/111122223333/us-east-1/iam",
    "nonprod": "aws/dev/222222222222/us-east-1/iam",
    "unknown": "stacks/misc/iam",
}


def _db(tmp_path: Path) -> Path:
    root = tmp_path / "tree"
    (root / ".git").mkdir(parents=True)
    for d in DIRS.values():
        (root / d).mkdir(parents=True)
        (root / d / "main.tf").write_text(ADMIN_TF)
        (root / d / "terragrunt.hcl").write_text("")
    db = tmp_path / "g.db"
    sync_root(root, db)
    return db


def _json(db: Path, capsys: pytest.CaptureFixture[str], *extra: str) -> dict:
    main(["exposure", "--db", str(db), "--quiet", "--format", "json", *extra])
    return json.loads(capsys.readouterr().out)


def _md(db: Path, capsys: pytest.CaptureFixture[str], *extra: str) -> str:
    main(["exposure", "--db", str(db), "--quiet", *extra])
    return capsys.readouterr().out


def test_infer_scope_needs_a_segment_next_to_an_account() -> None:
    assert infer_scope("aws/prod/111122223333/us-east-1/x.tf", 3, None, set())[0] == "prod"
    assert infer_scope("aws/111122223333/production/x.tf", 3, None, set())[0] == "prod"
    assert infer_scope("aws/dev/222222222222/x.tf", 3, None, set())[0] == "nonprod"
    # a bare "prod" or "test" directory with no account beside it proves nothing
    assert infer_scope("modules/prod/x.tf", 1, None, set())[0] == "unknown"
    assert infer_scope("modules/test/x.tf", 1, None, set())[0] == "unknown"
    # conflicting evidence stays unknown
    assert infer_scope("prod/111122223333/dev/x.tf", 1, None, set())[0] == "unknown"


def test_infer_scope_evidence_names_the_path_and_line() -> None:
    scope, why = infer_scope("aws/prod/111122223333/x.tf", 7, None, set())
    assert scope == "prod" and "aws/prod/111122223333/x.tf:7" in why and "inferred from path" in why


def test_infer_scope_account_list_beats_path() -> None:
    assert infer_scope("aws/dev/222222222222/x.tf", 1, "222222222222", {"222222222222"})[0] == "prod"
    s, why = infer_scope("aws/prod/111122223333/x.tf", 1, "111122223333", {"222222222222"})
    assert s == "nonprod" and "--prod" in why
    # no account known and no path evidence: unknown, never nonprod
    assert infer_scope("stacks/x.tf", 1, None, {"222222222222"})[0] == "unknown"


def test_json_tags_every_finding_with_scope_and_evidence(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data = _json(_db(tmp_path), capsys)
    by_scope: dict[str, int] = {}
    for f in data["findings"]:
        assert f["scope"] in ("prod", "nonprod", "unknown") and f["scope_evidence"]
        by_scope[f["scope"]] = by_scope.get(f["scope"], 0) + 1
    assert set(by_scope) == {"prod", "nonprod", "unknown"}


def test_prod_flag_keeps_every_finding_in_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _db(tmp_path)
    everything = _json(db, capsys)["findings"]
    assert _json(db, capsys, "--prod")["findings"] == everything
    assert _json(db, capsys, "--nonprod")["findings"] == everything
    assert _json(db, capsys, "--prod", "111122223333")["findings"] == everything


def test_prod_markdown_hides_nonprod_but_keeps_unknown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _db(tmp_path)
    out = _md(db, capsys, "--prod")
    assert "aws/prod/111122223333" in out and "stacks/misc/iam" in out
    assert "aws/dev/222222222222" not in out
    assert "tagged nonprod hidden by --prod" in out and "--format json" in out


def test_nonprod_markdown_shows_only_nonprod(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = _md(_db(tmp_path), capsys, "--nonprod")
    assert "aws/dev/222222222222" in out
    assert "aws/prod/111122223333" not in out and "stacks/misc/iam" not in out
    assert "hidden by --nonprod" in out


def test_prod_and_nonprod_together_is_an_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _db(tmp_path)
    assert main(["exposure", "--db", str(db), "--quiet", "--prod", "--nonprod"]) == 2
    assert "--prod" in capsys.readouterr().err


# ---- review: unknown target account and shared-module paths ----

def test_infer_scope_unknown_target_account_with_a_prod_list_is_unknown_not_path() -> None:
    s, why = infer_scope("aws/dev/222222222222/x.tf", 1, None, {"999988887777"}, account_required=True)
    assert s == "unknown" and "target account" in why
    # without a prod list, or for a finding that has no account concept, the path still speaks
    assert infer_scope("aws/dev/222222222222/x.tf", 1, None, set(), account_required=True)[0] == "nonprod"
    assert infer_scope("aws/dev/222222222222/x.tf", 1, None, {"999988887777"})[0] == "nonprod"


def test_acc002_with_unresolved_target_account_stays_visible_under_prod(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "tree"
    d = root / "aws/dev/222222222222"
    (d / "bm").mkdir(parents=True)
    (root / ".git").mkdir()
    (d / "terragrunt.hcl").write_text("")
    (d / "main.tf").write_text(
        'resource "aws_iam_role" "a" {\n  name = "a"\n  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", '
        'Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})\n}\n'
        'resource "aws_iam_instance_profile" "ip" { role = aws_iam_role.a.name }\n'
        'resource "aws_instance" "web" { iam_instance_profile = aws_iam_instance_profile.ip.name }\n'
        'resource "aws_iam_role_policy" "ap" {\n  role = aws_iam_role.a.id\n  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", '
        'Action=["sts:AssumeRole"], Resource="arn:aws:iam::${var.tgt}:role/b"}]})\n}\nvariable "tgt" {}\nmodule "bm" { source = "./bm" }\n')
    (d / "bm" / "main.tf").write_text(
        'resource "aws_iam_role" "b" {\n  name = "b"\n  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", '
        'Principal={AWS="arn:aws:iam::222222222222:role/a"}, Action="sts:AssumeRole"}]})\n}\n'
        'resource "aws_iam_role_policy" "bp" {\n  role = aws_iam_role.b.id\n  policy = jsonencode({Version="2012-10-17", '
        'Statement=[{Effect="Allow", Action=["iam:PutRolePolicy","s3:*"], Resource="*"}]})\n}\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    acc = [f for f in _json(db, capsys, "--prod", "999988887777")["findings"] if f["rule_id"] == "ACC002"]
    assert acc and all(f["scope"] == "unknown" for f in acc)
    assert "ACC002" in _md(db, capsys, "--prod", "999988887777")


def test_shared_module_path_does_not_hide_the_prod_stack_that_uses_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "tree"
    mod = root / "aws/dev/222233334444/modules/kms"
    stack = root / "aws/prod/111122223333/east"
    mod.mkdir(parents=True)
    stack.mkdir(parents=True)
    (root / ".git").mkdir()
    (mod / "main.tf").write_text(
        'variable "a" {}\nresource "aws_kms_key" "k" {\n  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", '
        'Principal={AWS="arn:aws:iam::${var.a}:root"}, Action="kms:*", Resource="*"}]})\n}\n')
    (stack / "terragrunt.hcl").write_text('terraform { source = "../../../dev/222233334444/modules/kms" }\ninputs = {}\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    fs = _json(db, capsys)["findings"]
    assert {f["rule_id"] for f in fs} >= {"EXP002", "HRD008"}
    assert {f["scope"] for f in fs} == {"prod"}
    assert "EXP002" in _md(db, capsys, "--prod")
