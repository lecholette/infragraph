"""Step 7: named workloads on ACC001, cross-account first on ACC002, the real reason a finding is only possible."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from infragraph_slicer import store
from infragraph_slicer.exposure import ExposureResult, evaluate, render_markdown
from infragraph_slicer.tf_extractor import sync_root

TRUST = '{Service="ec2.amazonaws.com"}'


def _run(tmp_path: Path, files: dict[str, str]) -> ExposureResult:
    root = tmp_path / "tree"
    for name, body in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def _role(name: str, trust: str = TRUST) -> str:
    return (f'resource "aws_iam_role" "{name}" {{\n  name = "{name}"\n  assume_role_policy = jsonencode({{Version="2012-10-17", '
            f'Statement=[{{Effect="Allow", Principal={trust}, Action="sts:AssumeRole"}}]}})\n}}\n')


def _policy(role: str, actions: str, resource: str = '"*"', label: str = "") -> str:
    return (f'resource "aws_iam_role_policy" "{label or role}_p" {{\n  role = aws_iam_role.{role}.id\n'
            f'  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action={actions}, Resource={resource}}}]}})\n}}\n')


def _instance(label: str, role: str = "a") -> str:
    return (f'resource "aws_iam_instance_profile" "{label}_ip" {{\n  role = aws_iam_role.{role}.name\n}}\n'
            f'resource "aws_instance" "{label}" {{\n  iam_instance_profile = aws_iam_instance_profile.{label}_ip.name\n}}\n')


def _acc(r: ExposureResult, rule: str) -> list[Any]:
    return [f for f in r.findings if f.rule_id == rule]


def test_acc001_names_the_workload_running_as_the_escalating_role(tmp_path):
    r = _run(tmp_path, {"main.tf": _role("a") + _policy("a", '["iam:PutRolePolicy"]') + _instance("web")})
    [f] = [f for f in _acc(r, "ACC001") if f.anchor == "aws_iam_role.a"]
    d = f.to_dict()
    assert d["access"]["workloads"] == ["aws_instance.web"] and d["access"]["workloads_omitted"] == 0
    assert any("aws_instance.web" in h["why"] for h in d["path"])


def test_acc001_workload_list_is_bounded_and_counts_the_rest(tmp_path):
    insts = "".join(_instance(f"w{i:02d}") for i in range(12))
    r = _run(tmp_path, {"main.tf": _role("a") + _policy("a", '["iam:PutRolePolicy"]') + insts})
    [f] = [f for f in _acc(r, "ACC001") if f.anchor == "aws_iam_role.a"]
    acc = f.to_dict()["access"]
    assert len(acc["workloads"]) == 5 and acc["workloads_omitted"] == 7
    assert any("7 more" in h["why"] for h in f.to_dict()["path"])


def test_acc001_without_workloads_has_none(tmp_path):
    r = _run(tmp_path, {"main.tf": _role("a") + _policy("a", '["iam:PutRolePolicy"]')})
    [f] = [f for f in _acc(r, "ACC001") if f.anchor == "aws_iam_role.a"]
    assert not f.access or f.access.get("workloads", []) == []


def test_literal_wildcard_policy_reports_the_real_reason_not_unresolved(tmp_path):
    r = _run(tmp_path, {"main.tf": _role("a") + _policy("a", '["*"]')})
    fs = [f for f in _acc(r, "ACC001") if f.confidence == "possible"]
    assert fs and all(f.possible_reason.startswith(("no bindable target in code", "resource target not proven")) for f in fs)
    assert any(f.possible_reason.startswith("no bindable target in code") for f in fs)
    assert all("(statement in the block at main.tf:" in f.possible_reason for f in fs)
    md = render_markdown(r)
    assert "(possible: no bindable target in code" in md
    assert "policy value unresolved" not in md  # every input of this policy is a literal


def test_unresolved_policy_still_says_value_unresolved(tmp_path):
    tf = 'variable "p" {}\n' + _role("a") + 'resource "aws_iam_role_policy" "a_p" {\n  role = aws_iam_role.a.id\n  policy = var.p\n}\n'
    r = _run(tmp_path, {"main.tf": tf})
    fs = [f for f in _acc(r, "ACC001") if f.confidence == "possible"]
    assert fs and all(f.possible_reason.startswith("policy value unresolved: ") for f in fs)
    assert all("var.p has no value" in f.possible_reason for f in fs), {f.possible_reason for f in fs}


def test_acc002_cross_account_target_sorts_before_same_account_with_a_better_tier(tmp_path):
    root = ('provider "aws" {\n  allowed_account_ids = ["111122223333"]\n}\n' + _instance("web") + _role("a")
            + _policy("a", '["sts:AssumeRole"]', '["arn:aws:iam::999988887777:role/x","arn:aws:iam::111122223333:role/esc"]')
            + _role("esc", '{AWS="arn:aws:iam::111122223333:role/a"}') + _policy("esc", '["iam:PutRolePolicy"]')
            + 'module "xm" {\n  source = "./xm"\n}\n')
    child = ('provider "aws" {\n  allowed_account_ids = ["999988887777"]\n}\n'
             + 'resource "aws_iam_role" "x" {\n  name = "x"\n  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", '
             'Principal={AWS="arn:aws:iam::111122223333:role/a"}, Action="sts:AssumeRole"}]})\n}\n' + _policy("x", '["s3:GetObject"]'))
    r = _run(tmp_path, {"main.tf": root, "xm/main.tf": child})
    got = [f.to_dict()["access"] for f in _acc(r, "ACC002") if f.anchor == "aws_instance.web"]
    targets = [(a["target"], a["target_account"]) for a in got if a.get("target")]
    assert len(targets) >= 2
    assert targets[0][1] == "999988887777", targets  # cross-account first although `esc` has the escalation tier
    assert got[0].get("cross_account") is True
