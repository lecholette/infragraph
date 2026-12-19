"""Item 7: identity rollup, compact markdown default, --expand, jsonl. Presentation only: JSON keeps every finding."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from infragraph_slicer import store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import (
    ExposureResult, Finding, Hop, evaluate, render_exposure, render_markdown,
)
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


def _db(tmp_path: Path) -> Path:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "main.tf").write_text(ADMIN_TF)
    db = tmp_path / "g.db"
    sync_root(root, db)
    return db


def _result(db: Path) -> ExposureResult:
    conn = store.connect(db)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def test_admin_role_renders_one_headline(tmp_path: Path) -> None:
    res = _result(_db(tmp_path))
    acc = [f for f in res.findings if f.rule_id == "ACC001"]
    assert len(acc) >= 10  # one finding per catalog entry in JSON
    md = render_exposure(res, "markdown")
    heads = [l for l in md.splitlines() if l.startswith("### ACC001")]
    assert len(heads) == 1
    assert "aws_iam_role.admin" in heads[0]
    old = render_markdown(res)
    assert len(md) < len(old)
    assert len(md) < 6000


def test_json_count_unchanged_by_view(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _db(tmp_path)
    res = _result(db)
    assert main(["exposure", "--db", str(db), "--format", "json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["findings"]) == len(res.findings)
    assert main(["exposure", "--db", str(db)]) == 0
    capsys.readouterr()
    assert main(["exposure", "--db", str(db), "--expand", "all"]) == 0
    expanded = capsys.readouterr().out
    # every finding id is reachable somewhere when expanded
    assert all(f.finding_id() in expanded for f in res.findings if f.rule_id == "ACC001")


def test_jsonl_round_trips_ids(tmp_path: Path) -> None:
    res = _result(_db(tmp_path))
    out = render_exposure(res, "jsonl")
    lines = [json.loads(l) for l in out.splitlines()]
    ids = [r["id"] for r in lines if r.get("record") == "finding"]
    assert sorted(ids) == sorted(f.finding_id() for f in res.findings)
    assert all(", " not in l.split('"record"')[0] for l in out.splitlines())  # compact separators
    assert render_exposure(res, "jsonl") == out  # deterministic


def test_possible_folds_under_confirmed_identity() -> None:
    def f(conf: str, esc: str, reason: str = "") -> Finding:
        return Finding(
            "ACC001", "high", "Identity can grant itself more access", "role.r",
            [Hop("role.r", "a.tf", 1, f"role role.r can escalate privileges: X ({esc})"),
             Hop("att", "a.tf", 5, "role.r policy allows * on * (via AdministratorAccess)")],
            "fix", confidence=conf, possible_reason=reason,
        )
    res = ExposureResult(findings=[f("confirmed", "ESC-A"), f("possible", "ESC-B", "no bindable target in code")],
                         unknown_values=[], policy_diagnostics=[])
    md = render_exposure(res, "markdown")
    assert len([l for l in md.splitlines() if l.startswith("### ACC001")]) == 1
    assert "ESC-B" in md and "no bindable target in code" in md  # folded, not dropped
    assert "## Possible" not in md  # folded under the identity, not listed twice


def test_possible_group_line_and_expand() -> None:
    def f(n: int) -> Finding:
        return Finding(
            "EXP002", "high", "Public thing", f"b{n}",
            [Hop(f"b{n}", "m.tf", 3, "public")], "fix",
            confidence="possible", possible_reason="var.x has no value (no default; no caller or input passes it)",
        )
    res = ExposureResult(findings=[f(i) for i in range(5)], unknown_values=[], policy_diagnostics=[])
    md = render_exposure(res, "markdown")
    possible = md.split("## Possible")[1]
    assert possible.count("\n- ") == 1 and "x5" in possible and "m.tf:3" in possible
    assert "`b3`" not in md
    full = render_exposure(res, "markdown", expand="possible")
    assert all(f"`b{i}`" in full for i in range(5))


def test_summary_counts_by_rule_confidence_status() -> None:
    fs = [Finding("EXP002", "high", "t", "a", [Hop("a", "m.tf", 1, "w")], "r"),
          Finding("EXP002", "high", "t", "b", [Hop("b", "m.tf", 1, "w")], "r", confidence="possible", possible_reason="var.x has no value (no default; no caller or input passes it)"),
          Finding("EXP002", "high", "t", "c", [Hop("c", "m.tf", 1, "w")], "r", status="mitigated",
                  mitigation=Hop("c", "m.tf", 2, "blocked"))]
    md = render_exposure(ExposureResult(findings=fs, unknown_values=[], policy_diagnostics=[]), "markdown")
    assert "3 finding" in md
    assert "EXP002" in md.split("## Confirmed")[0]
    assert "## Mitigated" in md and "blocked" in md


def test_possible_line_carries_gap_command_and_module_source() -> None:
    cmd = ["aws", "iam", "get-role", "--role-name", "r"]
    fs = [Finding("ACC001", "high", "t", "role.r", [Hop("role.r", "a.tf", 1, "role x can escalate privileges: L (ESC-A)"),
                                                   Hop("att", "a.tf", 5, "grant")], "r", confidence="possible",
                  possible_reason="no bindable target in code", module_src="git::https://example.test/m.git@v1.2.0",
                  access={"gaps": [{"settle_cmd": cmd}], "workloads": [], "workloads_omitted": 0})]
    md = render_exposure(ExposureResult(findings=fs, unknown_values=[], policy_diagnostics=[]), "markdown")
    line = md.split("## Possible")[1]
    assert "a.tf:5" in line and "m.git@v1.2.0" in line and "aws iam get-role --role-name r" in line


def test_module_src_is_set_from_the_module_call(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    (root / "m").mkdir(parents=True)
    (root / "m" / "main.tf").write_text(ADMIN_TF)
    (root / "main.tf").write_text('module "iam" {\n  source = "./m"\n}\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    res = _result(db)
    acc = [f for f in res.findings if f.rule_id == "ACC001"]
    assert acc and all(f.module_src == "./m" for f in acc)
