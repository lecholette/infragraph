"""Questions view: group possible findings by the question they ask, never changing the findings themselves."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from infragraph_slicer import settle, store, unresolved
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import ExposureResult, Finding, Hop, evaluate, render_exposure
from infragraph_slicer.exposure_view import question_rows, render_questions
from infragraph_slicer.tf_extractor import sync_root

ACCT = "111122223333"
ATT_REASON = "identity policy not proven: attached policy not resolved"
CODE_REASON = "function uuid(...) cannot be evaluated here"


def _att(anchor: str, resource: str = "app-role") -> Finding:
    f = Finding("ACC001", "high", "t", anchor, [Hop(anchor, "m.tf", 1, "w")], "r",
                confidence="possible", possible_reason=ATT_REASON)
    f.access = {"gaps": [{"question": "permission_unresolved", "resource": resource,
                          "settle_cmd": ["aws", "iam", "list-attached-role-policies", "--role-name", resource]}]}
    settle.complete(f)
    return f


def _code(anchor: str) -> Finding:
    f = Finding("EXP002", "high", "t", anchor, [Hop(anchor, "m.tf", 2, "w")], "r",
                confidence="possible", possible_reason=CODE_REASON)
    settle.complete(f)
    return f


def _table_rows(md: str) -> list[list[str]]:
    lines = [l for l in md.splitlines() if l.startswith("| ")][2:]
    return [[c.strip() for c in l.strip("|").split(" | ")] for l in lines]


def test_two_findings_sharing_an_attachments_question_collapse_to_one_row() -> None:
    a, b = _att("role.a"), _att("role.b")
    before = [(f.finding_id(), f.confidence, f.status) for f in (a, b)]
    res = ExposureResult(findings=[a, b], question_accounts={"role.a": ACCT, "role.b": ACCT})
    rows = question_rows(res)
    assert len(rows) == 1
    row = rows[0]
    assert row.qid == f"attachments:{ACCT}:policies attached to app-role"
    assert row.kind == "attachments"
    assert row.blocks == 2
    assert row.examples == tuple(sorted([a.finding_id(), b.finding_id()]))
    assert row.state == "answer with drift"
    assert "aws iam list-attached-role-policies --role-name app-role" in row.how_to_answer
    assert [(f.finding_id(), f.confidence, f.status) for f in (a, b)] == before
    md = render_exposure(res, "questions")
    table = _table_rows(md)
    assert len(table) == 1
    assert table[0][0] == row.qid and table[0][2] == "2" and table[0][5] == "answer with drift"


def test_question_without_a_named_step_uses_the_finding_anchor_and_unknown_account() -> None:
    f = Finding("ACC001", "high", "t", "role.x", [Hop("role.x", "m.tf", 1, "w")], "r",
                confidence="possible", possible_reason=ATT_REASON)
    rows = question_rows(ExposureResult(findings=[f]))
    assert rows[0].qid == "attachments:unknown:role.x"
    assert rows[0].state == "open"


def test_code_question_says_unanswerable_live() -> None:
    res = ExposureResult(findings=[_code("fn.a")])
    rows = question_rows(res)
    assert len(rows) == 1
    assert rows[0].kind == "code"
    assert rows[0].state == "unanswerable live (infragraph evaluation limit)"
    assert "unanswerable live (infragraph evaluation limit)" in render_questions(res)


def test_questions_are_ordered_by_blocks_then_qid() -> None:
    findings = [
        _code("fn.c"),
        _att("role.c", "role-c"),
        _att("role.c2", "role-c"),
        _att("role.b", "role-b"),
        _att("role.b2", "role-b"),
        _att("role.a", "role-a"),
        _att("role.a2", "role-a"),
        _att("role.a3", "role-a"),
    ]
    res = ExposureResult(findings=findings)
    rows = question_rows(res)
    assert [(r.blocks, r.qid) for r in rows] == sorted([(r.blocks, r.qid) for r in rows], key=lambda x: (-x[0], x[1]))
    assert rows[0].blocks == 3 and "role-a" in rows[0].qid
    table = _table_rows(render_questions(res))
    assert [r[2] for r in table] == ["3", "2", "2", "1"]


def test_live_verdicts_answer_a_question_live() -> None:
    a, b = _att("role.a"), _att("role.b")
    a.live = {"verdict": "fails"}
    b.live = {"verdict": "holds"}
    res = ExposureResult(findings=[a, b], question_accounts={"role.a": ACCT, "role.b": ACCT})
    assert question_rows(res)[0].state == "answered live"
    b.live = {"verdict": "unresolved"}
    assert question_rows(res)[0].state == "answer with drift"


def test_summary_line_counts_possible_findings_and_questions() -> None:
    findings = [_att("role.a"), _att("role.b"), _att("role.c"), _code("fn.a")]
    md = render_exposure(ExposureResult(findings=findings), "markdown")
    lines = [l for l in md.splitlines() if "possible findings ask" in l]
    assert lines == ["4 possible findings ask 2 distinct questions; top: attachments 3"]


def test_questions_view_is_deterministic_across_hash_seeds() -> None:
    script = (
        "from infragraph_slicer import settle\n"
        "from infragraph_slicer.exposure import ExposureResult, Finding, Hop, render_exposure\n"
        "def att(anchor, res):\n"
        "    f = Finding('ACC001', 'high', 't', anchor, [Hop(anchor, 'm.tf', 1, 'w')], 'r', confidence='possible',\n"
        "                possible_reason='identity policy not proven: attached policy not resolved')\n"
        "    f.access = {'gaps': [{'question': 'permission_unresolved', 'resource': res,\n"
        "                          'settle_cmd': ['aws', 'iam', 'list-attached-role-policies', '--role-name', res]}]}\n"
        "    settle.complete(f)\n"
        "    return f\n"
        "fs = [att('role.' + c, 'r-' + c) for c in 'cba' for _ in range(2)]\n"
        "fn = Finding('EXP002', 'high', 't', 'fn', [Hop('fn', 'm.tf', 2, 'w')], 'r', confidence='possible',\n"
        "             possible_reason='function uuid(...) cannot be evaluated here')\n"
        "settle.complete(fn)\n"
        "fs.append(fn)\n"
        "r = ExposureResult(findings=fs)\n"
        "print(render_exposure(r, 'questions'), end='')\n"
        "print(render_exposure(r, 'markdown'), end='')\n"
    )
    env = dict(os.environ)
    src = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONPATH"] = src + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    outs = []
    for seed in ("1", "987654"):
        env["PYTHONHASHSEED"] = seed
        proc = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True)
        outs.append(proc.stdout)
    assert outs[0] == outs[1]
    assert "possible findings ask" in outs[0]


ROLE_TF = '''
variable "act" {}
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = aws_iam_role.app.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action=[var.act], Resource="*"}]})
}
'''


def test_cli_questions_format(tmp_path: Path, capsys) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "main.tf").write_text(ROLE_TF)
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        assert [f for f in evaluate(conn).findings if f.confidence == "possible"]
    finally:
        conn.close()
    assert main(["exposure", "--db", str(db), "--format", "questions", "--quiet"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("# Questions")
    assert "| qid | kind | blocks | examples | how to answer | state |" in out


def test_cli_questions_carry_the_decided_stack_account(tmp_path: Path, capsys) -> None:
    # a Terragrunt stack whose provider decides the account: the qid must carry it, not "unknown"
    from test_exposure_live import ACCT as LIVE_ACCT, POSSIBLE_TF, _db
    db = _db(tmp_path, POSSIBLE_TF)
    assert main(["exposure", "--db", str(db), "--format", "questions", "--quiet"]) == 0
    out = capsys.readouterr().out
    assert f":{LIVE_ACCT}:" in out, out


def test_a_step_naming_no_identity_never_merges_different_identities() -> None:
    def mk(anchor: str) -> Finding:
        f = Finding("ACC001", "high", "t", anchor, [Hop(anchor, "m.tf", 1, "w")], "r",
                    confidence="possible", possible_reason="attached policy not resolved: x")
        f.settle = [settle.none("attached policies of the identity", "the name is not a literal", question=unresolved.ATTACHMENTS)]
        return f
    rows = question_rows(ExposureResult(findings=[mk("aws_iam_role.a"), mk("aws_iam_role.b")]))
    att = [r for r in rows if r.kind == unresolved.ATTACHMENTS]
    assert len(att) == 2 and all(r.blocks == 1 for r in att)
