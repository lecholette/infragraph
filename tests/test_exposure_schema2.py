"""A2/A3: exposure JSON schema 2 (rules table, interned gaps, no duplicated settle_cmd or rank_key) and answer-first jsonl."""
from __future__ import annotations

import json
from pathlib import Path

from infragraph_slicer import store
from infragraph_slicer.exposure import evaluate, render_exposure
from infragraph_slicer.tf_extractor import sync_root

UNRES_TRUST = "var.trust"
PUT = '''
resource "aws_iam_role_policy" "{l}_p" {{
  role = aws_iam_role.{l}.id
  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action=["iam:PutRolePolicy"], Resource="*"}}]}})
}}
'''


def _role(label: str, name: str, trust: str) -> str:
    return f'resource "aws_iam_role" "{label}" {{\n  name = "{name}"\n  assume_role_policy = {trust}\n}}\n'


def _sync(tmp_path: Path, tf: str) -> Path:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "main.tf").write_text(tf)
    db = tmp_path / "g.db"
    sync_root(root, db)
    return db

SEV = {"high": 0, "medium": 1, "low": 2}
CONF = {"confirmed": 0, "possible": 1}


def _result(tmp_path: Path):
    tf = 'variable "trust" {}\n' + _role("b", "svc-b", UNRES_TRUST) + PUT.format(l="b")
    conn = store.connect(_sync(tmp_path, tf))
    try:
        return evaluate(conn)
    finally:
        conn.close()


def _doc(tmp_path: Path):
    res = _result(tmp_path)
    return res, json.loads(render_exposure(res, "json"))


def test_schema_version_and_rules_table(tmp_path: Path) -> None:
    res, doc = _doc(tmp_path)
    assert doc["schema_version"] == 2
    assert len(doc["findings"]) == len(res.findings)
    for f, orig in zip(doc["findings"], res.findings):
        rule = doc["rules"][f["rule_id"]]
        assert f.get("title", rule["title"]) == orig.title
        assert f.get("remediation", rule["remediation"]) == orig.remediation
        for key in ("confidence", "status", "id", "possible_reason", "anchor", "path"):
            assert key in f
        assert f["id"] == orig.finding_id()


def test_gaps_interned_and_reconstructable(tmp_path: Path) -> None:
    res, doc = _doc(tmp_path)
    assert doc["gaps"]
    n_inline = 0
    for f, orig in zip(doc["findings"], res.findings):
        if "access" not in f or "gaps" not in f["access"]:
            continue
        ids = f["access"]["gaps"]
        assert all(isinstance(i, str) and i in doc["gaps"] for i in ids)
        want = orig.to_dict()["access"]["gaps"]
        got = [doc["gaps"][i] for i in ids]
        assert len(got) == len(want)
        for g, w in zip(got, want):
            n_inline += 1
            assert g["question"] == w["question"] and g["why_unresolved"] == w["why_unresolved"]
            assert g["settle_cmds"] == w["settle_cmds"] and g["file"] == w["file"] and g["line"] == w["line"]
    assert n_inline >= len(doc["gaps"])  # shared across findings, stored once
    assert len({json.dumps(g, sort_keys=True) for g in doc["gaps"].values()}) == len(doc["gaps"])


def test_no_settle_cmd_duplicate_or_rank_key_in_json(tmp_path: Path) -> None:
    _, doc = _doc(tmp_path)
    text = json.dumps(doc)
    assert '"rank_key"' not in text
    for g in doc["gaps"].values():
        assert "settle_cmd" not in g and "rank_key" not in g
        assert "settle_cmds" in g


def test_unresolved_gap_without_command_keeps_empty_settle_cmds(tmp_path: Path) -> None:
    _, doc = _doc(tmp_path)
    assert any(g["settle_cmds"] for g in doc["gaps"].values())


def test_jsonl_answer_first(tmp_path: Path) -> None:
    res = _result(tmp_path)
    lines = [json.loads(l) for l in render_exposure(res, "jsonl").splitlines()]
    assert lines[0]["record"] == "summary" and lines[0]["schema_version"] == 2
    assert lines[0]["total"] == len(res.findings)
    assert sum(c["count"] for c in lines[0]["counts"]) == len(res.findings)
    kinds = [l["record"] for l in lines]
    first_f = kinds.index("finding")
    assert all(k == "rule" for k in kinds[1:kinds.index("gap") if "gap" in kinds else first_f])
    assert "gap" in kinds and kinds.index("gap") < first_f
    assert kinds.count("rule") == len(lines[0]["counts"] and {c["rule_id"] for c in lines[0]["counts"]})
    fs = [l for l in lines if l["record"] == "finding"]
    assert sorted(f["id"] for f in fs) == sorted(f.finding_id() for f in res.findings)
    keys = [(SEV[f["severity"]], CONF[f["confidence"]]) for f in fs]
    assert keys == sorted(keys)
    gap_ids = {l["id"] for l in lines if l["record"] == "gap"}
    assert all(i in gap_ids for f in fs for i in f.get("access", {}).get("gaps", []))


def _synthetic():
    from infragraph_slicer.exposure import ExposureResult, Finding, Hop

    gap = {"resource": "r", "question": "trust_unresolved", "why_unresolved": "w", "evidence_needed": "e",
           "settle_cmd": ["aws", "iam", "get-role", "--role-name", "r"],
           "settle_cmds": [["aws", "iam", "get-role", "--role-name", "r"]], "file": "a.tf", "line": 1, "on_path": True,
           "rank_key": "0|x"}
    other = {**gap, "resource": "q", "rank_key": "1|y"}

    def f(rule, sev, conf, anchor, gaps, title="T"):
        return Finding(rule, sev, title, anchor, [Hop(anchor, "a.tf", 1, "why")], "fix", confidence=conf,
                       possible_reason="var.x has no value (no default; no caller or input passes it)" if conf == "possible" else "",
                       access={"rank_key": "0|z", "gaps": gaps, "target": "t"})
    return ExposureResult(findings=[
        f("ACC002", "low", "confirmed", "a", [gap, other]),
        f("ACC002", "high", "possible", "b", [gap]),
        f("ACC002", "high", "confirmed", "c", [dict(gap), other], title="Different"),
        f("ACC001", "medium", "confirmed", "d", []),
    ])


def test_synthetic_dedupe_rank_key_and_order() -> None:
    res = _synthetic()
    doc = json.loads(render_exposure(res, "json"))
    assert list(doc["gaps"]) == ["G1", "G2"]  # shared gaps stored once
    assert [f["access"]["gaps"] for f in doc["findings"]] == [["G1", "G2"], ["G1"], ["G1", "G2"], []]
    assert "rank_key" not in json.dumps(doc) and all("settle_cmd" not in g for g in doc["gaps"].values())
    assert doc["findings"][2]["title"] == "Different" and "title" not in doc["findings"][0]
    lines = [json.loads(l) for l in render_exposure(res, "jsonl").splitlines()]
    order = [(l["severity"], l["confidence"]) for l in lines if l["record"] == "finding"]
    assert order == [("high", "confirmed"), ("high", "possible"), ("medium", "confirmed"), ("low", "confirmed")]
