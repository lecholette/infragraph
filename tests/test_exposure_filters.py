"""A4/A5: exposure --confidence/--rule/--anchor/--limit with stated omissions; markdown Gaps section and mitigated reasons."""
from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest

from infragraph_slicer import store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import evaluate, render_exposure
from infragraph_slicer.tf_extractor import sync_root

PUT = '''
resource "aws_iam_role_policy" "{l}_p" {{
  role = aws_iam_role.{l}.id
  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action=["iam:PutRolePolicy"], Resource="*"}}]}})
}}
'''


def _role(label: str, trust: str) -> str:
    return f'resource "aws_iam_role" "{label}" {{\n  name = "svc-{label}"\n  assume_role_policy = {trust}\n}}\n'


@pytest.fixture()
def db(tmp_path: Path) -> Path:
    tf = 'variable "a" {}\n'
    for label in ("b", "c"):
        tf += f'resource "aws_iam_role" "{label}" {{\n  name = "x{label}"\n  assume_role_policy = "{{}}"\n}}\n'
        tf += (f'resource "aws_iam_role_policy" "{label}_p" {{\n  role = aws_iam_role.{label}.id\n'
               '  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action=var.a, Resource="*"}]})\n}\n')
    root = tmp_path / "tree"
    root.mkdir()
    (root / "main.tf").write_text(tf)
    path = tmp_path / "g.db"
    sync_root(root, path)
    return path


def _run(capsys, db: Path, *extra: str) -> tuple[int, str]:
    code = main(["exposure", "--db", str(db), "--quiet", *extra])
    return code, capsys.readouterr().out


def _all(db: Path):
    conn = store.connect(db)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def test_baseline_has_possible_and_multiple_anchors(db: Path) -> None:
    res = _all(db)
    assert any(f.confidence == "possible" for f in res.findings)
    assert len({f.anchor for f in res.findings}) >= 2


def test_confidence_filter_states_omitted_possible_and_command(capsys, db: Path) -> None:
    res = _all(db)
    n_poss = sum(f.confidence == "possible" for f in res.findings)
    code, out = _run(capsys, db, "--format", "json", "--confidence", "confirmed")
    doc = json.loads(out)
    assert all(f["confidence"] == "confirmed" for f in doc["findings"])
    cov = doc["coverage"]
    assert sum(cov["omitted"].values()) == len(res.findings) - len(doc["findings"])
    assert cov["omitted_possible"] == n_poss
    cmd = shlex.split(cov["omitted_cmd"])
    assert cmd[:2] == ["infragraph-slicer", "exposure"] and "--confidence" not in cmd and str(db) in cmd
    assert code == 0


def test_filters_never_change_fail_on_exit_code(capsys, db: Path) -> None:
    unfiltered, _ = _run(capsys, db, "--format", "json", "--fail-on", "low")
    filtered, _ = _run(capsys, db, "--format", "json", "--fail-on", "low", "--rule", "EXP001")
    assert unfiltered == 1 and filtered == 1


def test_rule_anchor_limit_and_markdown_omission_line(capsys, db: Path) -> None:
    res = _all(db)
    anchor = res.findings[0].anchor
    _, out = _run(capsys, db, "--format", "json", "--anchor", anchor)
    doc = json.loads(out)
    assert {f["anchor"] for f in doc["findings"]} == {anchor}
    assert doc["coverage"]["omitted"]
    _, out = _run(capsys, db, "--format", "json", "--limit", "1")
    doc = json.loads(out)
    assert len(doc["findings"]) == 1 and sum(doc["coverage"]["omitted"].values()) == len(res.findings) - 1
    _, md = _run(capsys, db, "--limit", "1")
    assert "omitted by filters" in md and "To see the rest: `infragraph-slicer exposure" in md
    _, out = _run(capsys, db, "--format", "json", "--rule", res.findings[0].rule_id.lower())
    assert all(f["rule_id"] == res.findings[0].rule_id for f in json.loads(out)["findings"])


def test_no_filter_means_no_omitted_block(capsys, db: Path) -> None:
    _, out = _run(capsys, db, "--format", "json")
    cov = json.loads(out)["coverage"]
    assert "omitted" not in cov and "omitted_cmd" not in cov
    _, md = _run(capsys, db)
    assert "omitted by filters" not in md


def test_limit_must_be_positive(capsys, db: Path) -> None:
    with pytest.raises(SystemExit):
        main(["exposure", "--db", str(db), "--limit", "0"])


def test_jsonl_and_sarif_carry_the_omission(capsys, db: Path) -> None:
    _, out = _run(capsys, db, "--format", "jsonl", "--limit", "1")
    first = json.loads(out.splitlines()[0])
    assert first["omitted"] and first["omitted_cmd"].startswith("infragraph-slicer exposure")
    _, out = _run(capsys, db, "--format", "sarif", "--limit", "1")
    props = json.loads(out)["runs"][0]["properties"]
    assert props["omitted"] and props["omitted_cmd"]


def test_markdown_gaps_section_dedupes_with_settle_commands(db: Path) -> None:
    res = _all(db)
    md = render_exposure(res, "markdown")
    assert "## Gaps" in md
    _, gaps, _ = res.interned()
    for gid, gap in gaps.items():
        assert f"- {gid}:" in md
        cmds = gap.get("settle_cmds") or []
        if cmds:
            assert " ".join(cmds[0]) in md
    assert md.count("## Gaps") == 1
    assert md.index("## Confirmed") < md.index("## Gaps") if "## Confirmed" in md else True


def test_a_filter_that_hides_everything_does_not_read_as_clean(capsys, db: Path) -> None:
    _, md = _run(capsys, db, "--rule", "EXP001")
    assert "No findings." not in md
    assert "No findings shown" in md and "omitted by filters" in md
    _, unfiltered = _run(capsys, db)
    assert "No findings" not in unfiltered


def test_an_unknown_rule_id_is_an_error(capsys, db: Path) -> None:
    with pytest.raises(SystemExit):
        main(["exposure", "--db", str(db), "--quiet", "--rule", "NOPE"])
    assert "NOPE" in capsys.readouterr().err


def test_query_accepts_quiet_like_sync_and_exposure(capsys, db: Path) -> None:
    assert main(["query", "--db", str(db), "--quiet", "--kind", "resource"]) == 0


def test_markdown_says_when_the_workload_itself_lacks_a_capability(capsys, tmp_path: Path) -> None:
    """tg_account: the dev role reaches prod-admin, which can rewrite trust policies; dev-app itself cannot."""
    from infragraph_slicer.replay import _tree_root  # pyright: ignore[reportPrivateUsage]
    out = tmp_path / "g.db"
    sync_root(_tree_root(Path(__file__).parent / "incidents" / "tg_account"), out)
    capsys.readouterr()
    _, js = _run(capsys, out, "--format", "json", "--rule", "ACC002")
    lacking = [c["what"] for f in json.loads(js)["findings"] for c in (f.get("access") or {}).get("capabilities", []) if c["lacking"]]
    assert lacking
    _, md = _run(capsys, out, "--rule", "ACC002")
    marked = [ln for ln in md.splitlines() if "(the workload's own identity lacks this)" in ln]
    assert marked
    assert all(ln.split("] ", 1)[1].split(" (", 1)[0] in lacking for ln in marked)
