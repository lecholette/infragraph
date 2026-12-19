"""Terragrunt: the access graph learns an identity's account from the stack's provider (one source: coverage)."""
from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import evaluate, render_exposure
from infragraph_slicer.tf_extractor import sync_root

INCIDENT = Path(__file__).parent / "incidents" / "tg_account"


def _tree(tmp_path: Path, dev_accounts: str | None = None) -> Path:
    root = tmp_path / "tree"
    shutil.copytree(INCIDENT, root)
    (root / ".git").mkdir()
    if dev_accounts is not None:
        p = root / "live" / "dev" / "root.hcl"
        p.write_text(p.read_text().replace('["111111111111"]', dev_accounts))
    return root


def _exposure(tmp_path: Path, capsys: pytest.CaptureFixture[str], root: Path, *extra: str) -> tuple[list[dict[str, Any]], str]:
    db = tmp_path / "g.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    capsys.readouterr()
    assert main(["exposure", "--db", str(db), "--quiet", "--format", "json", *extra]) in (0, 1)
    data = json.loads(capsys.readouterr().out)
    acc2 = [f for f in data["findings"] if f["rule_id"] == "ACC002"]
    for f in acc2:  # schema 2 interns gaps: resolve the ids back to gap objects
        f["access"]["gaps"] = [data["gaps"][i] for i in f["access"]["gaps"]]
    assert main(["exposure", "--db", str(db), "--quiet", *extra]) in (0, 1)
    return acc2, capsys.readouterr().out


def test_stack_account_confirms_cross_account(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    acc2, _ = _exposure(tmp_path, capsys, _tree(tmp_path))
    assert len(acc2) == 1
    f = acc2[0]
    assert f["access"]["target_account"] == "222222222222"
    assert f["confidence"] == "confirmed"
    whats = [c["what"] for c in f["access"]["capabilities"]]
    assert "assumes into account 222222222222" in whats
    assert not any("account of" in w and "unknown" in w for w in whats)


def test_prod_list_tags_with_stack_account_and_hides_only_in_markdown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _tree(tmp_path)
    acc2, out = _exposure(tmp_path, capsys, root, "--prod", "999999999999")
    assert len(acc2) == 1 and acc2[0]["scope"] == "nonprod"  # JSON keeps it, tagged
    assert "finding(s) tagged nonprod hidden by --prod" in out
    acc2, out = _exposure(tmp_path, capsys, root, "--prod", "222222222222")
    assert len(acc2) == 1 and acc2[0]["access"]["target_account"] == "222222222222" and acc2[0]["scope"] == "prod"
    assert "hidden by --prod" not in out


def test_conflicting_stack_account_stays_unknown_with_gap(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _tree(tmp_path, '["111111111111", "123456789012"]')
    acc2, _ = _exposure(tmp_path, capsys, root)
    assert len(acc2) == 1
    f = acc2[0]
    assert f["confidence"] == "possible"
    assert any("may assume into another account" in c["what"] for c in f["access"]["capabilities"])
    # the target (prod admin) is still known; the caller's account is the unknown
    gaps = f["access"]["gaps"]
    assert any("account" in g["why_unresolved"] and "stack" in g["why_unresolved"] for g in gaps), gaps


def test_conflicting_account_does_not_pass_prod_filter_as_safe(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _tree(tmp_path, '["111111111111", "123456789012"]')
    acc2, _ = _exposure(tmp_path, capsys, root, "--prod", "222222222222")
    assert len(acc2) == 1


def _exp003_hops(tmp_path: Path, capsys: pytest.CaptureFixture[str], root: Path, *extra: str) -> list[str]:
    db = tmp_path / "g2.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    capsys.readouterr()
    main(["exposure", "--db", str(db), "--quiet", "--format", "json", *extra])
    data = json.loads(capsys.readouterr().out)
    return [h["why"] for f in data["findings"] if f["rule_id"] == "EXP003" for h in f["path"]]


def test_exp003_same_stack_account_is_not_foreign(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _tree(tmp_path)
    p = root / "live" / "prod" / "admin" / "terragrunt.hcl"
    p.write_text(p.read_text().replace("111111111111", "222222222222"))
    whys = _exp003_hops(tmp_path, capsys, root)
    assert not any("foreign account" in w for w in whys), whys


def test_exp003_unknown_ownership_not_called_foreign(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _tree(tmp_path)
    p = root / "live" / "prod" / "root.hcl"
    p.write_text(p.read_text().replace('  allowed_account_ids = ["222222222222"]\n', ""))
    whys = _exp003_hops(tmp_path, capsys, root)
    assert any("account ownership not established" in w for w in whys), whys
    assert not any("trusts a foreign account" in w for w in whys), whys


def test_exp003_known_other_account_is_foreign(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    whys = _exp003_hops(tmp_path, capsys, _tree(tmp_path))
    assert any("trusts a foreign account" in w for w in whys), whys


def test_conflicting_stack_account_not_filled_from_account_id(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _tree(tmp_path, '["111111111111", "123456789012"]')
    acc2, _ = _exposure(tmp_path, capsys, root, "--account-id", "111111111111")
    assert len(acc2) == 1 and acc2[0]["confidence"] == "possible"


ALIAS_INCIDENT = Path(__file__).parent / "incidents" / "tg_account_alias"
PATH_INCIDENT = Path(__file__).parent / "incidents" / "tg_path_account"


def _accounts_section(markdown: str) -> str:
    assert "## Accounts" in markdown
    return markdown.split("## Accounts", 1)[1].split("\n## ", 1)[0]


def test_alias_path_accounts_row_has_provider_evidence_and_alias(tmp_path: Path) -> None:
    db = tmp_path / "g.db"
    sync_root(ALIAS_INCIDENT, db)
    conn = store.connect(db)
    try:
        result = evaluate(conn)
    finally:
        conn.close()
    markdown = render_exposure(result, "markdown")
    accounts = _accounts_section(markdown)
    assert "| 111122223333 (payments) | 1 | provider allowed_account_ids |" in accounts
    acc = [f for f in result.findings if f.rule_id == "ACC001"]
    assert acc
    assert all(f.account == "111122223333" and f.account_evidence == "provider allowed_account_ids" for f in acc)
    doc = json.loads(render_exposure(result, "json"))
    for finding in doc["findings"]:
        if finding["rule_id"] == "ACC001":
            assert finding["account"] == "111122223333"
            assert finding["account_evidence"] == "provider allowed_account_ids"
    assert "[account: 111122223333 (provider allowed_account_ids)]" in markdown


def test_numeric_path_only_stack_is_a_path_convention_row(tmp_path: Path) -> None:
    db = tmp_path / "g.db"
    sync_root(PATH_INCIDENT, db)
    conn = store.connect(db)
    try:
        result = evaluate(conn)
    finally:
        conn.close()
    markdown = render_exposure(result, "markdown")
    accounts = _accounts_section(markdown)
    assert "| 111111111111 | 1 | path convention |" in accounts
    assert "[account: 111111111111 (path convention)]" in markdown
    doc = json.loads(render_exposure(result, "json"))
    assert any(f.get("account") == "111111111111" and f.get("account_evidence") == "path convention" for f in doc["findings"])


def test_undecided_stack_is_one_undecided_row(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    (root / "live" / "dev" / "app").mkdir(parents=True)
    (root / "modules" / "app").mkdir(parents=True)
    (root / "live" / "dev" / "app" / "terragrunt.hcl").write_text(
        'terraform { source = "../../../modules//app" }\n'
        'generate "provider" {\n'
        '  path = "provider.tf"\n'
        '  if_exists = "overwrite"\n'
        '  contents = <<EOF\n'
        'provider "aws" { region = "us-east-1" }\n'
        'EOF\n'
        '}\n'
        'inputs = {}\n'
    )
    (root / "modules" / "app" / "main.tf").write_text('resource "aws_s3_bucket" "b" { bucket = "b" }\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        result = evaluate(conn)
    finally:
        conn.close()
    accounts = _accounts_section(render_exposure(result, "markdown"))
    assert "| undecided | 1 |" in accounts
