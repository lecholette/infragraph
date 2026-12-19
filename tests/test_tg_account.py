"""Terragrunt: the access graph learns an identity's account from the stack's provider (one source: coverage)."""
from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer.cli import main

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
