"""prepare-modules and coverage report progress on stderr only, and --quiet silences it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import scale_corpus as corpus

from infragraph_slicer.cli import main


def _prep(tmp_path: Path, *extra: str) -> list[str]:
    info = corpus.build(tmp_path / "c", stacks=30)
    return [
        "prepare-modules", "--live", str(info["live"]), "--out", str(tmp_path / "out"),
        "--repo", f"git@github.com:acme/infra-modules.git={info['modules']}", *extra,
    ]


def test_prepare_modules_progress_is_stderr_only(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(_prep(tmp_path)) == 0
    captured = capsys.readouterr()
    for phase in ("discover", "resolve", "materialize"):
        assert phase in captured.err
    assert "[" not in captured.out.split("discovery:")[0]  # stdout holds only the report text
    assert "materialize" not in captured.out


def test_prepare_modules_quiet(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(_prep(tmp_path, "--quiet")) == 0
    assert capsys.readouterr().err == ""


def test_coverage_progress_is_stderr_only_and_quiet_silences_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    info = corpus.build(tmp_path / "c", stacks=20)
    db = tmp_path / "g.db"
    assert main(["sync", str(info["live"]), "--db", str(db), "--quiet"]) == 0
    capsys.readouterr()
    assert main(["coverage", "--db", str(db), "--format", "json"]) == 0
    captured = capsys.readouterr()
    json.loads(captured.out)
    assert "coverage" in captured.err
    assert main(["coverage", "--db", str(db), "--format", "json", "--quiet"]) == 0
    captured = capsys.readouterr()
    json.loads(captured.out)
    assert captured.err == ""
