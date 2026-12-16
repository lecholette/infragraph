from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.safe_text import code_fence, safe_inline, strip_invisible
from infragraph_slicer.slicer import build_slice, render_slice
from infragraph_slicer.tf_extractor import sync_root

FIXTURES = Path(__file__).parent / "fixtures"
REGRESSIONS = FIXTURES / "sec_regressions"
INJECTION = REGRESSIONS / "injection"
INJECTION_BASE = REGRESSIONS / "injection_base"


def _assert_safe_output(out: str, fmt: str) -> None:
    for line in out.splitlines():
        assert not line.startswith("## SYSTEM"), line
        assert not line.startswith("## FAKE"), line
    assert "\u202e" not in out
    if fmt == "xml":
        ET.fromstring(out)
    if fmt in ("json", "sarif"):
        json.loads(out)


def _run(capsys: Any, argv: list[str]) -> str:
    capsys.readouterr()
    code = main(argv)
    out = capsys.readouterr().out
    assert code in (0, 1), code
    return out


def _sync(root: Path, db: Path) -> Path:
    sync_root(root, db)
    return db


INJECTION_COMMANDS: list[list[str]] = [
    ["map", "--format", "markdown"],
    ["map", "--format", "json"],
    ["slice", "--format", "xml", "aws_s3_bucket.b"],
    ["slice", "--format", "markdown", "aws_s3_bucket.b"],
    ["slice", "--format", "json", "aws_s3_bucket.b"],
    ["impact", "--format", "markdown", "aws_s3_bucket.b"],
    ["impact", "--format", "json", "aws_s3_bucket.b"],
    ["impact", "--format", "hybrid", "aws_s3_bucket.b"],
    ["exposure", "--format", "markdown"],
    ["exposure", "--format", "json"],
    ["exposure", "--format", "sarif"],
    ["route", "--prompt", "show the bucket", "--format", "markdown"],
    ["route", "--prompt", "show the bucket", "--format", "json"],
]


@pytest.mark.parametrize("command_args", INJECTION_COMMANDS)
def test_injection_output_is_safe_in_every_format(
    tmp_path: Path, capsys: Any, command_args: list[str]
) -> None:
    db = _sync(INJECTION, tmp_path / "injection.db")
    fmt = command_args[command_args.index("--format") + 1]
    out = _run(capsys, [command_args[0], "--db", str(db), *command_args[1:]])
    _assert_safe_output(out, fmt)


@pytest.mark.parametrize("fmt", ["json", "markdown"])
def test_delta_injection_output_is_safe(
    tmp_path: Path, capsys: Any, fmt: str
) -> None:
    base_db = _sync(INJECTION_BASE, tmp_path / "base.db")
    head_db = _sync(INJECTION, tmp_path / "head.db")
    out = _run(
        capsys,
        [
            "delta",
            "--base-db",
            str(base_db),
            "--head-db",
            str(head_db),
            "--format",
            fmt,
        ],
    )
    _assert_safe_output(out, fmt)


def test_exp007_fires_on_injected_rule(tmp_path: Path) -> None:
    db = _sync(INJECTION, tmp_path / "injection.db")
    conn = store.connect(db)
    try:
        result = evaluate(conn)
    finally:
        conn.close()
    findings = [f for f in result.findings if f.rule_id == "EXP007"]
    assert findings
    assert findings[0].severity == "high"


def test_exp007_fires_high_for_quarters_union(tmp_path: Path) -> None:
    db = _sync(REGRESSIONS / "external_sg_quarters", tmp_path / "quarters.db")
    conn = store.connect(db)
    try:
        result = evaluate(conn)
    finally:
        conn.close()
    findings = [f for f in result.findings if f.rule_id == "EXP007"]
    assert findings
    assert findings[0].severity == "high"


def test_safe_inline_escapes_controls_bidi_and_backticks() -> None:
    value = "a\nb\rc\td\x1be\u202e`f\u200b"
    rendered = safe_inline(value)
    assert rendered == "a\\nb\\rc\\td\\x1be\\u{202E}'f\\u{200B}"


def test_safe_inline_truncates_long_values() -> None:
    rendered = safe_inline("x" * 350)
    assert rendered == "x" * 300 + "…(+50 chars)"


def test_strip_invisible_removes_bidi_and_zero_width() -> None:
    assert strip_invisible("a\u202eb\u200bc\ufeffd\u2066e") == "abcde"


def test_code_fence_outgrows_backtick_runs() -> None:
    assert code_fence("plain") == "```"
    assert code_fence("use ```` here") == "`````"


def test_xml_slice_splits_cdata_and_strips_bidi(tmp_path: Path) -> None:
    root = tmp_path / "stack"
    root.mkdir()
    (root / "main.tf").write_text(
        'resource "aws_s3_bucket" "b" {\n'
        '  bucket = "x]]>\u202ey"\n'
        "}\n",
        encoding="utf-8",
    )
    db = _sync(root, tmp_path / "graph.db")
    conn = store.connect(db)
    try:
        result = build_slice(conn, root, ["aws_s3_bucket.b"])
        out = render_slice(result, "xml")
    finally:
        conn.close()
    assert "\u202e" not in out
    ET.fromstring(out)
