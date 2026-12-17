"""Fail-closed raw expressions: stored expression text survives only if nothing in it looks secret or tainted."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from infragraph_slicer import sensitivity
from infragraph_slicer.cli import main
from infragraph_slicer.tf_extractor import sync_root

TF = '''variable "pw" {
  default   = "x"
  sensitive = true
}
variable "cfg" { default = {} }
resource "aws_instance" "b" {
  user_data   = <<EOT
password = LIT_HEREDOC
EOT
  tags_a      = "${try(var.pw, "LIT_TRY")}"
  tags_b      = "${coalesce(var.pw, "LIT_COALESCE")}"
  tags_c      = "${format("LIT_FORMAT %s", var.pw)}"
  tags_d      = "${join("-LIT_JOIN-", [var.pw, "z"])}"
  tags_e      = "${jsonencode({ db = { password = "LIT_NESTED" } })}"
  tags_f      = "${templatefile("t.tpl", { who = "LIT_TPL", pw = var.pw })}"
  tags_g      = "${lookup(var.cfg, "k", var.pw)}-LIT_LOOKUP"
  tags_h      = "${merge(var.cfg, { api_key = "LIT_KEY", other = "LIT_OTHER" })}"
}
resource "aws_iam_role" "plain" {
  name = "r"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::123456789012:root" }, Action = "sts:AssumeRole",
      Condition = { StringEquals = { "sts:ExternalId" = "ext-LIT_PUBLIC" } } },
      { Effect = "Deny", NotPrincipal = { AWS = "arn:aws:iam::123456789012:user/x" }, Action = "sts:AssumeRole" }]
  })
}
'''


def _w(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _out(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> tuple[str, str]:
    root = tmp_path / "r"
    (root / ".git").mkdir(parents=True)
    _w(root / "main.tf", TF)
    db = tmp_path / "g.db"
    sync_root(root, db)
    con = sqlite3.connect(db)
    blob = "\n".join(str(v) for t in ("nodes", "edges", "diagnostics", "meta") for row in con.execute(f"select * from {t}") for v in row)
    capsys.readouterr()
    chunks: list[str] = []
    for addr in ("aws_instance.b", "aws_iam_role.plain"):
        for fmt in ("markdown", "json"):
            main(["show", "--db", str(db), addr, "--format", fmt, "--full-raw"])
            chunks.append(capsys.readouterr().out)
        for fmt in ("xml", "markdown", "json"):
            main(["slice", "--db", str(db), addr, "--format", fmt])
            chunks.append(capsys.readouterr().out)
    for fmt in ("json", "markdown"):
        main(["query", "--db", str(db), "--kind", "resource", "--format", fmt])
        chunks.append(capsys.readouterr().out)
    return blob, "\n".join(chunks)


def test_no_canary_reaches_the_db_or_any_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    blob, shown = _out(tmp_path, capsys)
    for text in (blob, shown):
        for lit in ("LIT_HEREDOC", "LIT_TRY", "LIT_COALESCE", "LIT_FORMAT", "LIT_JOIN", "LIT_NESTED", "LIT_TPL", "LIT_LOOKUP", "LIT_KEY", "LIT_OTHER"):
            assert lit not in text, lit


def test_policies_without_secret_words_still_show_raw_text(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    blob, shown = _out(tmp_path, capsys)
    assert "ext-LIT_PUBLIC" in blob and "NotPrincipal" in blob and "sts:ExternalId" in shown


def test_disabling_the_gate_leaks_a_canary(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sensitivity._Scrubber, "_redact_raw", lambda self, text: False)  # pyright: ignore[reportPrivateUsage]
    blob, shown = _out(tmp_path, capsys)
    assert any(lit in blob + shown for lit in ("LIT_TRY", "LIT_FORMAT", "LIT_JOIN", "LIT_COALESCE", "LIT_LOOKUP", "LIT_TPL"))
