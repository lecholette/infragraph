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


TF2 = '''variable "pw" {
  default   = "x"
  sensitive = true
}
resource "aws_instance" "b" {
  tags_a = "${jsonencode({ pass = "LIT_PASS" })}"
  tags_b = jsonencode({ pwd = "LIT_PWD", creds = "LIT_CREDS" })
  tags_g = templatefile("x.tpl", { db_pass = "LIT_TPLPASS" })
  user_data = <<EOT
pass: LIT_HDPASS
EOT
  d = "%{ if var.pw != "" }LIT_DIRX%{ endif }"
}
resource "aws_iam_role_policy" "w" {
  name = "w"
  role = "r"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "*", Resource = "*" },
      { Effect = "Deny", Action = "secretsmanager:GetSecretValue", Resource = "arn:aws:secretsmanager:*:*:secret:*" },
    ]
  })
}
'''


def test_bare_keys_heredoc_and_directives_are_redacted_and_iam_policy_kept(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "r"
    (root / ".git").mkdir(parents=True)
    _w(root / "main.tf", TF2)
    db = tmp_path / "g.db"
    sync_root(root, db)
    con = sqlite3.connect(db)
    blob = "\n".join(str(v) for row in con.execute("select * from nodes") for v in row)
    capsys.readouterr()
    main(["show", "--db", str(db), "aws_instance.b", "--full-raw"])
    main(["slice", "--db", str(db), "aws_instance.b", "--format", "xml"])
    shown = capsys.readouterr().out
    for lit in ("LIT_PASS", "LIT_PWD", "LIT_CREDS", "LIT_TPLPASS", "LIT_HDPASS", "LIT_DIRX"):
        assert lit not in blob + shown, lit
    assert "secretsmanager:GetSecretValue" in blob and "Deny" in blob


def test_plain_text_is_never_parsed_for_reference_names_and_arn_masking_stays_inside_arns(tmp_path):
    from infragraph_slicer import sensitivity

    scrub = sensitivity._Scrubber.__new__(sensitivity._Scrubber)
    scrub._secret_expr = lambda text: False  # type: ignore[method-assign]
    # a plain heredoc that looks like a reference must not mask its own secret word
    assert scrub._redact_raw("aws_secret.password\nLIT_HD\n")
    # ARN masking only inside a complete quoted ARN token: a keyword after it is still caught
    assert scrub._redact_raw('${jsonencode({R = "arn:aws:secretsmanager:*:*:secret:x", P = "password=LIT"})}')
    # a whitespace-split pseudo-ARN does not mask the keyword
    assert scrub._redact_raw('${"arn:aws: password=LIT"}')
    # a real secretsmanager ARN and a reference name with "secret" in it stay verbatim
    assert not scrub._redact_raw('${jsonencode({R = "arn:aws:secretsmanager:us-east-1:1:secret:x", S = aws_secretsmanager_secret.i.arn})}')
