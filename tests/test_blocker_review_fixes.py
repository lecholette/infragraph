"""Regression tests for the review of the release blockers: upstream secret taint, sensitive
outputs, parse errors that quote source, and unreadable tfvars. Each fails without its fix."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from infragraph_slicer.cli import main

CANARIES = (
    "SEKRET-root-default",
    "SEKRET-tfvars",
    "SEKRET-nested",
    "SEKRET-eachkey",
    "SEKRET-out-literal",
    "SEKRET-bare-after-error",
)


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def _db_bytes(db: Path) -> bytes:
    blob = b""
    for suffix in ("", "-journal", "-wal"):
        path = Path(str(db) + suffix)
        if path.exists():
            blob += path.read_bytes()
    return blob


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _assert_clean(capsys: pytest.CaptureFixture[str], db: Path, extra: list[tuple[str, ...]]) -> None:
    blob = _db_bytes(db)
    for canary in CANARIES:
        assert canary.encode() not in blob, f"{canary} persisted in SQLite"
    commands = [
        ("map", "--db", str(db)),
        ("map", "--db", str(db), "--format", "json"),
        ("query", "--db", str(db), "--format", "json"),
        ("exposure", "--db", str(db), "--format", "json"),
        *extra,
    ]
    for argv in commands:
        _code, out, err = _run(capsys, *argv)
        for canary in CANARIES:
            assert canary not in out + err, f"{canary} leaked by {argv[0]}"


def test_taint_reaches_root_variable_default_and_tfvars(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "r"
    _write(
        root,
        {
            "main.tf": 'variable "root_pw" {\n  default = "SEKRET-root-default"\n}\n'
            'variable "obj" {\n  default = { a = "SEKRET-nested" }\n}\n'
            'module "m" {\n  source = "./m"\n  password = var.root_pw\n  cfg = var.obj\n}\n',
            "terraform.tfvars": 'root_pw = "SEKRET-tfvars"\n',
            "m/main.tf": 'variable "password" {\n  sensitive = true\n}\nvariable "cfg" {\n  sensitive = true\n}\n'
            'resource "aws_ssm_parameter" "p" {\n  value = var.password\n}\n',
        },
    )
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _assert_clean(
        capsys,
        db,
        [("show", "--db", str(db), "var.root_pw"), ("slice", "--db", str(db), "module.m"), ("show", "--db", str(db), "var.obj")],
    )
    # a tfvars match on a tainted variable is never a definite answer
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--kind", "variable", "--format", "json")
    assert json.loads(out)["count"] >= 2


def test_taint_follows_chain_of_modules(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "r"
    _write(
        root,
        {
            "main.tf": 'variable "root_pw" {\n  default = "SEKRET-root-default"\n}\n'
            'module "a" {\n  source = "./a"\n  mid = var.root_pw\n}\n',
            "a/main.tf": 'variable "mid" {}\nmodule "b" {\n  source = "../b"\n  leaf = var.mid\n}\n',
            "b/main.tf": 'variable "leaf" {\n  sensitive = true\n}\n',
        },
    )
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _assert_clean(capsys, db, [("show", "--db", str(db), "var.root_pw")])


def test_for_each_key_feeding_sensitive_input_is_redacted(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "r"
    _write(
        root,
        {
            "main.tf": 'module "c" {\n  source = "./m"\n  for_each = toset(["SEKRET-eachkey"])\n  pw = each.key\n}\n',
            "m/main.tf": 'variable "pw" {\n  sensitive = true\n}\nresource "aws_ssm_parameter" "p" {\n  value = var.pw\n}\n',
        },
    )
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _assert_clean(
        capsys,
        db,
        [("show", "--db", str(db), "module.c"), ("slice", "--db", str(db), "module.c"), ("impact", "--db", str(db), "module.c")],
    )
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--kind", "resource", "--format", "json")
    rows = json.loads(out)["results"]
    assert rows and all(r["match"] == "possible" for r in rows)  # instances are unknown, never guessed


def test_sensitive_output_literal_is_redacted(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "r"
    _write(
        root,
        {
            "main.tf": 'output "o" {\n  value = "SEKRET-out-literal"\n  sensitive = true\n}\n'
            'output "plain" {\n  value = "visible-ok"\n}\n',
        },
    )
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _assert_clean(
        capsys,
        db,
        [("show", "--db", str(db), "output.o"), ("slice", "--db", str(db), "output.o"), ("query", "--db", str(db), "--kind", "output")],
    )
    _code, out, _err = _run(capsys, "show", "--db", str(db), "output.plain")
    assert "visible-ok" in out


def test_parse_error_never_quotes_source(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "r"
    _write(root, {"main.tf": 'resource "aws_db_instance" "d" {\n  oops = = SEKRET-bare-after-error\n  password = "x"\n}\n'})
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _assert_clean(capsys, db, [("query", "--db", str(db), "--kind", "resource")])
    import sqlite3

    conn = sqlite3.connect(db)
    rows = conn.execute("SELECT line, message FROM diagnostics WHERE code = 'PARSE_ERROR'").fetchall()
    conn.close()
    assert rows and rows[0][0] == 2  # locatable by file:line; the message is fixed text, never source


def test_non_utf8_tf_is_a_diagnostic(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "r"
    root.mkdir()
    (root / "main.tf").write_bytes(b'variable "x" {\n  default = "\xff\xfe"\n}\n')
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    import sqlite3

    conn = sqlite3.connect(db)
    codes = [r[0] for r in conn.execute("SELECT code FROM diagnostics")]
    conn.close()
    assert "PARSE_ERROR" in codes


@pytest.mark.parametrize("payload", [b'n = = 7 "SEKRET-t', b"n = 7\xff\xfe", b'["not", "a", "map"]'])
def test_malformed_tfvars_is_diagnosed_and_possible(tmp_path: Path, capsys: pytest.CaptureFixture[str], payload: bytes) -> None:
    root = tmp_path / "r"
    _write(root, {"main.tf": 'variable "n" {\n  default = 1\n}\nresource "aws_s3_bucket" "b" {\n  count = var.n\n}\n'})
    (root / "terraform.tfvars").write_bytes(payload)
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    import sqlite3

    conn = sqlite3.connect(db)
    rows = conn.execute("SELECT message FROM diagnostics WHERE code = 'TFVARS_PARSE_ERROR'").fetchall()
    conn.close()
    assert rows and "terraform.tfvars" in rows[0][0]
    assert b"SEKRET" not in "".join(r[0] for r in rows).encode()
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--kind", "resource", "--format", "json")
    payload_json = json.loads(out)
    assert payload_json["results"] and all(r["match"] == "possible" for r in payload_json["results"])
    # a good tfvars still resolves exactly
    (root / "terraform.tfvars").write_text("n = 2\n")
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--kind", "resource", "--format", "ids")
    assert "aws_s3_bucket.b[1]" in out
