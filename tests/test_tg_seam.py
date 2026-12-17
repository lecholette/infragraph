"""Seams between the redaction closure and Terragrunt: stack inputs, dependency outputs, substitute
checkouts and include failures all flow through sensitivity.compute and possible-propagation."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from infragraph_slicer import store, terragrunt
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.query import QuerySpec, query
from infragraph_slicer.tf_extractor import sync_root

CANARY = "CANARYseam7731"

SECRET_MODULE = """\
variable "blob" {
  type      = string
  sensitive = true
}
variable "label" { default = "x" }
resource "aws_instance" "i" {
  ami       = "a"
  user_data = var.blob
  tags      = { Name = var.label }
  metadata_options {
    http_endpoint = "disabled"
  }
}
output "handle" {
  value     = var.blob
  sensitive = true
}
output "label" { value = var.label }
"""


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    _w(root / "modules" / "app" / "main.tf", SECRET_MODULE)
    return root


def _everything(db: Path) -> str:
    con = sqlite3.connect(db)
    parts = [str(r) for (t,) in con.execute("select name from sqlite_master where type='table'").fetchall() for r in con.execute(f'select * from "{t}"')]
    return "".join(parts) + db.read_bytes().decode("latin-1")


def _cli(capsys: pytest.CaptureFixture[str], *argv: str) -> str:
    main(list(argv))
    out = capsys.readouterr()
    return out.out + out.err


def test_secret_through_terragrunt_input_into_sensitive_var_is_never_persisted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "root.hcl", f'inputs = {{\n  blob = "{CANARY}-include"\n}}\n')
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'include "root" {\n  path = find_in_parent_folders("root.hcl")\n}\n'
        f'locals {{\n  v = "{CANARY}-local"\n}}\n'
        'terraform {\n  source = "../../modules//app"\n}\ninputs = {\n  label = "visible"\n}\n',
    )
    _w(
        root / "live" / "b" / "terragrunt.hcl",
        f'terraform {{\n  source = "../../modules//app"\n}}\ninputs = {{\n  blob  = "{CANARY}-input"\n  label = "visible"\n}}\n',
    )
    # b's sensitive output feeds c through a dependency; c names its input innocently
    _w(
        root / "live" / "c" / "terragrunt.hcl",
        'terraform {\n  source = "../../modules//app"\n}\ndependency "b" {\n  config_path = "../b"\n}\n'
        'inputs = {\n  blob  = dependency.b.outputs.handle\n  label = "visible"\n}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    assert CANARY not in _everything(db)
    outputs = [
        _cli(capsys, "query", "--db", str(db), "--type", "aws_instance", "--format", "json"),
        _cli(capsys, "query", "--db", str(db), "--kind", "module", "--format", "json"),
        _cli(capsys, "query", "--db", str(db), "--type", "aws_instance", "--where", f"user_data={CANARY}-input"),
    ]
    assert all(CANARY not in o for o in outputs)
    # ordinary attributes in the same stacks stay queryable
    conn = store.connect(db)
    try:
        rows = query(conn, QuerySpec(type="aws_instance", where=("tags.Name=visible",)))
    finally:
        conn.close()
    assert {r.stack for r in rows} == {"live/a", "live/b", "live/c"} and {r.match for r in rows} == {"yes"}
    # the secret-bound attribute is never answered "yes" for a value that was hidden
    conn = store.connect(db)
    try:
        guess = query(conn, QuerySpec(type="aws_instance", where=(f"user_data={CANARY}-input",)))
    finally:
        conn.close()
    assert all(r.match != "yes" for r in guess)


def test_substitute_checkout_marks_a_dependent_stack_possible_and_secrets_stay_out(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    co = tmp_path / "co"
    _w(co / "app" / "main.tf", SECRET_MODULE)
    _w(
        root / "live" / "sub" / "terragrunt.hcl",
        f'terraform {{ source = "git::https://github.com/acme/mods.git//app?ref=v9" }}\ninputs = {{\n  blob  = "{CANARY}-sub"\n  label = "visible"\n}}\n',
    )
    _w(
        root / "live" / "dep" / "terragrunt.hcl",
        'terraform { source = "../../modules//app" }\ndependency "s" { config_path = "../sub" }\n'
        f'inputs = {{\n  blob  = "{CANARY}-dep"\n  label = dependency.s.outputs.label\n}}\n',
    )
    _w(root / "live" / "plain" / "terragrunt.hcl", 'terraform { source = "../../modules//app" }\ninputs = {\n  blob  = "x"\n  label = "visible"\n}\n')
    db = tmp_path / "g.db"
    sync_root(root, db, module_sources=[f"https://github.com/acme/mods={co}"])
    assert CANARY not in _everything(db)
    conn = store.connect(db)
    try:
        rows = {r.stack: r for r in query(conn, QuerySpec(type="aws_instance"))}
        findings = {f.anchor.split(".aws_instance")[0]: f for f in evaluate(conn).findings if f.rule_id == "HRD004"}
    finally:
        conn.close()
    assert rows["live/sub"].match == "possible" and rows["live/dep"].match == "possible"
    assert rows["live/plain"].match == "yes"
    assert findings["module." + terragrunt.stack_name("live/sub")].confidence == "possible"
    assert findings["module." + terragrunt.stack_name("live/dep")].confidence == "possible"
    assert findings["module." + terragrunt.stack_name("live/plain")].confidence != "possible"


def test_include_failure_makes_inputs_unresolved_and_possible_without_leaking(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "live" / "bad" / "terragrunt.hcl",
        'include "root" {\n  path = find_in_parent_folders("missing.hcl")\n}\n'
        f'terraform {{\n  source = "../../modules//app"\n}}\ninputs = {{\n  blob = "{CANARY}-bad"\n  label = "visible"\n}}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    assert CANARY not in _everything(db)
    conn = store.connect(db)
    try:
        rows = query(conn, QuerySpec(type="aws_instance", where=("tags.Name=visible",)))
    finally:
        conn.close()
    # the failed include may have set the input: the value is UNRESOLVED, so the answer is never "yes"
    assert rows and all(r.match == "possible" for r in rows)


def test_query_stack_filter_and_stack_fields_survive_redaction(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _repo(tmp_path)
    for env in ("dev", "prod"):
        _w(
            root / "aws" / env / "app" / "terragrunt.hcl",
            f'terraform {{ source = "../../../modules//app" }}\ninputs = {{\n  blob  = "{CANARY}-{env}"\n  label = "{env}-label"\n}}\n',
        )
    db = tmp_path / "g.db"
    sync_root(root, db)
    out = _cli(capsys, "query", "--db", str(db), "--type", "aws_instance", "--stack", "aws/dev/*", "--format", "json")
    assert CANARY not in out
    results = json.loads(out)["results"]
    assert [r["stack"] for r in results] == ["aws/dev/app"] and results[0]["stack_address"] == "aws_instance.i"
    out = _cli(capsys, "query", "--db", str(db), "--type", "aws_instance", "--where", "tags.Name=prod-label", "--stack", "aws/*/app", "--format", "json")
    hits = json.loads(out)["results"]
    assert [r["stack"] for r in hits if r["match"] == "yes"] == ["aws/prod/app"]
    shown = _cli(capsys, "show", "--db", str(db), results[0]["address"], "--format", "json")
    assert CANARY not in shown and json.loads(shown)["stack"] == "aws/dev/app"
