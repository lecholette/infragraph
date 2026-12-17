"""Review fixes for the second release candidate: name-based secrets, opaque unknown modules, generate
blocks that rewrite merged files, redaction that keeps references, the evaluation budget, the boundary probe."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import store
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.tf_extractor import sync_root

OPEN_MODULE = """\
variable "cidr" { default = "0.0.0.0/0" }
resource "aws_security_group" "sg" {
  name = "sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.cidr]
  }
}
resource "aws_db_instance" "db" {
  engine                 = "mysql"
  vpc_security_group_ids = [aws_security_group.sg.id]
  storage_encrypted      = true
}
"""


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    return root


def _blob(db: Path) -> bytes:
    return db.read_bytes()


def _nodes(db: Path) -> dict[str, dict[str, Any]]:
    conn = sqlite3.connect(db)
    try:
        return {r[0]: json.loads(r[1]) for r in conn.execute("SELECT id, attrs_json FROM nodes")}
    finally:
        conn.close()


def _exposure(db: Path) -> Any:
    conn = store.connect(db)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def _codes(db: Path) -> list[str]:
    conn = sqlite3.connect(db)
    try:
        return [r[0] for r in conn.execute("SELECT code FROM diagnostics")]
    finally:
        conn.close()


# 1. the key-name heuristic covers the NAME of a variable, local or output, and nested external_id
def test_secret_looking_names_of_variables_and_locals_are_not_persisted(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "main.tf",
        'variable "db_password" { default = "CNRY_V_DBPW" }\n'
        'variable "region" { default = "us-east-1" }\n'
        'locals {\n  db_password = "CNRY_L_DBPW"\n  api_token = "CNRY_L_APITOK"\n  auth_header = "CNRY_L_AUTHHDR"\n  zone = "z1"\n}\n'
        'provider "aws" {\n  assume_role {\n    role_arn = "arn:aws:iam::123456789012:role/r"\n    external_id = "CNRY_PROV_EXTID"\n  }\n}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    assert b"CNRY" not in _blob(db)
    nodes = _nodes(db)
    assert nodes["var.region"]["default"] == "us-east-1"  # ordinary values stay queryable
    assert nodes["local.zone"]["value"] == "z1"
    assert nodes["local.db_password"]["value"].startswith("<redacted>")


# 2 and 3. a stack whose module is unknown cannot tell which inputs are secret: its input values are opaque
def test_inputs_of_an_unmapped_remote_stack_are_opaque_even_through_get_env_and_read_config(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "cfg.hcl", 'locals {\n  dbpass = "CNRY_TG_READCFG_LOCAL"\n}\n')
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'locals {\n  cfg = read_terragrunt_config("${get_terragrunt_dir()}/../../cfg.hcl")\n}\n'
        'terraform {\n  source = "https://${get_env("GH_TOKEN")}@github.com/org/mods.git//app?ref=v1"\n}\n'
        'inputs = {\n  x = "CNRY_B_${get_env("GH_TOKEN")}"\n  each_in = { (local.cfg.locals.dbpass) = "x" }\n}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db, tg_env=["GH_TOKEN=CNRY_GHTOKEN_VAL"])
    assert b"CNRY" not in _blob(db)


def test_a_mapped_stack_keeps_its_ordinary_inputs(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    mods = tmp_path / "mods"
    _w(mods / "app" / "main.tf", 'variable "region" {}\nvariable "pw" {\n  sensitive = true\n}\n')
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'terraform {\n  source = "git::https://github.com/org/mods.git//app?ref=v1"\n}\ninputs = {\n  region = "us-east-1"\n  pw = "CNRY_PW"\n}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db, module_sources=[f"github.com/org/mods@v1={mods}"])
    assert b"CNRY_PW" not in _blob(db)
    assert _nodes(db)["module.stack_live__a"]["region"] == "us-east-1"


# 4. generate blocks writing override or variable files can change any file of the module
@pytest.mark.parametrize(
    "path,if_exists",
    [
        ("override.tf", "overwrite"),
        ("zz_override.tf", "overwrite"),
        ("terraform.tfvars", "overwrite"),
        ("x.auto.tfvars", "overwrite"),
        ("terraform.tfvars.json", "overwrite"),
        ("sub/../override.tf", "overwrite"),
        ("override.tf", "skip"),
    ],
)
def test_generate_of_merged_file_makes_findings_possible(tmp_path: Path, path: str, if_exists: str) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "app" / "main.tf", OPEN_MODULE)
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'terraform {\n  source = "../../modules//app"\n}\n'
        f'generate "o" {{\n  path = "{path}"\n  if_exists = "{if_exists}"\n  contents = "x"\n}}\ninputs = {{}}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    found = [f for f in _exposure(db).findings if f.rule_id == "EXP001"]
    assert found and all(f.confidence == "possible" for f in found)


def test_without_generate_the_open_default_stays_confirmed(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "app" / "main.tf", OPEN_MODULE)
    _w(root / "live" / "a" / "terragrunt.hcl", 'terraform {\n  source = "../../modules//app"\n}\ninputs = {}\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    assert [f.confidence for f in _exposure(db).findings if f.rule_id == "EXP001"] == ["confirmed"]


# 5. a mitigation proven from a file the stack may overwrite proves nothing
PAB_MAIN = """\
resource "aws_s3_bucket" "b" { bucket = "x" }
resource "aws_s3_bucket_policy" "p" {
  bucket = aws_s3_bucket.b.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "arn:aws:s3:::x/*" }] })
}
"""
PAB_FILE = """\
resource "aws_s3_bucket_public_access_block" "pab" {
  bucket = aws_s3_bucket.b.id
  block_public_policy = true
  restrict_public_buckets = true
}
"""


@pytest.mark.parametrize("generate,mitigated", [(False, True), (True, False)])
def test_mitigator_in_a_generated_file_does_not_mitigate(tmp_path: Path, generate: bool, mitigated: bool) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "s3" / "main.tf", PAB_MAIN)
    _w(root / "modules" / "s3" / "pab.tf", PAB_FILE)
    gen = 'generate "p" {\n  path = "pab.tf"\n  if_exists = "overwrite"\n  contents = "# x"\n}\n' if generate else ""
    _w(root / "live" / "a" / "terragrunt.hcl", 'terraform {\n  source = "../../modules//s3"\n}\n' + gen + "inputs = {}\n")
    db = tmp_path / "g.db"
    sync_root(root, db)
    found = [f for f in _exposure(db).findings if f.rule_id == "EXP002"]
    assert found
    assert all((f.status == "mitigated") is mitigated for f in found)


# 6. a policy that only REFERENCES a sensitive variable is still analysed: possible, never dropped
def test_policy_referencing_a_sensitive_variable_keeps_its_findings(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "main.tf",
        'variable "who" {\n  default = "*"\n  sensitive = true\n}\n'
        'resource "aws_s3_bucket" "b" { bucket = "b" }\n'
        'resource "aws_s3_bucket_policy" "p" {\n  bucket = aws_s3_bucket.b.id\n'
        '  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = var.who, Action = "s3:GetObject", Resource = "arn:aws:s3:::b/*" }] })\n}\n'
        'resource "aws_iam_role" "r" {\n  name = "r"\n'
        '  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { AWS = var.who }, Action = "sts:AssumeRole" }] })\n}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    found = {f.rule_id: f.confidence for f in _exposure(db).findings}
    assert found.get("EXP002") == "possible"
    assert found.get("EXP006") == "possible"


# 7. only expressions spend the evaluation budget: a literal source survives its exhaustion
def test_literal_source_survives_budget_exhaustion_and_findings_stay(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "app" / "main.tf", OPEN_MODULE)
    chain = "\n".join(f"  l{i} = {'local.l%d' % (i - 1) if i else chr(34) + '10.0.0.0/8' + chr(34)}" for i in range(2100))
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        f'terraform {{\n  source = "../../modules//app"\n}}\nlocals {{\n{chain}\n}}\ninputs = {{ cidr = local.l2099 }}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    codes = _codes(db)
    assert "TG_BUDGET" in codes and "TG_SOURCE_UNRESOLVED" not in codes
    assert any(f.rule_id == "EXP001" for f in _exposure(db).findings)


def test_a_stack_with_unresolved_source_is_named_in_the_coverage(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "a" / "terragrunt.hcl", 'terraform {\n  source = get_env("NOPE")\n}\ninputs = {}\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    unknown = _exposure(db).unknown_values
    assert any(u["node"] == "module.stack_live__a" and "UNRESOLVED" in u["why"] for u in unknown)


# 8. a module outside the boundary is refused before it is probed: existing and absent look alike
def test_outside_module_existence_is_not_revealed(tmp_path: Path) -> None:
    root = tmp_path / "work" / "repo"
    (root / ".git").mkdir(parents=True)
    _w(tmp_path / "work" / "outside" / "exists" / "main.tf", 'resource "aws_s3_bucket" "x" {}\n')
    for name, target in (("a", "exists"), ("b", "nonexistent")):
        _w(root / "live" / name / "terragrunt.hcl", f'terraform {{\n  source = "../../../outside/{target}"\n}}\ninputs = {{}}\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = sqlite3.connect(db)
    try:
        msgs = [(r[0], r[1]) for r in conn.execute("SELECT code, message FROM diagnostics WHERE code LIKE 'MODULE_%'")]
    finally:
        conn.close()
    assert len(msgs) == 2 and {m[0] for m in msgs} == {"MODULE_OUTSIDE_REPO"}
    assert not any("not found" in m[1] for m in msgs)


# 9. key-name redaction keeps the reference, so the finding stays anchored on the secret
def test_secret_arn_redaction_keeps_the_binding(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "main.tf",
        'resource "aws_secretsmanager_secret" "s" { name = "s" }\n'
        'resource "aws_secretsmanager_secret_policy" "sp" {\n  secret_arn = aws_secretsmanager_secret.s.arn\n'
        '  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", Action = "secretsmanager:GetSecretValue", Resource = "*" }] })\n}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    assert _nodes(db)["aws_secretsmanager_secret_policy.sp"]["secret_arn"].startswith("<redacted>${aws_secretsmanager_secret.s")
    anchors = [f.anchor for f in _exposure(db).findings if f.rule_id == "EXP002"]
    assert anchors == ["aws_secretsmanager_secret.s"]
