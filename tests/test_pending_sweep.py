"""Pending security sweep: secret-looking names, env taint, replaced variable files, source credentials,
the boundary probe, generate reach, include-only stacks, extra_arguments flags and symlinked plans."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import sensitivity, store, tg_source
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.store import NodeRecord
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
PRIVATE_MODULE = OPEN_MODULE.replace("0.0.0.0/0", "10.0.0.0/8")


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    return root


def _sync(root: Path, tmp_path: Path, **kw: Any) -> Path:
    db = tmp_path / "g.db"
    sync_root(root, db, **kw)
    return db


def _blob(db: Path) -> bytes:
    return db.read_bytes()


def _findings(db: Path) -> dict[str, str]:
    conn = store.connect(db)
    try:
        return {f.anchor: f.confidence for f in evaluate(conn).findings if f.rule_id == "EXP001"}
    finally:
        conn.close()


# --- A4: the key-name heuristic
def test_passphrase_and_cred_names_are_redacted(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "main.tf",
        'variable "passphrase" {\n  default = "CANARY_A4_var"\n}\nvariable "cred" {\n  default = "CANARY_A4_cred"\n}\n'
        'locals {\n  passphrase = "CANARY_A4_local"\n}\n'
        'resource "aws_x" "x" {\n  passphrase = "CANARY_A4_attr"\n  cred = "CANARY_A4_attr2"\n}\n',
    )
    assert b"CANARY_A4" not in _blob(_sync(root, tmp_path))


# --- A5: a secret-looking environment name taints what it yields
def test_secret_named_env_value_never_reaches_a_declared_plain_input(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "app" / "main.tf", 'variable "other" {}\n')
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'terraform {\n  source = "../../modules//app"\n}\ninputs = {\n  other = get_env("GH_TOKEN")\n}\n',
    )
    db = _sync(root, tmp_path, tg_env=["GH_TOKEN=CANARY_A5_envval"])
    assert b"CANARY_A5" not in _blob(db)


def test_plain_named_env_value_still_resolves(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "app" / "main.tf", 'variable "other" {}\n')
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'terraform {\n  source = "../../modules//app"\n}\ninputs = {\n  other = get_env("REGION_NAME")\n}\n',
    )
    assert b"us-west-2" in _blob(_sync(root, tmp_path, tg_env=["REGION_NAME=us-west-2"]))


# --- A7: the declared variables are those of the module as the stack directory leaves it
def test_stack_dir_overlay_replacing_variables_file_does_not_leak_a_sensitive_input(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "mods" / "m" / "variables.tf", 'variable "dbin" {\n  sensitive = true\n}\n')
    _w(root / "live" / "app" / "variables.tf", 'variable "dbin2" {}\n')
    _w(
        root / "live" / "app" / "terragrunt.hcl",
        'terraform {\n  source = "../../mods/m"\n}\ninputs = {\n  dbin = "CANARY_A7_dbin"\n  dbin2 = "CANARY_A7_dbin2"\n}\n',
    )
    db = _sync(root, tmp_path)
    assert b"CANARY_A7_dbin\"" not in _blob(db) and b"CANARY_A7_dbin<" not in _blob(db)
    assert b"CANARY_A7_dbin" not in _blob(db).replace(b"CANARY_A7_dbin2", b"")


def test_closure_redacts_a_stack_input_with_no_variable_node() -> None:
    stack = NodeRecord(
        "module.stack_a", "module", "module", "stack_a", "", "t.hcl", 1, 1,
        {"source": "x", "remote": False, "inp": "CANARY_A7_orphan", "__stack__": {"path": "a"}},
    )
    out = sensitivity.compute([stack]).nodes[0]
    assert "CANARY_A7_orphan" not in json.dumps(out.attrs)


# --- A8: credentials in module sources
@pytest.mark.parametrize(
    "tf_source",
    [
        "user:CANARY_A8_scp@example.com:org/mod.git",
        "git::https://example.com/org/mod.git?tok%65n=CANARY_A8_enc&ref=v1",
    ],
)
def test_tf_remote_source_credentials_are_scrubbed(tmp_path: Path, tf_source: str) -> None:
    root = _repo(tmp_path)
    _w(root / "main.tf", f'module "r" {{\n  source = "{tf_source}"\n}}\n')
    assert b"CANARY_A8" not in _blob(_sync(root, tmp_path))


@pytest.mark.parametrize(
    "tg_source_text",
    ["user:CANARY_A8_tgscp@example.com:org/mod.git?ref=v1", "git::https://example.com/org/mod.git?ref=v1%3Fq%26k=CANARY_A8_refq"],
)
def test_tg_remote_source_credentials_are_scrubbed(tmp_path: Path, tg_source_text: str) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "a" / "terragrunt.hcl", f'terraform {{\n  source = "{tg_source_text}"\n}}\ninputs = {{}}\n')
    assert b"CANARY_A8" not in _blob(_sync(root, tmp_path))


def test_plain_sources_keep_their_ref() -> None:
    assert tg_source.display_source(tg_source.parse_source("git::https://example.com/org/mod.git//app?ref=v1.2/x")) == "example.com/org/mod//app?ref=v1.2/x"
    assert tg_source.scrub_source("git@github.com:org/mod.git?ref=v1") == "git@github.com:org/mod.git?ref=v1"


# --- B1: nothing outside the boundary is stat'ed
def test_child_module_outside_the_repo_is_not_stat_ed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "work" / "repo"
    (root / ".git").mkdir(parents=True)
    _w(tmp_path / "work" / "outside_secret" / "main.tf", 'resource "aws_s3_bucket" "x" {}\n')
    _w(root / "main.tf", 'module "a" {\n  source = "../outside_secret"\n}\nmodule "b" {\n  source = "../does_not_exist"\n}\n')
    real_stat = os.stat
    probed: list[str] = []

    def spy(path: Any, *a: Any, **k: Any) -> Any:
        if "outside_secret" in str(path) or "does_not_exist" in str(path):
            probed.append(str(path))
        return real_stat(path, *a, **k)

    monkeypatch.setattr(os, "stat", spy)
    _sync(root, tmp_path)
    assert probed == []


# --- B3: a generate block reaches nested modules and dependents
def _nested_stack(tmp_path: Path, generate: str) -> Path:
    root = _repo(tmp_path)
    _w(root / "modules" / "app" / "main.tf", 'module "child" {\n  source = "./child"\n}\n')
    _w(root / "modules" / "app" / "child" / "main.tf", OPEN_MODULE)
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        f'terraform {{\n  source = "../../modules//app"\n}}\n{generate}inputs = {{}}\n',
    )
    return root


@pytest.mark.parametrize("path", ["override.tf", "terraform.tfvars", "main.tf"])
def test_generate_makes_nested_module_findings_possible(tmp_path: Path, path: str) -> None:
    root = _nested_stack(tmp_path, f'generate "g" {{\n  path = "{path}"\n  if_exists = "overwrite"\n  contents = "x"\n}}\n')
    found = _findings(_sync(root, tmp_path))
    assert found and set(found.values()) == {"possible"}, found


def test_generate_taints_a_dependent_stack(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "app" / "main.tf", OPEN_MODULE)
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'terraform {\n  source = "../../modules//app"\n}\ngenerate "g" {\n  path = "main.tf"\n  if_exists = "overwrite"\n  contents = "x"\n}\ninputs = {}\n',
    )
    _w(
        root / "live" / "b" / "terragrunt.hcl",
        'terraform {\n  source = "../../modules//app"\n}\ndependency "a" {\n  config_path = "../a"\n}\ninputs = {}\n',
    )
    found = _findings(_sync(root, tmp_path))
    assert any(a.startswith("module.stack_live__b.") for a in found), found
    assert set(found.values()) == {"possible"}, found


# --- B4: a stack whose source comes from an include is still a stack
def test_included_stack_with_inherited_source_is_not_dropped(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "app" / "main.tf", OPEN_MODULE)
    _w(root / "live" / "root.hcl", 'terraform {\n  source = "../modules//app"\n}\n')
    _w(root / "live" / "x" / "terragrunt.hcl", 'include "root" {\n  path = "../root.hcl"\n}\ninputs = {}\n')
    _w(root / "live" / "y" / "terragrunt.hcl", 'include "x" {\n  path = "../x/terragrunt.hcl"\n}\ninputs = {}\n')
    db = _sync(root, tmp_path)
    conn = sqlite3.connect(db)
    try:
        ids = {r[0] for r in conn.execute("SELECT id FROM nodes")}
    finally:
        conn.close()
    assert "module.stack_live__x" in ids


# --- B5: extra_arguments flags are an allowlist
def _override_findings(tmp_path: Path, extra: str) -> dict[str, str]:
    root = _repo(tmp_path)
    _w(root / "modules" / "app" / "main.tf", PRIVATE_MODULE)
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        f'terraform {{\n  source = "../../modules//app"\n  extra_arguments "x" {{\n    commands = ["apply"]\n{extra}\n  }}\n}}\ninputs = {{}}\n',
    )
    return _findings(_sync(root, tmp_path))


@pytest.mark.parametrize(
    "extra",
    [
        'arguments = ["--var-file=x.tfvars"]',
        'arguments = ["--var", "cidr=0.0.0.0/0"]',
        'arguments = ["--var=cidr=0.0.0.0/0"]',
        'env_vars = { TF_CLI_ARGS = "-var-file=x.tfvars" }',
        'env_vars = { TF_CLI_ARGS_apply = "-var cidr=0.0.0.0/0" }',
        'arguments = ["-chdir=other"]',
        'arguments = ["x.tfvars"]',
    ],
)
def test_unrecognised_or_var_setting_arguments_widen(tmp_path: Path, extra: str) -> None:
    assert set(_override_findings(tmp_path, extra).values()) == {"possible"}


def test_benign_flags_do_not_widen(tmp_path: Path) -> None:
    assert _override_findings(tmp_path, 'arguments = ["-lock-timeout=20m", "-input=false"]') == {}


# --- B8: a symlinked plan is not followed out of its directory
def test_symlinked_plan_pointing_elsewhere_is_refused(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "main.tf", 'resource "aws_s3_bucket" "b" {}\n')
    real = tmp_path / "elsewhere" / "plan.json"
    real.parent.mkdir()
    shutil.copy(Path(__file__).parent / "fixtures" / "plan_ingest" / "plan.json", real)
    link = tmp_path / "plans" / "plan.json"
    link.parent.mkdir()
    link.symlink_to(real)
    with pytest.raises(Exception, match="plan"):
        sync_root(root, tmp_path / "g.db", plan_path=link)
    sync_root(root, tmp_path / "ok.db", plan_path=real)
