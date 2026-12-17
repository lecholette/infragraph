"""Review fixes for the Terragrunt answers: secret keys by index, tracer budget, generate contents, source scrubbing."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from infragraph_slicer import store, terragrunt, tg_source
from infragraph_slicer.cli import main
from infragraph_slicer.query import show
from infragraph_slicer.tf_extractor import sync_root

MODULE = 'variable "name" { default = "d" }\nresource "aws_s3_bucket" "b" { bucket = var.name }\n'


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _root(tmp_path: Path, hcl: str, extra: dict[str, str] | None = None) -> Path:
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    _w(root / "mod" / "main.tf", MODULE)
    _w(root / "live" / "a" / "terragrunt.hcl", hcl)
    for name, text in (extra or {}).items():
        _w(root / name, text)
    return root


def _everything(db: Path) -> str:
    """Every byte the database holds, as text, plus `show` for every node."""
    con = sqlite3.connect(db)
    blob = "\n".join(str(v) for table in ("nodes", "edges", "diagnostics", "meta") for row in con.execute(f"select * from {table}") for v in row)
    conn = store.connect(db)
    try:
        blob += json.dumps(show(conn, f"module.{terragrunt.stack_name('live/a')}"), default=str)
    finally:
        conn.close()
    return blob


def _stack(db: Path) -> dict:
    conn = store.connect(db)
    try:
        return show(conn, f"module.{terragrunt.stack_name('live/a')}")["stack"]
    finally:
        conn.close()


# ------------------------------------------------------------------ secret-named keys by index or lookup


def test_secret_named_map_keys_reached_by_index_or_lookup_are_redacted(tmp_path: Path) -> None:
    hcl = (
        'locals {\n  cfg = { db_password = "CANARY_IDX1", api_token = "CANARY_IDX2" }\n'
        '  nested = { creds = { secret_key = "CANARY_IDX3" } }\n}\n'
        'terraform { source = "../../mod" }\n'
        'remote_state {\n  backend = "s3"\n  config = {\n    bucket = local.cfg["db_password"]\n'
        '    key = lookup(local.cfg, "api_token", "x")\n    region = local.nested.creds["secret_key"]\n  }\n}\n'
        'generate "p" {\n  path = "provider.tf"\n  contents = <<EOF\nprovider "aws" {\n  region = "${local.cfg["db_password"]}"\n'
        '  alias = "${lookup(local.cfg, "api_token", "x")}"\n}\nEOF\n}\n'
        'inputs = {\n  name = local.cfg["db_password"]\n}\n'
    )
    db = tmp_path / "g.db"
    sync_root(_root(tmp_path, hcl), db)
    blob = _everything(db)
    for canary in ("CANARY_IDX1", "CANARY_IDX2", "CANARY_IDX3"):
        assert canary not in blob, canary
    state = _stack(db)["remote_state"]["config"]
    assert all(str(v).startswith("<redacted>") for v in state.values())


# ------------------------------------------------------------------ tracer budget fails closed


def test_a_trace_that_runs_out_of_budget_redacts_instead_of_keeping_the_value(tmp_path: Path) -> None:
    junk = ", ".join(f'"j{i}"' for i in range(600))
    hcl = (
        f'locals {{\n  junk = [{junk}]\n  db_password = "CANARY_LOCPW"\n  val = local.db_password\n  val2 = "${{local.val}}-x"\n}}\n'
        'terraform { source = "../../mod" }\n'
        'remote_state {\n  backend = "s3"\n  config = merge({ a = local.junk }, { bucket = local.val, key = local.val2 })\n}\n'
        'generate "p" {\n  path = "provider.tf"\n  contents = <<EOF\nprovider "aws" {\n'
        '  region = "${merge({a = local.junk}, {r = local.val}).r}"\n  alias = "${local.junk[0]}-${local.val}"\n}\nEOF\n}\n'
        'inputs = {\n  name = "${local.junk[0]}-${local.val}"\n}\n'
    )
    db = tmp_path / "g.db"
    sync_root(_root(tmp_path, hcl), db)
    assert "CANARY_LOCPW" not in _everything(db)


# ------------------------------------------------------------------ generate contents that are not inline provider text


def test_generate_contents_from_an_expression_are_unresolved_not_silently_empty(tmp_path: Path) -> None:
    hcl = (
        'locals {\n  conf = "provider \\"aws\\" { region = \\"eu-west-1\\" }"\n}\n'
        'terraform { source = "../../mod" }\n'
        'generate "provider" {\n  path = "provider.tf"\n  contents = local.conf\n}\n'
        'generate "other" {\n  path = "other.tf"\n  contents = templatefile("${get_terragrunt_dir()}/p.tpl", { a = 1 })\n}\n'
        'inputs = {}\n'
    )
    db = tmp_path / "g.db"
    sync_root(_root(tmp_path, hcl), db)
    providers = _stack(db)["providers"]
    assert {p["generate"] for p in providers if "unresolved" in p} == {"provider", "other"}


def test_a_literal_generate_without_providers_stays_an_empty_set(tmp_path: Path) -> None:
    hcl = (
        'terraform { source = "../../mod" }\n'
        'generate "backend" {\n  path = "backend.tf"\n  contents = "terraform {}"\n}\ninputs = {}\n'
    )
    db = tmp_path / "g.db"
    sync_root(_root(tmp_path, hcl), db)
    assert "providers" not in _stack(db)


def test_every_assume_role_block_is_listed(tmp_path: Path) -> None:
    provider = (
        'provider "aws" {\n  assume_role {\n    role_arn = "arn:aws:iam::1:role/r1"\n  }\n'
        '  assume_role {\n    role_arn = "arn:aws:iam::1:role/r2"\n  }\n}\n'
    )
    hcl = (
        'terraform { source = "../../mod" }\n'
        f'generate "provider" {{\n  path = "provider.tf"\n  contents = <<EOF\n{provider}EOF\n}}\ninputs = {{}}\n'
    )
    db = tmp_path / "g.db"
    sync_root(_root(tmp_path, hcl), db)
    (prov,) = _stack(db)["providers"]
    assert [r["role_arn"] for r in prov["assume_role"]] == ["arn:aws:iam::1:role/r1", "arn:aws:iam::1:role/r2"]


# ------------------------------------------------------------------ source scrubbing


@pytest.mark.parametrize(
    "raw",
    [
        "git::https://github.com/acme/m.git//mod?ref=v1&depth=CANARY_DEPTH",
        "git::https://github.com/acme/m.git//mod?ref=v1&version=CANARY_VER",
        "git::https://github.com/acme/m.git//mod?ref=v1&archive=CANARY_ARC",
        "git::https://github.com/acme/m.git//mod?ref=v1&tag=CANARY_TAG&branch=CANARY_BR&rev=CANARY_REV",
        "git::https://github.com/a/b.git?ref%3Dmain%26token%3DCANARY_ENC",
        "git::https://github.com/a/b.git?CANARY_BARE",
    ],
)
def test_original_source_keeps_only_narrow_query_values(raw: str) -> None:
    assert "CANARY" not in tg_source.original_source(tg_source.parse_source(raw))


def test_original_source_keeps_well_shaped_query_values() -> None:
    raw = "git::https://github.com/acme/m.git//mod?ref=v1&depth=1&archive=zip&version=1.2.3&rev=abcdef1"
    assert tg_source.original_source(tg_source.parse_source(raw)) == raw


@pytest.mark.parametrize(
    "raw",
    [
        "git::https://user:p@CANARYSS@github.com/acme/m.git//mod?ref=v1",
        "git::https://user:pa/CANARYSL@github.com/acme/m.git//mod?ref=v1",
        "https://user:pa/CANARYSL@github.com/a/m.git",
    ],
)
def test_userinfo_with_at_or_slash_is_scrubbed_everywhere(raw: str) -> None:
    parts = tg_source.parse_source(raw)
    for text in (tg_source.original_source(parts), tg_source.display_source(parts), tg_source.scrub_source(raw)):
        assert "CANARY" not in text, text
    assert tg_source.display_source(parts).startswith("github.com/")


def test_userinfo_scrubbing_leaves_hosts_ports_and_ref_suffixes_alone() -> None:
    for raw in ("https://github.com/acme/m@v1", "https://host:8080/acme/m.git", "git::ssh://git@github.com/acme/m.git"):
        assert tg_source.scrub_source(raw) == raw
    assert tg_source.display_source(tg_source.parse_source("https://host:8080/acme/m.git")) == "host:8080/acme/m"
