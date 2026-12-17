from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import store, terragrunt, tg_source, values
from infragraph_slicer.cli import main
from infragraph_slicer.query import QuerySpec, query, show
from infragraph_slicer.tf_extractor import sync_root

VPC_MODULE = """\
variable "cidr" {}
variable "name" { default = "x" }
variable "db_password" {
  type      = string
  sensitive = true
}
resource "aws_vpc" "main" {
  cidr_block = var.cidr
  tags       = { Name = var.name }
}
output "vpc_id" { value = aws_vpc.main.id }
output "cidr" { value = var.cidr }
output "fixed" { value = "static-value" }
"""

APP_MODULE = """\
variable "vpc_id" {}
variable "cidr" { default = "unset" }
variable "port" { default = 80 }
resource "aws_security_group" "app" {
  vpc_id = var.vpc_id
  ingress {
    from_port   = var.port
    to_port     = var.port
    protocol    = "tcp"
    cidr_blocks = [var.cidr]
  }
}
"""


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _sync(root: Path, tmp_path: Path, **kw: Any) -> tuple[Path, dict[str, int]]:
    db = tmp_path / "g.db"
    return db, sync_root(root, db, **kw)


def _diags(db: Path) -> dict[str, list[str]]:
    conn = store.connect(db)
    try:
        out: dict[str, list[str]] = {}
        for d in store.load_diagnostics(conn):
            out.setdefault(str(d["code"]), []).append(str(d["message"]))
        return out
    finally:
        conn.close()


def _attrs(db: Path, address: str) -> dict[str, Any]:
    conn = store.connect(db)
    try:
        payload = show(conn, address)
    finally:
        conn.close()
    out: dict[str, Any] = {}
    for a in payload["attributes"]:
        if "unresolved" in a:
            out[a["path"]] = ("UNRESOLVED", a["unresolved"])
        elif "possible_values" in a:
            out[a["path"]] = ("ONE_OF", a["possible_values"])
        else:
            out[a["path"]] = a["value"]
    return out


def _ids(db: Path) -> set[str]:
    conn = store.connect(db)
    try:
        return {str(r["id"]) for r in store.load_nodes(conn)}
    finally:
        conn.close()


def _edges(db: Path) -> list[tuple[str, str, str]]:
    conn = store.connect(db)
    try:
        return [(str(e["src"]), str(e["dst"]), str(e["kind"])) for e in store.load_edges(conn)]
    finally:
        conn.close()


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    _w(root / "modules" / "vpc" / "main.tf", VPC_MODULE)
    _w(root / "modules" / "app" / "main.tf", APP_MODULE)
    return root


def sid(rel: str) -> str:
    return "module." + terragrunt.stack_name(rel)


# --------------------------------------------------------------- discovery and addressing


def test_stack_is_a_module_call_with_distinct_resource_addresses(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    for env in ("dev", "prod"):
        _w(
            root / "live" / env / "vpc" / "terragrunt.hcl",
            f'terraform {{ source = "../../../modules//vpc" }}\ninputs = {{ cidr = "10.{len(env)}.0.0/16" }}\n',
        )
    db, summary = _sync(root, tmp_path)
    assert summary["stacks"] == 2
    ids = _ids(db)
    assert "module.stack_live__dev__vpc.aws_vpc.main" in ids
    assert "module.stack_live__prod__vpc.aws_vpc.main" in ids
    assert _attrs(db, "module.stack_live__dev__vpc")["cidr"] == "10.3.0.0/16"
    assert _attrs(db, "module.stack_live__prod__vpc")["cidr"] == "10.4.0.0/16"


def test_stack_alias_works_in_query_and_show(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "us-east-1" / "vpc" / "terragrunt.hcl", 'terraform { source = "../../../modules//vpc" }\ninputs = { cidr = "10.0.0.0/16" }\n')
    db, _ = _sync(root, tmp_path)
    assert main(["query", "--db", str(db), "--module", "stack.live/us-east-1/vpc", "--kind", "resource", "--format", "ids"]) == 0
    assert capsys.readouterr().out.strip() == "module.stack_live__us_east_1__vpc.aws_vpc.main"
    assert main(["query", "--db", str(db), "--name", "stack.live/us-east-1/vpc.aws_vpc.main", "--format", "ids"]) == 0
    assert "aws_vpc.main" in capsys.readouterr().out
    assert main(["show", "--db", str(db), "stack.live/us-east-1/vpc"]) == 0
    text = capsys.readouterr().out
    assert "terragrunt stack: live/us-east-1/vpc" in text
    assert "cidr = " in text and "10.0.0.0/16" in text
    assert main(["show", "--db", str(db), "stack.live/us-east-1/vpc.aws_vpc.main"]) == 0
    assert "cidr_block" in capsys.readouterr().out


def test_colliding_stack_names_stay_distinct(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    for d in ("a-b/vpc", "a_b/vpc"):
        _w(root / d / "terragrunt.hcl", 'terraform { source = "../../modules//vpc" }\ninputs = { cidr = "1.1.1.1/32" }\n')
    db, summary = _sync(root, tmp_path)
    stacks = [i for i in _ids(db) if i.startswith("module.stack_") and i.count(".") == 1]
    assert summary["stacks"] == 2 and len(stacks) == 2 and len(set(stacks)) == 2
    conn = store.connect(db)
    try:
        assert set(terragrunt.stack_paths(conn)) == {"a-b/vpc", "a_b/vpc"}
    finally:
        conn.close()


def test_root_hcl_only_repo_has_no_stacks(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _w(root / "root.hcl", 'locals { a = 1 }\n')
    _w(root / "main.tf", 'resource "aws_x" "y" {}\n')
    db, summary = _sync(root, tmp_path)
    assert summary["stacks"] == 0
    assert "aws_x.y" in _ids(db)


def test_mixed_repo_keeps_plain_roots(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "main.tf", 'resource "aws_s3_bucket" "plain" { bucket = "b" }\n')
    _w(root / "live" / "vpc" / "terragrunt.hcl", 'terraform { source = "../../modules//vpc" }\ninputs = { cidr = "1.1.1.1/32" }\n')
    db, _ = _sync(root, tmp_path)
    ids = _ids(db)
    assert "aws_s3_bucket.plain" in ids
    assert "module.stack_live__vpc.aws_vpc.main" in ids


def test_stack_dir_with_tf_files_and_no_source_is_the_module(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _w(root / "unit" / "main.tf", 'variable "n" {}\nresource "aws_x" "y" { name = var.n }\n')
    _w(root / "unit" / "terragrunt.hcl", 'inputs = { n = "hello" }\n')
    db, _ = _sync(root, tmp_path)
    assert _attrs(db, "module.stack_unit.aws_x.y")["name"] == "hello"


def test_stack_without_source_or_tf_is_a_node_with_a_diagnostic(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _w(root / "u" / "terragrunt.hcl", 'inputs = { n = "hello" }\n')
    db, _ = _sync(root, tmp_path)
    assert "module.stack_u" in _ids(db)
    assert "TG_NO_SOURCE" in _diags(db)


def test_parse_error_still_produces_a_stack_node(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "bad" / "terragrunt.hcl", 'terraform {\n  source = \n')
    db, _ = _sync(root, tmp_path)
    assert "module.stack_live__bad" in _ids(db)
    assert "TG_PARSE_ERROR" in _diags(db)


def test_stack_file_feature_is_reported_not_crashed(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "terragrunt.stack.hcl", 'unit "a" {\n  source = "x"\n  path = "a"\n}\n')
    _w(root / "live" / "vpc" / "terragrunt.hcl", 'terraform { source = "../../modules//vpc" }\n')
    db, _ = _sync(root, tmp_path)
    assert any("terragrunt.stack.hcl" in m for m in _diags(db)["TG_UNSUPPORTED"])


# --------------------------------------------------------------- evaluation


def test_locals_functions_and_path_helpers(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "root.hcl", 'locals { prefix = "p" }\n')
    _w(
        root / "live" / "prod" / "vpc" / "terragrunt.hcl",
        """\
include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}
locals {
  base = "${include.root.locals.prefix}-${basename(get_terragrunt_dir())}"
  both = upper("${local.base}")
}
terraform { source = "../../../modules//vpc" }
inputs = {
  cidr = "10.0.0.0/16"
  name = join("/", [local.both, path_relative_to_include(), path_relative_from_include(), get_path_from_repo_root(), get_path_to_repo_root()])
}
""",
    )
    db, _ = _sync(root, tmp_path)
    got = _attrs(db, sid("live/prod/vpc"))["name"]
    assert got == "P-VPC/prod/vpc/../../live/prod/vpc/../../.."


def test_find_in_parent_folders_stops_at_the_sync_boundary(tmp_path: Path) -> None:
    outer = tmp_path / "outer"
    _w(outer / "root.hcl", 'locals { leak = "SHOULD-NOT-BE-READ" }\n')
    root = outer / "repo"
    (root / ".git").mkdir(parents=True)
    _w(root / "modules" / "vpc" / "main.tf", VPC_MODULE)
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        """\
locals {
  found    = find_in_parent_folders("root.hcl", "fallback")
  absent   = find_in_parent_folders("root.hcl")
}
terraform { source = "../../modules//vpc" }
inputs = {
  cidr = local.found
  name = local.absent
}
""",
    )
    db, _ = _sync(root, tmp_path)
    attrs = _attrs(db, sid("live/vpc"))
    assert attrs["cidr"] == "fallback"
    assert attrs["name"][0] == "UNRESOLVED"
    assert "TG_INCLUDE_NOT_FOUND" in _diags(db)
    assert "SHOULD-NOT-BE-READ" not in sqlite3.connect(db).execute("select group_concat(attrs_json) from nodes").fetchone()[0]


def test_read_terragrunt_config_outside_boundary_is_refused(tmp_path: Path) -> None:
    outer = tmp_path / "outer"
    _w(outer / "x.hcl", 'locals { v = "outside" }\n')
    root = outer / "repo"
    (root / ".git").mkdir(parents=True)
    _w(root / "modules" / "vpc" / "main.tf", VPC_MODULE)
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        'locals { c = read_terragrunt_config("../../../x.hcl") }\nterraform { source = "../../modules//vpc" }\ninputs = { cidr = local.c.locals.v }\n',
    )
    db, _ = _sync(root, tmp_path)
    assert _attrs(db, sid("live/vpc"))["cidr"][0] == "UNRESOLVED"
    assert "TG_OUTSIDE_BOUNDARY" in _diags(db)


def test_read_terragrunt_config_default_and_missing(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        """\
locals {
  with_default = read_terragrunt_config("nope.hcl", { locals = { v = "dflt" } })
  missing      = read_terragrunt_config("nope2.hcl")
}
terraform { source = "../../modules//vpc" }
inputs = {
  cidr = local.with_default.locals.v
  name = local.missing.locals.v
}
""",
    )
    db, _ = _sync(root, tmp_path)
    attrs = _attrs(db, sid("live/vpc"))
    assert attrs["cidr"] == "dflt"
    assert attrs["name"][0] == "UNRESOLVED"
    assert "TG_READ_NOT_FOUND" in _diags(db)


def test_get_env_is_unresolved_unless_passed(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        'terraform { source = "../../modules//vpc" }\ninputs = {\n  cidr = get_env("CIDR", "10.9.9.9/32")\n  name = get_env("NAME")\n}\n',
    )
    db, _ = _sync(root, tmp_path)
    attrs = _attrs(db, sid("live/vpc"))
    assert attrs["cidr"][0] == "UNRESOLVED" and attrs["name"][0] == "UNRESOLVED"
    assert "TG_UNEVALUATED_FUNCTION" in _diags(db)
    db2 = tmp_path / "g2.db"
    sync_root(root, db2, tg_env=["CIDR=10.1.1.1/32", "NAME=n1"])
    attrs = _attrs(db2, sid("live/vpc"))
    assert attrs["cidr"] == "10.1.1.1/32" and attrs["name"] == "n1"


def test_runtime_functions_are_never_executed(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    marker = tmp_path / "ran"
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        f"""\
terraform {{ source = "../../modules//vpc" }}
locals {{
  a = run_cmd("touch", "{marker}")
  b = sops_decrypt_file("x.yaml")
  c = get_aws_account_id()
  d = get_aws_caller_identity_arn()
  e = get_aws_caller_identity_user_id()
}}
inputs = {{
  cidr = local.a
  name = "${{local.b}}${{local.c}}${{local.d}}${{local.e}}"
}}
""",
    )
    db, _ = _sync(root, tmp_path)
    assert not marker.exists()
    attrs = _attrs(db, sid("live/vpc"))
    assert attrs["cidr"][0] == "UNRESOLVED" and attrs["name"][0] == "UNRESOLVED"
    msgs = " ".join(_diags(db)["TG_UNEVALUATED_FUNCTION"])
    for fn in ("run_cmd", "sops_decrypt_file", "get_aws_account_id", "get_aws_caller_identity_arn", "get_aws_caller_identity_user_id"):
        assert fn in msgs


def test_unsupported_function_is_a_diagnostic_and_unresolved(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "vpc" / "terragrunt.hcl", 'terraform { source = "../../modules//vpc" }\ninputs = { cidr = frobnicate("a") }\n')
    db, _ = _sync(root, tmp_path)
    assert _attrs(db, sid("live/vpc"))["cidr"][0] == "UNRESOLVED"
    assert any("frobnicate" in m for m in _diags(db)["TG_UNEVALUATED_FUNCTION"])


def test_unresolved_choice_is_never_guessed(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        'terraform { source = "../../modules//vpc" }\ninputs = { cidr = get_env("X") == "a" ? "1.1.1.1/32" : "2.2.2.2/32" }\n',
    )
    db, _ = _sync(root, tmp_path)
    assert _attrs(db, sid("live/vpc"))["cidr"][0] == "UNRESOLVED"


# --------------------------------------------------------------- includes


def _includes_repo(tmp_path: Path, child_inputs: str, parent_inputs: str, strategy: str = "") -> Path:
    root = _repo(tmp_path)
    _w(root / "live" / "root.hcl", f'inputs = {parent_inputs}\n')
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        f'include "root" {{\n  path = find_in_parent_folders("root.hcl")\n{strategy}}}\nterraform {{ source = "../../modules//vpc" }}\ninputs = {child_inputs}\n',
    )
    return root


def test_include_merge_shallow_child_wins(tmp_path: Path) -> None:
    root = _includes_repo(tmp_path, '{ cidr = "child" }', '{ cidr = "parent", name = "from-parent" }')
    db, _ = _sync(root, tmp_path)
    attrs = _attrs(db, sid("live/vpc"))
    assert attrs["cidr"] == "child" and attrs["name"] == "from-parent"


def test_include_merge_no_merge_drops_parent(tmp_path: Path) -> None:
    root = _includes_repo(tmp_path, '{ cidr = "child" }', '{ name = "from-parent" }', '  merge_strategy = "no_merge"\n')
    db, _ = _sync(root, tmp_path)
    attrs = _attrs(db, sid("live/vpc"))
    assert attrs["cidr"] == "child" and "name" not in attrs


def test_include_merge_deep_merges_maps(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "vpc" / "main.tf", VPC_MODULE + 'variable "tags" {\n  type = map(string)\n}\n')
    _w(root / "live" / "root.hcl", 'inputs = { tags = { a = "1", b = "2" } }\n')
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        'include "root" {\n  path = find_in_parent_folders("root.hcl")\n  merge_strategy = "deep"\n}\nterraform { source = "../../modules//vpc" }\ninputs = { cidr = "c", tags = { b = "20", c = "3" } }\n',
    )
    db, _ = _sync(root, tmp_path)
    attrs = _attrs(db, sid("live/vpc"))
    assert (attrs["tags.a"], attrs["tags.b"], attrs["tags.c"]) == ("1", "20", "3")


def test_legacy_unnamed_include_and_multiple_named_includes(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "root.hcl", 'locals { r = "us-west-2" }\ninputs = { name = "root-name" }\n')
    _w(root / "live" / "common.hcl", 'locals { c = "10.5.0.0/16" }\ninputs = { cidr = local.c }\n')
    _w(
        root / "live" / "legacy" / "terragrunt.hcl",
        'include {\n  path = find_in_parent_folders("root.hcl")\n  expose = true\n}\nterraform { source = "../../modules//vpc" }\ninputs = { cidr = include.locals.r }\n',
    )
    _w(
        root / "live" / "multi" / "terragrunt.hcl",
        'include "root" {\n  path = "${get_terragrunt_dir()}/../root.hcl"\n}\ninclude "common" {\n  path = "${get_terragrunt_dir()}/../common.hcl"\n  expose = true\n}\nterraform { source = "../../modules//vpc" }\ninputs = { db_password = "x", name = include.common.locals.c }\n',
    )
    db, _ = _sync(root, tmp_path)
    assert _attrs(db, sid("live/legacy"))["cidr"] == "us-west-2"
    multi = _attrs(db, sid("live/multi"))
    assert multi["cidr"] == "10.5.0.0/16" and multi["name"] == "10.5.0.0/16"


def test_missing_include_is_a_diagnostic_and_inputs_become_possible(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        'include "root" { path = "nope.hcl" }\nterraform { source = "../../modules//vpc" }\ninputs = { cidr = "c" }\n',
    )
    db, _ = _sync(root, tmp_path)
    assert "TG_INCLUDE_NOT_FOUND" in _diags(db)
    assert "module.stack_live__vpc" in _ids(db)


# --------------------------------------------------------------- sources


def test_source_parsing_forms() -> None:
    p = tg_source.parse_source("git::ssh://git@github.com/org/infra.git//modules/vpc?ref=v1.2.3")
    assert (p.kind, p.subdir, p.ref) == ("git", "modules/vpc", "v1.2.3")
    p = tg_source.parse_source("git@github.com:org/infra.git//modules/vpc?ref=v1")
    assert (p.kind, p.subdir, p.ref, p.base) == ("git", "modules/vpc", "v1", "git@github.com:org/infra.git")
    p = tg_source.parse_source("tfr:///terraform-aws-modules/vpc/aws?version=5.0.0")
    assert p.kind == "tfr"
    p = tg_source.parse_source("https://example.com/mods.zip//sub")
    assert (p.kind, p.subdir) == ("remote", "sub")
    p = tg_source.parse_source("../../modules//vpc")
    assert (p.kind, p.base, p.subdir) == ("local", "../../modules", "vpc")
    assert tg_source.normalize_remote("git::ssh://git@github.com/org/infra.git") == tg_source.normalize_remote("git@github.com:org/infra.git")
    assert tg_source.normalize_remote("https://github.com/org/infra") == tg_source.normalize_remote("git@github.com:org/infra.git")


def _checkout(tmp_path: Path) -> Path:
    """A plain module checkout (no .git: nothing about a checkout's git state is ever read)."""
    co = tmp_path / "checkout"
    _w(co / "modules" / "vpc" / "main.tf", VPC_MODULE)
    return co


def _remote_stack(root: Path, source: str) -> None:
    _w(root / "live" / "vpc" / "terragrunt.hcl", f'terraform {{ source = "{source}" }}\ninputs = {{ cidr = "10.0.0.0/16" }}\n')


def test_exact_mapping_follows_the_pinned_ref_normally(tmp_path: Path) -> None:
    co = _checkout(tmp_path)
    root = tmp_path / "live-repo"
    _remote_stack(root, "git::ssh://git@github.com/org/infra.git//modules/vpc?ref=v1.0.0")
    db, _ = _sync(root, tmp_path, module_sources=[f"git::ssh://git@github.com/org/infra.git@v1.0.0={co}"])
    assert "module.stack_live__vpc.aws_vpc.main" in _ids(db)
    assert "REMOTE_MODULE" not in _diags(db)
    assert _attrs(db, "module.stack_live__vpc.aws_vpc.main")["cidr_block"] == "10.0.0.0/16"


def test_substitute_mapping_records_the_requested_ref_and_the_mapping(tmp_path: Path) -> None:
    co = _checkout(tmp_path)
    root = tmp_path / "live-repo"
    _remote_stack(root, "git::ssh://git@github.com/org/infra.git//modules/vpc?ref=v1.0.0")
    db, _ = _sync(root, tmp_path, module_sources=[f"git::ssh://git@github.com/org/infra.git={co}"])
    assert "module.stack_live__vpc.aws_vpc.main" in _ids(db)
    conn = store.connect(db)
    try:
        meta = show(conn, "module.stack_live__vpc")["stack"]
    finally:
        conn.close()
    assert meta["ref"] == "v1.0.0" and meta["substitute"] == "substitute checkout for ref v1.0.0"
    assert meta["mapping"]["kind"] == "substitute" and meta["mapping"]["requested_ref"] == "v1.0.0"
    assert meta["source"] == "git::ssh://git@github.com/org/infra.git//modules/vpc?ref=v1.0.0"  # scrubbed original form
    assert meta["source_normalized"] == "github.com/org/infra//modules/vpc?ref=v1.0.0"


def test_scp_style_source_maps_through_https_prefix(tmp_path: Path) -> None:
    co = _checkout(tmp_path)
    root = tmp_path / "live-repo"
    _remote_stack(root, "git@github.com:org/infra.git//modules/vpc?ref=v1.0.0")
    db, _ = _sync(root, tmp_path, module_sources=[f"https://github.com/org/infra={co}"])
    assert "module.stack_live__vpc.aws_vpc.main" in _ids(db)


def test_exact_mapping_for_another_ref_is_a_gap(tmp_path: Path) -> None:
    co = _checkout(tmp_path)
    root = tmp_path / "live-repo"
    _remote_stack(root, "git::ssh://git@github.com/org/infra.git//modules/vpc?ref=v1.0.0")
    db, _ = _sync(root, tmp_path, module_sources=[f"git::ssh://git@github.com/org/infra.git@v0.9.0={co}"])
    assert "REMOTE_MODULE" in _diags(db) and "module.stack_live__vpc.aws_vpc.main" not in _ids(db)


def test_unmapped_remote_source_is_a_gap_and_dependents_are_possible(tmp_path: Path) -> None:
    root = tmp_path / "live-repo"
    _remote_stack(root, "git::ssh://git@github.com/org/infra.git//modules/vpc?ref=v1.0.0")
    db, _ = _sync(root, tmp_path)
    assert "REMOTE_MODULE" in _diags(db)
    assert "module.stack_live__vpc" in _ids(db)
    conn = store.connect(db)
    try:
        node = next(r for r in store.load_nodes(conn) if r["id"] == "module.stack_live__vpc")
        assert json.loads(node["attrs_json"])["remote"] is True
    finally:
        conn.close()


def test_mapped_checkout_is_read_but_unmapped_siblings_are_not(tmp_path: Path) -> None:
    co = _checkout(tmp_path)
    _w(co / "modules" / "vpc" / "extra.tf", 'module "outside" {\n  source = "../../../elsewhere"\n}\n')
    _w(tmp_path / "elsewhere" / "main.tf", 'resource "aws_x" "never_read" {}\n')
    root = tmp_path / "live-repo"
    _remote_stack(root, "git::ssh://git@github.com/org/infra.git//modules/vpc")
    db, _ = _sync(root, tmp_path, module_sources=[f"git::ssh://git@github.com/org/infra.git={co}"])
    assert not any("never_read" in i for i in _ids(db))
    assert "MODULE_OUTSIDE_REPO" in _diags(db)


def test_local_source_outside_repo_is_not_followed(tmp_path: Path) -> None:
    (tmp_path / "outer").mkdir()
    _w(tmp_path / "outer" / "mods" / "main.tf", 'resource "aws_x" "never_read" {}\n')
    root = tmp_path / "outer" / "repo"
    (root / ".git").mkdir(parents=True)
    _w(root / "live" / "terragrunt.hcl", 'terraform { source = "../../mods" }\n')
    db, _ = _sync(root, tmp_path)
    assert not any("never_read" in i for i in _ids(db))
    assert "MODULE_OUTSIDE_REPO" in _diags(db)


# --------------------------------------------------------------- dependencies


def _dep_repo(tmp_path: Path, app_inputs: str = "{ vpc_id = dependency.vpc.outputs.fixed }") -> Path:
    root = _repo(tmp_path)
    _w(root / "live" / "vpc" / "terragrunt.hcl", 'terraform { source = "../../modules//vpc" }\ninputs = { cidr = "10.0.0.0/16" }\n')
    _w(
        root / "live" / "app" / "terragrunt.hcl",
        f'terraform {{ source = "../../modules//app" }}\ndependency "vpc" {{\n  config_path = "../vpc"\n  mock_outputs = {{ fixed = "MOCK-VALUE", vpc_id = "vpc-mock" }}\n}}\ninputs = {app_inputs}\n',
    )
    return root


def test_dependency_edge_and_output_resolves_through_target_stack(tmp_path: Path) -> None:
    root = _dep_repo(tmp_path)
    db, _ = _sync(root, tmp_path)
    assert (sid("live/app"), sid("live/vpc"), "DEPENDS_ON") in _edges(db)
    assert _attrs(db, sid("live/app"))["vpc_id"] == "static-value"
    # the resource inside the dependent stack sees the resolved value through the variable
    assert _attrs(db, f"{sid('live/app')}.aws_security_group.app")["vpc_id"] == "static-value"


def test_mock_outputs_are_never_the_resolved_value(tmp_path: Path) -> None:
    root = _dep_repo(tmp_path, "{ vpc_id = dependency.vpc.outputs.vpc_id }")
    db, _ = _sync(root, tmp_path)
    value = _attrs(db, sid("live/app"))["vpc_id"]
    assert value[0] == "UNRESOLVED"
    assert "vpc-mock" not in json.dumps(value)
    assert "vpc-mock" not in sqlite3.connect(db).execute("select group_concat(attrs_json) from nodes").fetchone()[0]  # not even stored


def test_dependency_output_inside_composites_and_traversals(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "app" / "main.tf", APP_MODULE + 'variable "extra" {}\n')
    _w(root / "live" / "vpc" / "terragrunt.hcl", 'terraform { source = "../../modules//vpc" }\ninputs = { cidr = "10.0.0.0/16" }\n')
    _w(
        root / "live" / "app" / "terragrunt.hcl",
        'terraform { source = "../../modules//app" }\ndependency "vpc" { config_path = "../vpc" }\ninputs = {\n  vpc_id = dependency.vpc.outputs.cidr\n  extra  = { id = dependency.vpc.outputs.fixed, list = [dependency.vpc.outputs.cidr] }\n  port   = length(dependency.vpc.outputs.fixed)\n}\n',
    )
    db, _ = _sync(root, tmp_path)
    attrs = _attrs(db, sid("live/app"))
    assert attrs["vpc_id"] == "10.0.0.0/16"
    assert attrs["extra.id"] == "static-value" and attrs["extra.list"] == ["10.0.0.0/16"]
    assert attrs["port"][0] == "UNRESOLVED"  # a function over a dependency output is never guessed


def test_dependency_target_missing_and_dependencies_paths(tmp_path: Path) -> None:
    root = _dep_repo(tmp_path)
    _w(
        root / "live" / "other" / "terragrunt.hcl",
        'terraform { source = "../../modules//vpc" }\ndependencies { paths = ["../vpc", "../ghost"] }\ndependency "gone" { config_path = "../nowhere" }\ninputs = { cidr = "1.1.1.1/32" }\n',
    )
    db, _ = _sync(root, tmp_path)
    edges = _edges(db)
    assert (sid("live/other"), sid("live/vpc"), "DEPENDS_ON") in edges
    assert not any(e[1].endswith("ghost") for e in edges)
    assert len(_diags(db)["TG_DEPENDENCY_MISSING"]) == 2


def test_dependency_cycles_terminate(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _w(root / "m" / "main.tf", 'variable "in" {}\noutput "out" { value = var.in }\nresource "aws_x" "y" { v = var.in }\n')
    for a, b in (("a", "b"), ("b", "a")):
        _w(
            root / "live" / a / "terragrunt.hcl",
            f'terraform {{ source = "../../m" }}\ndependency "o" {{ config_path = "../{b}" }}\ninputs = {{ in = dependency.o.outputs.out }}\n',
        )
    db, _ = _sync(root, tmp_path)
    assert _attrs(db, sid("live/a"))["in"][0] == "UNRESOLVED"
    conn = store.connect(db)
    try:
        assert query(conn, QuerySpec(kind="resource"))
    finally:
        conn.close()


# --------------------------------------------------------------- generate, var files, secrets


def test_generate_block_is_a_diagnostic_and_its_contents_are_never_evaluated(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "live" / "root.hcl",
        'locals { region = "eu-west-1" }\ngenerate "provider" {\n  path = "provider.tf"\n  if_exists = "overwrite_terragrunt"\n  contents = <<-EOF\n    provider "aws" {\n      region = "${local.region}"\n    }\n  EOF\n}\n',
    )
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        'include "root" { path = find_in_parent_folders("root.hcl") }\nterraform { source = "../../modules//vpc" }\ninputs = { cidr = "1.1.1.1/32" }\n',
    )
    db, _ = _sync(root, tmp_path)
    assert f"{sid('live/vpc')}.provider.aws" not in _ids(db)  # the generated provider is not simulated
    assert "TG_GENERATE" in _diags(db)
    # contents are never evaluated as module code; only allowlisted provider metadata is read, and only into the stack node
    rows = sqlite3.connect(db).execute("select id from nodes where attrs_json like '%eu-west-1%'").fetchall()
    assert rows == [(sid("live/vpc"),)]


def test_generate_keeps_the_modules_own_file_parsed_but_possible(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "vpc" / "provider.tf", 'provider "aws" {\n  region = "module-region"\n}\n')
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        'terraform { source = "../../modules//vpc" }\ninputs = { cidr = "1.1.1.1/32" }\ngenerate "p" {\n  path = "provider.tf"\n  if_exists = "overwrite"\n  contents = "x"\n}\n',
    )
    db, _ = _sync(root, tmp_path)
    assert _attrs(db, f"{sid('live/vpc')}.provider.aws")["region"] == "module-region"  # still parsed, not replaced
    conn = store.connect(db)
    try:
        rows = {r.base: r for r in query(conn, QuerySpec(kind="provider")) if r.base.startswith(sid("live/vpc"))}
        vpc = [r for r in query(conn, QuerySpec(type="aws_vpc")) if r.base.startswith(sid("live/vpc"))]
    finally:
        conn.close()
    assert [r.match for r in rows.values()] == ["possible"]
    assert [r.match for r in vpc] == ["yes"]  # main.tf is not what the block writes


def test_remote_state_is_recorded_not_followed(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        'terraform { source = "../../modules//vpc" }\ninputs = { cidr = "1.1.1.1/32" }\nremote_state {\n  backend = "s3"\n  config = { bucket = "b", key = "k", secret_key = "SECRETKEY123" }\n}\n',
    )
    db, _ = _sync(root, tmp_path)
    conn = store.connect(db)
    try:
        payload = show(conn, sid("live/vpc"))
    finally:
        conn.close()
    assert payload["stack"]["remote_state"]["backend"] == "s3"
    assert "SECRETKEY123" not in sqlite3.connect(db).execute("select group_concat(attrs_json) from nodes").fetchone()[0]


def test_extra_arguments_var_file_is_an_unsupported_override_and_is_never_read(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "vpc" / "extra.tfvars", 'cidr = "192.168.0.0/16"\n')
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        'terraform {\n  source = "../../modules//vpc"\n  extra_arguments "vf" {\n    commands = ["apply", "plan"]\n    arguments = ["-var-file=${get_terragrunt_dir()}/extra.tfvars"]\n  }\n}\ninputs = { cidr = "10.0.0.0/16", name = "n" }\n',
    )
    db, _ = _sync(root, tmp_path)
    attrs = _attrs(db, sid("live/vpc"))
    # every variable the file could set is UNRESOLVED, including one with a module default that looks certain
    assert attrs["cidr"][0] == "UNRESOLVED" and attrs["name"][0] == "UNRESOLVED"
    assert "TG_UNSUPPORTED_OVERRIDE" in _diags(db)
    assert "192.168" not in sqlite3.connect(db).execute("select group_concat(attrs_json) from nodes").fetchone()[0]


def test_var_flag_and_tf_var_env_make_only_those_variables_unresolved(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        'terraform {\n  source = "../../modules//vpc"\n  extra_arguments "a" {\n    commands = ["apply"]\n    arguments = ["-var", "name=other"]\n    env_vars = { TF_VAR_cidr = "9.9.9.9/32", UNRELATED = "x" }\n  }\n}\ninputs = { cidr = "10.0.0.0/16", name = "n" }\n',
    )
    db, _ = _sync(root, tmp_path)
    attrs = _attrs(db, sid("live/vpc"))
    assert attrs["cidr"][0] == "UNRESOLVED" and attrs["name"][0] == "UNRESOLVED"
    assert "9.9.9.9" not in sqlite3.connect(db).execute("select group_concat(attrs_json) from nodes").fetchone()[0]


def test_read_tfvars_file_is_not_evaluated(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "vpc" / "x.tfvars", 'cidr = "192.168.0.0/16"\n')
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        'terraform { source = "../../modules//vpc" }\ninputs = read_tfvars_file("x.tfvars")\n',
    )
    db, _ = _sync(root, tmp_path)
    assert "TG_UNEVALUATED_FUNCTION" in _diags(db)
    assert "192.168" not in sqlite3.connect(db).execute("select group_concat(attrs_json) from nodes").fetchone()[0]


def test_sensitive_inputs_never_reach_sqlite(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "vpc" / "main.tf", VPC_MODULE + 'variable "api_key" {\n  sensitive = true\n}\n')
    _w(root / "live" / "vpc" / "extra.tfvars", 'api_key = "VARFILE-SECRET-9"\n')
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        'terraform {\n  source = "../../modules//vpc"\n  extra_arguments "vf" {\n    commands = ["apply"]\n    required_var_files = ["extra.tfvars"]\n  }\n}\ninputs = {\n  cidr = "10.0.0.0/16"\n  db_password = "HUNTER2-SECRET"\n  name = { token_name = "TOKEN-VALUE-1" }\n  not_declared_secret = "UNDECLARED-SECRET"\n}\n',
    )
    db, _ = _sync(root, tmp_path)
    blob = "".join(
        str(row)
        for table in ("nodes", "edges", "diagnostics", "meta", "files")
        for row in sqlite3.connect(db).execute(f"select * from {table}")
    )
    for secret in ("HUNTER2-SECRET", "TOKEN-VALUE-1", "VARFILE-SECRET-9", "UNDECLARED-SECRET"):
        assert secret not in blob
    attrs = _attrs(db, sid("live/vpc"))
    # the resolver never guesses a redacted value (blocker contract): it reads back as UNRESOLVED
    assert attrs["db_password"] == ("UNRESOLVED", "redacted value") and attrs["api_key"] == ("UNRESOLVED", "redacted value")
    raw = json.loads(sqlite3.connect(db).execute("select attrs_json from nodes where id = ?", (sid("live/vpc"),)).fetchone()[0])
    assert str(raw["db_password"]).startswith("<redacted>") and str(raw["api_key"]).startswith("<redacted>")


def test_sensitive_mock_outputs_and_secret_env_are_redacted(tmp_path: Path) -> None:
    root = _dep_repo(tmp_path)
    _w(
        root / "live" / "app" / "terragrunt.hcl",
        'terraform { source = "../../modules//app" }\ndependency "vpc" {\n  config_path = "../vpc"\n  mock_outputs = { password = "MOCK-PW-777" }\n}\ninputs = { vpc_id = "x" }\n',
    )
    db, _ = _sync(root, tmp_path)
    blob = str(list(sqlite3.connect(db).execute("select * from nodes")))
    assert "MOCK-PW-777" not in blob


# --------------------------------------------------------------- incremental sync


def _env_repo(tmp_path: Path, n: int = 3) -> Path:
    root = _repo(tmp_path)
    _w(root / "live" / "env.hcl", 'locals { cidr = "10.0.0.0/16" }\n')
    _w(root / "live" / "root.hcl", 'locals { env = read_terragrunt_config(find_in_parent_folders("env.hcl")) }\ninputs = { cidr = local.env.locals.cidr }\n')
    for i in range(n):
        _w(
            root / "live" / f"s{i}" / "terragrunt.hcl",
            f'include "root" {{ path = find_in_parent_folders("root.hcl") }}\nterraform {{ source = "../../modules//vpc" }}\ninputs = {{ name = "stack-{i}" }}\n',
        )
    return root


def test_resync_unchanged_reparses_nothing(tmp_path: Path) -> None:
    root = _env_repo(tmp_path)
    db, first = _sync(root, tmp_path)
    second = sync_root(root, db)
    assert second["files_parsed"] == 0
    assert (second["nodes"], second["edges"], second["diagnostics"]) == (first["nodes"], first["edges"], first["diagnostics"])


def test_editing_one_stack_reparses_only_that_stack(tmp_path: Path) -> None:
    root = _env_repo(tmp_path)
    db, _ = _sync(root, tmp_path)
    _w(
        root / "live" / "s1" / "terragrunt.hcl",
        'include "root" { path = find_in_parent_folders("root.hcl") }\nterraform { source = "../../modules//vpc" }\ninputs = { name = "renamed" }\n',
    )
    again = sync_root(root, db)
    assert again["files_parsed"] == 1
    assert _attrs(db, sid("live/s1"))["name"] == "renamed"
    assert _attrs(db, sid("live/s0"))["name"] == "stack-0"


def test_editing_a_shared_env_file_reparses_every_dependent_stack(tmp_path: Path) -> None:
    root = _env_repo(tmp_path, 4)
    db, _ = _sync(root, tmp_path)
    _w(root / "live" / "env.hcl", 'locals { cidr = "10.9.0.0/16" }\n')
    again = sync_root(root, db)
    assert again["files_parsed"] == 4
    for i in range(4):
        assert _attrs(db, sid(f"live/s{i}"))["cidr"] == "10.9.0.0/16"


def test_editing_the_included_root_reparses_dependents(tmp_path: Path) -> None:
    root = _env_repo(tmp_path)
    db, _ = _sync(root, tmp_path)
    _w(root / "live" / "root.hcl", 'inputs = { cidr = "7.7.7.7/32" }\n')
    sync_root(root, db)
    assert _attrs(db, sid("live/s2"))["cidr"] == "7.7.7.7/32"


def test_a_closer_parent_file_appearing_changes_find_in_parent_folders(tmp_path: Path) -> None:
    root = _env_repo(tmp_path, 2)
    db, _ = _sync(root, tmp_path)
    _w(root / "live" / "s0" / "env.hcl", 'locals { cidr = "5.5.5.5/32" }\n')
    # s0 reads env.hcl via find_in_parent_folders from the PARENT of s0, so s0/env.hcl is not found
    sync_root(root, db)
    assert _attrs(db, sid("live/s0"))["cidr"] == "10.0.0.0/16"
    _w(root / "live" / "s0" / "terragrunt.hcl", 'include "root" { path = find_in_parent_folders("root.hcl") }\nterraform { source = "../../modules//vpc" }\ninputs = { name = "x" }\n')
    _w(root / "live" / "s1" / "sub" / "x.txt", "")
    _w(root / "live" / "env2.hcl", 'locals { cidr = "6.6.6.6/32" }\n')
    sync_root(root, db)
    _w(root / "live" / "s0" / "terragrunt.hcl", 'include "root" { path = find_in_parent_folders("root.hcl") }\nterraform { source = "../../modules//vpc" }\ninputs = { name = "y" }\n')
    sync_root(root, db)
    assert _attrs(db, sid("live/s0"))["name"] == "y"


def test_new_nearer_probe_target_invalidates_cached_lookup(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "env.hcl", 'locals { v = "10.0.0.0/16" }\n')
    _w(
        root / "live" / "a" / "vpc" / "terragrunt.hcl",
        'locals { e = read_terragrunt_config(find_in_parent_folders("env.hcl")) }\nterraform { source = "../../../modules//vpc" }\ninputs = { cidr = local.e.locals.v }\n',
    )
    db, _ = _sync(root, tmp_path)
    assert _attrs(db, sid("live/a/vpc"))["cidr"] == "10.0.0.0/16"
    _w(root / "live" / "a" / "env.hcl", 'locals { v = "10.2.0.0/16" }\n')  # nearer file appears
    again = sync_root(root, db)
    assert again["files_parsed"] == 1
    assert _attrs(db, sid("live/a/vpc"))["cidr"] == "10.2.0.0/16"


def test_module_variable_change_reparses_stack_and_resolution(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "vpc" / "terragrunt.hcl", 'terraform { source = "../../modules//vpc" }\ninputs = { cidr = "1.1.1.1/32", extra = "x" }\n')
    db, _ = _sync(root, tmp_path)
    assert "extra" not in _attrs(db, sid("live/vpc"))
    _w(root / "modules" / "vpc" / "main.tf", VPC_MODULE + 'variable "extra" {}\n')
    sync_root(root, db)
    assert _attrs(db, sid("live/vpc"))["extra"] == "x"


def test_removing_a_stack_removes_its_nodes_and_diagnostics(tmp_path: Path) -> None:
    root = _env_repo(tmp_path)
    db, _ = _sync(root, tmp_path)
    (root / "live" / "s2" / "terragrunt.hcl").unlink()
    sync_root(root, db)
    assert not any(i.startswith(sid("live/s2")) for i in _ids(db))


def test_changed_options_reevaluate(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "vpc" / "terragrunt.hcl", 'terraform { source = "../../modules//vpc" }\ninputs = { cidr = get_env("C") }\n')
    db, _ = _sync(root, tmp_path)
    assert _attrs(db, sid("live/vpc"))["cidr"][0] == "UNRESOLVED"
    sync_root(root, db, tg_env=["C=9.9.9.9/32"])
    assert _attrs(db, sid("live/vpc"))["cidr"] == "9.9.9.9/32"
    sync_root(root, db)
    assert _attrs(db, sid("live/vpc"))["cidr"][0] == "UNRESOLVED"


def test_staleness_tracks_hcl_files(tmp_path: Path) -> None:
    root = _env_repo(tmp_path)
    db, _ = _sync(root, tmp_path)
    conn = store.connect(db)
    try:
        assert store.is_stale(conn, root) == []
        _w(root / "live" / "env.hcl", 'locals { cidr = "1.2.3.4/32" }\n')
        assert store.is_stale(conn, root) == ["live/env.hcl"]
        sync_root(root, db)
        _w(root / "live" / "fresh" / "terragrunt.hcl", 'inputs = {}\n')
        assert "live/fresh/terragrunt.hcl" in store.is_stale(conn, root)
    finally:
        conn.close()


# --------------------------------------------------------------- resolver contract


def test_escaped_template_is_a_literal() -> None:
    node = store.NodeRecord("x", "resource", "t", "n", "", "f", 1, 1, {})
    resolver = values.ValueResolver({})
    assert resolver.resolve(node, "arn:aws:s3:::b/$${aws:username}/*").values == ("arn:aws:s3:::b/${aws:username}/*",)
    assert resolver.resolve(node, "a-${\"b\"}-$${c}").values == ("a-b-${c}",)


def test_unresolved_marker_function_is_unresolved_with_reason() -> None:
    node = store.NodeRecord("x", "resource", "t", "n", "", "f", 1, 1, {})
    result = values.ValueResolver({}).resolve(node, '${tg_unresolved("because")}')
    assert result.unresolved and result.reason == "because"


def test_serialize_round_trips_unknowns_and_dependency_refs() -> None:
    value = {"a": values.Unknown("env"), "b": [values.DepRef("stack_x", "module.stack_x.out")], "c": "has ${brace}"}
    out = terragrunt.serialize(value)
    assert out["b"] == ["${module.stack_x.out}"]
    assert out["c"] == "has $${brace}"
    assert out["a"] == '${tg_unresolved("env")}'


# --------------------------------------------------------------- performance (small, bounded)


def test_many_stacks_sharing_one_module_sync_quickly(tmp_path: Path) -> None:
    root = tmp_path / "r"
    body = "\n".join(f'resource "aws_s3_bucket" "b{i}" {{\n  bucket = "${{var.prefix}}-{i}"\n}}\n' for i in range(20))
    _w(root / "modules" / "m" / "main.tf", 'variable "prefix" {}\n' + body)
    _w(root / "live" / "root.hcl", 'locals { acct = read_terragrunt_config(find_in_parent_folders("acct.hcl")) }\ninputs = { prefix = local.acct.locals.p }\n')
    _w(root / "live" / "acct.hcl", 'locals { p = "pfx" }\n')
    for i in range(60):
        _w(
            root / "live" / f"s{i:03d}" / "terragrunt.hcl",
            'include "root" { path = find_in_parent_folders("root.hcl") }\nterraform { source = "../../modules//m" }\n',
        )
    start = time.monotonic()
    db, summary = _sync(root, tmp_path)
    elapsed = time.monotonic() - start
    assert summary["stacks"] == 60
    assert summary["nodes"] >= 60 * 21
    assert elapsed < 30
    assert _attrs(db, sid("live/s059") + ".aws_s3_bucket.b3")["bucket"] == "pfx-3"


def test_an_evaluator_crash_still_yields_a_stack_node(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "vpc" / "terragrunt.hcl", 'terraform { source = "../../modules//vpc" }\n')

    def boom(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(terragrunt, "build_stack", boom)
    db, _ = _sync(root, tmp_path)
    assert "module.stack_live__vpc" in _ids(db)
    assert any("RuntimeError" in m for m in _diags(db)["TG_UNSUPPORTED"])


def test_self_reading_config_terminates(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "a.hcl", 'locals { x = read_terragrunt_config("b.hcl") }\n')
    _w(root / "live" / "b.hcl", 'locals { x = read_terragrunt_config("a.hcl") }\n')
    _w(
        root / "live" / "vpc" / "terragrunt.hcl",
        'locals { a = read_terragrunt_config("../a.hcl") }\nterraform { source = "../../modules//vpc" }\ninputs = { cidr = "10.0.0.0/16" }\n',
    )
    db, _ = _sync(root, tmp_path)
    assert _attrs(db, sid("live/vpc"))["cidr"] == "10.0.0.0/16"


def test_overlay_tf_files_in_the_stack_directory_join_the_module(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "vpc" / "terragrunt.hcl", 'terraform { source = "../../modules//vpc" }\ninputs = { cidr = "10.0.0.0/16" }\n')
    _w(root / "live" / "vpc" / "extra.tf", 'resource "aws_s3_bucket" "overlay" { bucket = "o" }\n')
    db, _ = _sync(root, tmp_path)
    assert f"{sid('live/vpc')}.aws_s3_bucket.overlay" in _ids(db)
    conn = store.connect(db)
    try:
        assert store.is_stale(conn, root) == []
    finally:
        conn.close()


def test_stack_at_the_sync_root(tmp_path: Path) -> None:
    root = tmp_path / "unit"
    _w(root / "main.tf", 'variable "n" {}\nresource "aws_x" "y" { name = var.n }\n')
    _w(root / "terragrunt.hcl", 'inputs = { n = "rooted" }\n')
    db, summary = _sync(root, tmp_path)
    assert summary["stacks"] == 1
    assert _attrs(db, "module.stack__.aws_x.y")["name"] == "rooted"
    conn = store.connect(db)
    try:
        assert terragrunt.translate_alias(conn, "stack..") == "module.stack__"
    finally:
        conn.close()


def test_syncing_a_subdirectory_reads_up_to_the_repo_boundary_only(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    _w(repo / "root.hcl", 'locals { cidr = "10.7.0.0/16" }\n')
    _w(repo / "modules" / "vpc" / "main.tf", VPC_MODULE)
    _w(tmp_path / "root.hcl", 'locals { cidr = "OUTSIDE" }\n')
    _w(
        repo / "live" / "vpc" / "terragrunt.hcl",
        'locals { r = read_terragrunt_config(find_in_parent_folders("root.hcl")) }\nterraform { source = "../../modules//vpc" }\ninputs = { cidr = local.r.locals.cidr }\n',
    )
    db, _ = _sync(repo / "live", tmp_path)
    assert _attrs(db, sid("vpc"))["cidr"] == "10.7.0.0/16"
    assert f"{sid('vpc')}.aws_vpc.main" in _ids(db)
