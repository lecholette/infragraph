"""Regression tests for the Terragrunt review fixes (fail-open includes, boundary reads, DoS, secrets)."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import store, terragrunt, tg_source
from infragraph_slicer.query import show
from infragraph_slicer.tf_extractor import sync_root

BUCKET_MODULE = """\
variable "x" { default = "d" }
variable "a" { default = "defA" }
resource "aws_s3_bucket" "b" {
  bucket = var.x
  tags   = { a = var.a }
}
"""


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _repo(tmp_path: Path, module: str = BUCKET_MODULE) -> Path:
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    _w(root / "mod" / "main.tf", module)
    return root


def _stack(root: Path, body: str, name: str = "a") -> None:
    _w(root / "live" / name / "terragrunt.hcl", f'terraform {{ source = "../../mod" }}\n{body}\n')


def _sync(root: Path, tmp_path: Path, **kw: Any) -> Path:
    db = tmp_path / "g.db"
    sync_root(root, db, **kw)
    return db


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


def _bucket(db: Path, name: str = "a") -> Any:
    return _attrs(db, f"module.stack_live__{name}.aws_s3_bucket.b").get("bucket")


def _is_unresolved(value: Any) -> bool:
    return isinstance(value, tuple) and value[0] == "UNRESOLVED"


def _diags(db: Path) -> dict[str, list[str]]:
    conn = store.connect(db)
    try:
        out: dict[str, list[str]] = {}
        for d in store.load_diagnostics(conn):
            out.setdefault(str(d["code"]), []).append(str(d["message"]))
        return out
    finally:
        conn.close()


def _dump(db: Path) -> str:
    conn = sqlite3.connect(db)
    try:
        return "\n".join("|".join(str(c) for c in row) for t in ("nodes", "files", "diagnostics") for row in conn.execute(f"SELECT * FROM {t}"))
    finally:
        conn.close()


# ------------------------------------------------------------ includes that cannot be applied


def test_missing_include_without_child_inputs_is_unresolved(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _stack(root, 'include "root" { path = find_in_parent_folders("root.hcl") }')
    assert _is_unresolved(_bucket(_sync(root, tmp_path)))


def test_unparseable_parent_is_unresolved(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "root.hcl", "inputs = {{{ broken")
    _stack(root, 'include "root" { path = find_in_parent_folders("root.hcl") }\ninputs = { a = "child" }')
    db = _sync(root, tmp_path)
    assert _is_unresolved(_bucket(db))


def test_one_missing_include_taints_the_other_parents_values(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "p1.hcl", 'inputs = { x = "p1" }\n')
    _stack(
        root,
        'include "p1" { path = "${get_repo_root()}/p1.hcl" }\ninclude "p2" { path = "${get_repo_root()}/missing.hcl" }',
    )
    assert _is_unresolved(_bucket(_sync(root, tmp_path)))


# ------------------------------------------------------------ configs that failed to load


def test_try_does_not_fall_back_when_the_read_config_did_not_parse(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "env.hcl", 'locals = {{{ region = "eu-west-1"')
    _stack(
        root,
        'locals { env = read_terragrunt_config("${get_repo_root()}/live/env.hcl") }\n'
        'inputs = { x = try(local.env.locals.region, "us-east-1") }',
    )
    assert _is_unresolved(_bucket(_sync(root, tmp_path)))


def test_try_does_not_fall_back_when_an_exposed_include_did_not_parse(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "root.hcl", 'locals = {{{ region = "eu-west-1"')
    _stack(
        root,
        'include "root" {\n  path   = "${get_repo_root()}/root.hcl"\n  expose = true\n}\n'
        'inputs = { x = try(include.root.locals.region, "us-east-1") }',
    )
    assert _is_unresolved(_bucket(_sync(root, tmp_path)))


# ------------------------------------------------------------ var files


@pytest.mark.parametrize("kind", ["outside", "dotdot", "missing", "unparseable"])
def test_unread_required_var_file_taints_inputs_and_defaults(tmp_path: Path, kind: str) -> None:
    root = _repo(tmp_path)
    outside = tmp_path / "x.tfvars"
    outside.write_text('x = "from-outside"\n')
    target = {
        "outside": "${get_repo_root()}/../x.tfvars",
        "dotdot": "../../../x.tfvars",
        "missing": "${get_repo_root()}/nope.tfvars",
        "unparseable": "${get_repo_root()}/bad.tfvars",
    }[kind]
    _w(root / "bad.tfvars", "x = = =")
    _stack(root, f'terraform {{\n  extra_arguments "v" {{\n    commands = ["apply"]\n    required_var_files = ["{target}"]\n  }}\n}}')
    assert _is_unresolved(_bucket(_sync(root, tmp_path)))


def test_optional_var_file_is_an_unsupported_override_even_when_missing(tmp_path: Path) -> None:
    # var-file precedence is no longer emulated: whether the file exists is not asked, every variable is UNRESOLVED
    root = _repo(tmp_path)
    _stack(root, 'terraform {\n  extra_arguments "v" {\n    commands = ["apply"]\n    optional_var_files = ["${get_repo_root()}/nope.tfvars"]\n  }\n}')
    db = _sync(root, tmp_path)
    assert _is_unresolved(_bucket(db))
    assert "TG_UNSUPPORTED_OVERRIDE" in _diags(db)


# ------------------------------------------------------------ boundary


def test_find_in_parent_folders_cannot_reach_outside_the_boundary(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (tmp_path / "secret.txt").write_text("top secret")
    _stack(root, 'inputs = { x = find_in_parent_folders("../../secret.txt") }')
    db = _sync(root, tmp_path)
    conn = sqlite3.connect(db)
    try:
        assert not [r for r in conn.execute("SELECT path FROM files") if "secret.txt" in r[0]]
        assert "x:" + "../secret.txt" not in _dump(db) and "x:secret.txt" not in _dump(db)
    finally:
        conn.close()
    assert _is_unresolved(_bucket(db))
    assert "TG_OUTSIDE_BOUNDARY" in _diags(db)


def test_symlinked_stack_file_outside_the_boundary_is_not_read(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    evil = _w(tmp_path / "evil" / "evil.hcl", 'inputs = { x = "LEAKED-FROM-OUTSIDE" }\n')
    link = root / "live" / "a" / "terragrunt.hcl"
    link.parent.mkdir(parents=True)
    link.symlink_to(evil)
    db = _sync(root, tmp_path)
    assert "LEAKED-FROM-OUTSIDE" not in _dump(db)
    assert "TG_OUTSIDE_BOUNDARY" in _diags(db)


def test_remote_name_with_dotdot_is_not_mapped(tmp_path: Path) -> None:
    parts = tg_source.require_source("github.com/acme/mods/../../../x")
    assert tg_source.map_remote(parts, (("github.com/acme/mods", tmp_path),)) is None
    assert tg_source.map_remote(tg_source.require_source("github.com/acme/mods//sub"), (("github.com/acme/mods", tmp_path),)) is not None
    assert tg_source.map_remote(tg_source.require_source("github.com/acme/mods//../../x"), (("github.com/acme/mods", tmp_path),)) is None


# ------------------------------------------------------------ generate


def test_unresolved_generate_does_not_erase_the_module_file(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _stack(
        root,
        'generate "m" {\n  path = "main.tf"\n  if_exists = "overwrite"\n  contents = run_cmd("cat", "x.tf")\n}',
    )
    db = _sync(root, tmp_path)
    conn = store.connect(db)
    try:
        ids = {str(r["id"]) for r in store.load_nodes(conn)}
    finally:
        conn.close()
    assert "module.stack_live__a.aws_s3_bucket.b" in ids
    assert "TG_GENERATE" in _diags(db)


# ------------------------------------------------------------ read_terragrunt_config recursion


def test_self_reading_config_terminates_quickly(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    reads = "\n".join(f'  r{i} = read_terragrunt_config("${{get_terragrunt_dir()}}/x.hcl", {{}})' for i in range(6))
    _w(root / "live" / "a" / "x.hcl", f"locals {{\n{reads}\n}}\n")
    _stack(root, 'locals { c = read_terragrunt_config("${get_terragrunt_dir()}/x.hcl") }\ninputs = { x = "ok" }')
    start = time.monotonic()
    db = _sync(root, tmp_path)
    assert time.monotonic() - start < 10
    assert _bucket(db) == "ok"


# ------------------------------------------------------------ include selection


def test_include_functions_without_a_name_are_unresolved_with_several_includes(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "p1.hcl", "")
    _w(root / "p2.hcl", "")
    _stack(
        root,
        'include "p1" { path = "${get_repo_root()}/p1.hcl" }\ninclude "p2" { path = "${get_repo_root()}/p2.hcl" }\n'
        "inputs = { x = path_relative_to_include() }",
    )
    assert _is_unresolved(_bucket(_sync(root, tmp_path)))


# ------------------------------------------------------------ module-source ref policy


def _mapped_repo(tmp_path: Path) -> tuple[Path, Path]:
    co = tmp_path / "checkout"
    _w(co / "modules" / "m" / "main.tf", BUCKET_MODULE)
    root = tmp_path / "live"
    _w(root / "a" / "terragrunt.hcl", 'terraform { source = "git::https://github.com/acme/mods.git//modules/m?ref=v1" }\n')
    return co, root


def _ids(db: Path) -> set[str]:
    conn = store.connect(db)
    try:
        return {str(r["id"]) for r in store.load_nodes(conn)}
    finally:
        conn.close()


def test_exact_mapping_for_another_ref_is_not_used(tmp_path: Path) -> None:
    co, root = _mapped_repo(tmp_path)
    db = _sync(root, tmp_path, module_sources=[f"https://github.com/acme/mods@v2={co}"])
    assert "module.stack_a.aws_s3_bucket.b" not in _ids(db) and "module.stack_a" in _ids(db)
    assert "REMOTE_MODULE" in _diags(db)


def test_exact_mapping_for_the_pinned_ref_is_followed_normally(tmp_path: Path) -> None:
    from infragraph_slicer.query import QuerySpec, query

    co, root = _mapped_repo(tmp_path)
    db = _sync(root, tmp_path, module_sources=[f"https://github.com/acme/mods@v1={co}"])
    assert "module.stack_a.aws_s3_bucket.b" in _ids(db)
    assert "REMOTE_MODULE" not in _diags(db)
    conn = store.connect(db)
    try:
        payload = show(conn, "module.stack_a")
        row = next(iter(query(conn, QuerySpec(type="aws_s3_bucket", where=("bucket=d",)))))
    finally:
        conn.close()
    assert payload["stack"]["mapping"]["kind"] == "exact" and "substitute" not in payload["stack"]
    assert row.match == "yes"


def test_substitute_mapping_is_followed_but_everything_from_it_is_possible(tmp_path: Path) -> None:
    from infragraph_slicer.query import QuerySpec, query

    co, root = _mapped_repo(tmp_path)
    db = _sync(root, tmp_path, module_sources=[f"https://github.com/acme/mods={co}"])
    assert "module.stack_a.aws_s3_bucket.b" in _ids(db)
    conn = store.connect(db)
    try:
        rows = query(conn, QuerySpec(type="aws_s3_bucket", where=("bucket=d",)))
        payload = show(conn, "module.stack_a")
    finally:
        conn.close()
    assert [r.match for r in rows] == ["possible"]
    assert any("substitute checkout for ref v1" in w for r in rows for w in r.why)
    meta = payload["stack"]
    assert meta["substitute"] == "substitute checkout for ref v1"
    assert meta["ref"] == "v1" and meta["mapping"] == {"kind": "substitute", "prefix": "github.com/acme/mods", "ref": None, "requested_ref": "v1"}


def test_longest_prefix_and_exact_beat_a_substitute(tmp_path: Path) -> None:
    co, root = _mapped_repo(tmp_path)
    other = tmp_path / "other"
    _w(other / "modules" / "m" / "main.tf", 'resource "aws_s3_bucket" "other" {}\n')
    db = _sync(root, tmp_path, module_sources=[f"https://github.com/acme/mods={other}", f"https://github.com/acme/mods@v1={co}"])
    assert "module.stack_a.aws_s3_bucket.b" in _ids(db)
    assert not any(i.endswith("aws_s3_bucket.other") for i in _ids(db))


def test_mapped_subdir_cannot_climb_out_of_the_mapping(tmp_path: Path) -> None:
    co = tmp_path / "checkout"
    _w(co / "modules" / "m" / "main.tf", BUCKET_MODULE)
    _w(tmp_path / "secret" / "main.tf", 'resource "aws_s3_bucket" "never_read" {}\n')
    root = tmp_path / "live"
    _w(root / "a" / "terragrunt.hcl", 'terraform { source = "git::https://github.com/acme/mods.git//../secret" }\n')
    db = _sync(root, tmp_path, module_sources=[f"https://github.com/acme/mods={co}"])
    assert not any("never_read" in i for i in _ids(db))
    assert "REMOTE_MODULE" in _diags(db)


# ------------------------------------------------------------ secrets


def test_credentials_in_sources_and_values_never_reach_sqlite(tmp_path: Path) -> None:
    root = _repo(tmp_path, BUCKET_MODULE + 'variable "db_pass" {}\nvariable "access_key" {}\nvariable "dsn" {}\n')
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'terraform { source = "git::https://deploy:ghp_SUPERSECRET123@github.com/acme/mods.git//vpc?ref=v1&sshkey=KEYMATERIAL999" }\n'
        'inputs = { db_pass = "hunter2", access_key = "AKIAXXXX7", dsn = "postgres://u:pw8765@db:5432/x" }\n',
    )
    dump = _dump(_sync(root, tmp_path))
    for secret in ("ghp_SUPERSECRET123", "KEYMATERIAL999", "hunter2", "AKIAXXXX7", "pw8765"):
        assert secret not in dump


def test_scrub_source_keeps_plain_ssh_user() -> None:
    assert tg_source.display_of("git::ssh://git@github.com/o/r.git?ref=v1") == "git::ssh://git@github.com/o/r.git?ref=v1"


# ------------------------------------------------------------ staleness


def test_is_stale_still_tracks_script_dirs(tmp_path: Path) -> None:
    # scripts are tracked in every dir: a changed or new script is stale
    root = tmp_path / "plain"
    _w(root / "scripts" / "run.sh", "#!/bin/sh\necho hi\n")
    db = tmp_path / "g.db"
    sync_root(root, db)
    _w(root / "scripts" / "run.sh", "#!/bin/sh\naws s3 ls\n")
    _w(root / "scripts" / "new.sh", "#!/bin/sh\necho\n")
    conn = store.connect(db)
    try:
        assert {"scripts/run.sh", "scripts/new.sh"} <= set(store.is_stale(conn, root))
    finally:
        conn.close()


def test_a_tf_beside_a_script_that_sync_never_parses_is_not_stale(tmp_path: Path) -> None:
    # sync parses .tf only in the root and in called module dirs; a script dir is not a module dir.
    # Reporting its .tf as changed made every query fail forever: a re-sync never indexes it.
    root = tmp_path / "plain"
    _w(root / "scripts" / "run.sh", "#!/bin/sh\necho hi\n")
    _w(root / "scripts" / "main.tf", 'resource "aws_s3_bucket" "n" {}\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        assert "scripts/main.tf" not in store.get_files(conn)  # sync really does not parse it
        assert store.is_stale(conn, root) == []
    finally:
        conn.close()
