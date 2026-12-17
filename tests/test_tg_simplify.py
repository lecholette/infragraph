"""Terragrunt simplification: no git reading, a ref policy for --module-source, fail-closed includes,
nothing sensitive persisted, bounded evaluation, stack-aware query output."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import store, terragrunt
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.query import QuerySpec, query, show
from infragraph_slicer.tf_extractor import sync_root

INSTANCE_MODULE = """\
variable "name" { default = "n" }
resource "aws_instance" "i" {
  ami  = "a"
  tags = { Name = var.name }
  metadata_options {
    http_endpoint = "disabled"
  }
}
output "name" { value = var.name }
"""


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    _w(root / "modules" / "inst" / "main.tf", INSTANCE_MODULE)
    return root


def _checkout(tmp_path: Path) -> Path:
    co = tmp_path / "co"
    _w(co / "inst" / "main.tf", INSTANCE_MODULE)
    return co


def _diags(db: Path) -> dict[str, list[str]]:
    conn = store.connect(db)
    try:
        out: dict[str, list[str]] = {}
        for d in store.load_diagnostics(conn):
            out.setdefault(str(d["code"]), []).append(str(d["message"]))
        return out
    finally:
        conn.close()


def _blob(db: Path) -> str:
    con = sqlite3.connect(db)
    return "".join(str(row) for t in ("nodes", "edges", "diagnostics", "meta", "files") for row in con.execute(f"select * from {t}"))


REMOTE = 'terraform { source = "git::https://github.com/acme/mods.git//inst?ref=v1" }\n'


# ---------------------------------------------------------------- ref policy: substitute taints everything it feeds


def test_substitute_stack_findings_are_possible_and_proofs_withheld(tmp_path: Path) -> None:
    root, co = _repo(tmp_path), _checkout(tmp_path)
    _w(root / "live" / "sub" / "terragrunt.hcl", REMOTE + "inputs = {}\n")
    _w(root / "live" / "local" / "terragrunt.hcl", 'terraform { source = "../../modules//inst" }\ninputs = {}\n')
    db = tmp_path / "g.db"
    sync_root(root, db, module_sources=[f"https://github.com/acme/mods={co}"])
    conn = store.connect(db)
    try:
        findings = [f for f in evaluate(conn).findings if f.rule_id == "HRD004"]
        by_stack = {f.anchor.split(".aws_instance")[0]: f for f in findings}
        sub, loc = by_stack["module." + terragrunt.stack_name("live/sub")], by_stack["module." + terragrunt.stack_name("live/local")]
        assert sub.confidence == "possible" and sub.status == "active"
        assert loc.confidence != "possible"
        rows = {r.stack: r for r in query(conn, QuerySpec(type="aws_instance", where=("tags.Name=n",)))}
    finally:
        conn.close()
    assert rows["live/sub"].match == "possible" and "substitute checkout for ref v1" in " ".join(rows["live/sub"].why)
    assert rows["live/local"].match == "yes"


def test_values_flowing_through_dependency_outputs_into_other_stacks_are_possible(tmp_path: Path) -> None:
    root, co = _repo(tmp_path), _checkout(tmp_path)
    _w(root / "live" / "sub" / "terragrunt.hcl", REMOTE + "inputs = {}\n")
    _w(
        root / "live" / "user" / "terragrunt.hcl",
        'terraform { source = "../../modules//inst" }\ndependency "s" { config_path = "../sub" }\ninputs = { name = dependency.s.outputs.name }\n',
    )
    _w(root / "live" / "plain" / "terragrunt.hcl", 'terraform { source = "../../modules//inst" }\ninputs = {}\n')
    db = tmp_path / "g.db"
    sync_root(root, db, module_sources=[f"https://github.com/acme/mods={co}"])
    conn = store.connect(db)
    try:
        rows = {r.stack: r for r in query(conn, QuerySpec(type="aws_instance"))}
        findings = {f.anchor.split(".aws_instance")[0]: f for f in evaluate(conn).findings if f.rule_id == "HRD004"}
    finally:
        conn.close()
    assert rows["live/user"].match == "possible" and "dependency output" in " ".join(rows["live/user"].why)
    assert rows["live/plain"].match == "yes"
    assert findings["module." + terragrunt.stack_name("live/user")].confidence == "possible"


# ---------------------------------------------------------------- includes fail closed for the source too


def test_unapplied_include_makes_the_source_unresolved_unless_the_child_sets_it(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    inc = 'include "root" { path = find_in_parent_folders("root.hcl") }\n'
    _w(root / "live" / "bare" / "terragrunt.hcl", inc + "inputs = {}\n")
    _w(root / "live" / "own" / "terragrunt.hcl", inc + 'terraform { source = "../../modules//inst" }\ninputs = {}\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    codes = _diags(db)
    assert len(codes["TG_SOURCE_UNRESOLVED"]) == 1
    con = sqlite3.connect(db)
    ids = {r[0] for r in con.execute("select id from nodes")}
    assert "module.stack_live__own.aws_instance.i" in ids
    assert not any(i.startswith("module.stack_live__bare.") for i in ids)


def test_try_over_a_failed_read_does_not_pick_the_fallback_for_the_source(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "bad.hcl", "locals = {{{")
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'locals { c = read_terragrunt_config("../bad.hcl") }\n'
        'terraform { source = try(local.c.terraform.source, "../../modules//inst") }\ninputs = {}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    assert "TG_SOURCE_UNRESOLVED" in _diags(db)
    assert not any(r[0].startswith("module.stack_live__a.") for r in sqlite3.connect(db).execute("select id from nodes"))


# ---------------------------------------------------------------- what is (not) persisted


def test_no_mock_outputs_remote_state_config_urls_or_env_values_are_stored(tmp_path: Path) -> None:
    root, co = _repo(tmp_path), _checkout(tmp_path)
    _w(root / "live" / "dep" / "terragrunt.hcl", 'terraform { source = "../../modules//inst" }\ninputs = {}\n')
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'terraform { source = "git::https://deploy:ghp_SECRETTOKEN@github.com/acme/mods.git//inst?ref=v1&sshkey=KEYMAT" }\n'
        'dependency "d" {\n  config_path = "../dep"\n  mock_outputs = { name = "MOCKVALUE" }\n}\n'
        'remote_state {\n  backend = "s3"\n  config = { bucket = "BUCKETNAME", access_key = "REMOTEKEY" }\n}\n'
        'inputs = { name = get_env("MY_TOKEN", "x") }\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db, module_sources=[f"https://github.com/acme/mods={co}"], tg_env=["MY_TOKEN=ENVCANARY123"])
    blob = _blob(db)
    for canary in ("ghp_SECRETTOKEN", "KEYMAT", "MOCKVALUE", "REMOTEKEY"):
        assert canary not in blob, canary
    con = sqlite3.connect(db)
    opts = json.loads(con.execute("select value from meta where key = 'tg_options'").fetchone()[0])
    assert opts["env"] == ["MY_TOKEN"]  # names only, no value and no hash of it
    conn = store.connect(db)
    try:
        meta = show(conn, "module.stack_live__a")["stack"]
    finally:
        conn.close()
    assert meta["remote_state"]["backend"] == "s3"
    assert meta["remote_state"]["config"] == {"bucket": "BUCKETNAME"}  # allowlisted keys only; access_key is dropped
    assert meta["source"] == "git::https://<redacted>@github.com/acme/mods.git//inst?ref=v1&sshkey=<redacted>"
    assert meta["source_normalized"] == "github.com/acme/mods//inst?ref=v1"
    assert all("mock_outputs" not in d for d in meta["dependencies"])


def test_resync_with_tg_env_reevaluates_because_values_are_not_recorded(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "a" / "terragrunt.hcl", 'terraform { source = "../../modules//inst" }\ninputs = { name = get_env("E") }\n')
    db = tmp_path / "g.db"
    sync_root(root, db, tg_env=["E=one"])
    again = sync_root(root, db, tg_env=["E=two"])
    assert again["files_parsed"] >= 1
    conn = store.connect(db)
    try:
        payload = show(conn, "module.stack_live__a")
    finally:
        conn.close()
    assert {a["path"]: a.get("value") for a in payload["attributes"]}["name"] == "two"


# ---------------------------------------------------------------- bounded evaluation


def test_evaluation_budget_is_shared_across_a_stack_and_ends_unresolved(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    many = "\n".join(f"  l{i} = {i}" for i in range(2300))
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        f'locals {{\n{many}\n}}\nterraform {{ source = "../../modules//inst" }}\ninputs = {{ name = local.l2299 }}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    codes = _diags(db)
    # the expressions past the budget are UNRESOLVED, never guessed; the literal source needs no evaluation
    # and keeps the module graph (the old behaviour dropped the whole stack, and its findings, with the source)
    assert "TG_BUDGET" in codes and "TG_INPUTS_UNRESOLVED" in codes and "TG_SOURCE_UNRESOLVED" not in codes
    assert any(r[0].startswith("module.stack_live__a.") for r in sqlite3.connect(db).execute("select id from nodes"))


# ---------------------------------------------------------------- agent ergonomics


def test_rows_and_show_carry_stack_and_stack_address(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "wrap" / "main.tf", 'module "inner" {\n  count  = 2\n  source = "../inst"\n}\n')
    _w(root / "aws-apps" / "us-east-1" / "prod" / "s3" / "terragrunt.hcl", 'terraform { source = "../../../../modules//wrap" }\ninputs = {}\n')
    _w(root / "aws-apps" / "us-east-1" / "dev" / "s3" / "terragrunt.hcl", 'terraform { source = "../../../../modules//inst" }\ninputs = {}\n')
    _w(root / "main.tf", 'resource "aws_instance" "plain" {\n  ami = "a"\n}\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    code, out, _ = _run(capsys, "query", "--db", str(db), "--type", "aws_instance", "--format", "json")
    rows = {r["address"]: r for r in json.loads(out)["results"]}
    inner = rows[f"module.{terragrunt.stack_name('aws-apps/us-east-1/prod/s3')}.module.inner[0].aws_instance.i"]
    assert inner["stack"] == "aws-apps/us-east-1/prod/s3" and inner["stack_address"] == "module.inner[0].aws_instance.i"
    assert "stack" not in rows["aws_instance.plain"]
    _code, out, _ = _run(capsys, "query", "--db", str(db), "--type", "aws_instance", "--stack", "aws-apps/*/dev/*", "--format", "json")
    only = json.loads(out)["results"]
    assert [r["stack"] for r in only] == ["aws-apps/us-east-1/dev/s3"] and only[0]["stack_address"] == "aws_instance.i"
    _code, out, _ = _run(capsys, "query", "--db", str(db), "--type", "aws_instance", "--stack", "nope/*", "--count")
    assert out.startswith("0")
    _code, out, _ = _run(capsys, "query", "--db", str(db), "--type", "aws_instance", "--stack", "aws-apps/*/dev/*")
    assert "[stack aws-apps/us-east-1/dev/s3: aws_instance.i]" in out
    _code, out, _ = _run(capsys, "show", "--db", str(db), inner["address"], "--format", "json")
    shown = json.loads(out)
    assert shown["stack"] == "aws-apps/us-east-1/prod/s3" and shown["stack_address"] == "module.inner[0].aws_instance.i"
    _code, out, _ = _run(capsys, "show", "--db", str(db), inner["address"])
    assert "stack: aws-apps/us-east-1/prod/s3" in out and "stack address: module.inner[0].aws_instance.i" in out


# ---------------------------------------------------------------- an include target is not a stack


def test_root_config_that_is_only_an_include_target_is_not_a_stack(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "terragrunt.hcl", 'locals { x = 1 }\ninputs = { name = "from-root" }\n')
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'include "root" { path = find_in_parent_folders() }\nterraform { source = "../../modules//inst" }\n',
    )
    db = tmp_path / "g.db"
    summary = sync_root(root, db)
    assert summary["stacks"] == 1
    ids = {r[0] for r in sqlite3.connect(db).execute("select id from nodes")}
    assert "module.stack__" not in ids and "module.stack_live__a" in ids


def test_root_config_with_its_own_source_stays_a_stack(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "terragrunt.hcl", 'terraform { source = "./modules//inst" }\n')
    _w(root / "modules" / "inst" / "main.tf", INSTANCE_MODULE)
    _w(root / "live" / "a" / "terragrunt.hcl", 'include "root" { path = find_in_parent_folders() }\n')
    db = tmp_path / "g.db"
    assert sync_root(root, db)["stacks"] == 2


def test_a_former_stack_that_became_an_include_target_leaves_no_node_behind(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "terragrunt.hcl", 'inputs = { name = "r" }\n')
    db = tmp_path / "g.db"
    assert sync_root(root, db)["stacks"] == 1  # alone, it is a stack (without a source)
    _w(root / "live" / "a" / "terragrunt.hcl", 'include "root" { path = find_in_parent_folders() }\nterraform { source = "../../modules//inst" }\n')
    assert sync_root(root, db)["stacks"] == 1
    ids = {r[0] for r in sqlite3.connect(db).execute("select id from nodes")}
    assert "module.stack__" not in ids


# ---------------------------------------------------------------- no .git reading at all


def test_checkout_git_metadata_is_never_read(tmp_path: Path) -> None:
    root, co = _repo(tmp_path), _checkout(tmp_path)
    git = co / ".git"
    git.mkdir()
    (git / "HEAD").write_text("ref: refs/heads/other\n")
    _w(root / "live" / "a" / "terragrunt.hcl", REMOTE + "inputs = {}\n")
    db = tmp_path / "g.db"
    sync_root(root, db, module_sources=[f"https://github.com/acme/mods@v1={co}"])
    con = sqlite3.connect(db)
    assert any(r[0].endswith("aws_instance.i") for r in con.execute("select id from nodes"))
    assert not any(".git" in r[0] for r in con.execute("select path from files"))
    assert not hasattr(terragrunt.tg_source, "read_git_state")
    stack: Any = show(store.connect(db), "module.stack_live__a")["stack"]
    assert stack["mapping"]["kind"] == "exact" and "substitute" not in stack
