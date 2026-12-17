"""Meeting points between the Terragrunt stacks and the release blockers.

Every Terragrunt file read goes through the confined-read helper and its budgets, secrets bound to
sensitive variables never persist, staleness tracks every read file, caps propagate as `possible`,
and every `--format json` output stays valid for stacks."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest

from infragraph_slicer import confine, store, terragrunt
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.tf_extractor import sync_root

APP_MODULE = """\
variable "payload" {
  sensitive = true
}
variable "seed" {
  sensitive = true
}
variable "blob" {
  sensitive = true
}
variable "shard" {
  sensitive = true
}
variable "name" { default = "n" }
variable "cidr" { default = "10.0.0.0/8" }
resource "aws_security_group" "sg" {
  name = var.name
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.cidr]
  }
}
resource "aws_ssm_parameter" "p" {
  name  = "p"
  value = var.payload
  tags  = { seed = var.seed, blob = var.blob, shard = var.shard }
}
"""

CANARIES = ("CANARYinput", "CANARYinclude", "CANARYvarfile", "CANARYread", "CANARYmapped")


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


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


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    _w(root / "modules" / "app" / "main.tf", APP_MODULE)
    return root


def _codes(db: Path) -> set[str]:
    conn = store.connect(db)
    try:
        return {str(d["code"]) for d in store.load_diagnostics(conn)}
    finally:
        conn.close()


def _stack_attrs(db: Path, stack_id: str) -> dict[str, object]:
    row = sqlite3.connect(db).execute("select attrs_json from nodes where id = ?", (stack_id,)).fetchone()
    return json.loads(row[0])


def _secret_stack(root: Path) -> None:
    _w(root / "live" / "root.hcl", 'inputs = {\n  seed = "CANARYinclude"\n  name = "visible-ok"\n}\n')
    _w(root / "live" / "app" / "cfg.hcl", 'inputs = {\n  shard = "CANARYread"\n}\n')
    _w(root / "live" / "app" / "secret.tfvars", 'blob = "CANARYvarfile"\n')
    _w(
        root / "live" / "app" / "terragrunt.hcl",
        'include "root" {\n  path   = find_in_parent_folders("root.hcl")\n  expose = true\n}\n'
        'locals {\n  pw = "CANARYinput"\n}\n'
        'terraform {\n  source = "../../modules//app"\n  extra_arguments "vf" {\n    commands = ["apply"]\n'
        '    required_var_files = ["secret.tfvars"]\n  }\n}\n'
        'inputs = {\n  payload = local.pw\n  shard   = read_terragrunt_config("cfg.hcl").inputs.shard\n}\n',
    )


# ------------------------------------------------- (2) secrets through terragrunt inputs and var-files


def test_canary_through_terragrunt_inputs_includes_reads_and_var_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _repo(tmp_path)
    _secret_stack(root)
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    stack = terragrunt.stack_name("live/app")
    blob = _db_bytes(db)
    for canary in CANARIES:
        assert canary.encode() not in blob, f"{canary} persisted in SQLite"
    attrs = _stack_attrs(db, f"module.{stack}")
    for key in ("payload", "seed", "blob", "shard"):
        assert str(attrs[key]).startswith("<redacted>"), key  # bound to a sensitive variable: redacted at the source
    assert attrs["name"] == "visible-ok"  # an ordinary input is not over-redacted
    commands = [
        ("show", "--db", str(db), f"module.{stack}"),
        ("show", "--db", str(db), f"module.{stack}", "--format", "json"),
        ("show", "--db", str(db), f"module.{stack}.aws_ssm_parameter.p"),
        ("query", "--db", str(db), "--where", "value=CANARYinput"),
        ("query", "--db", str(db), "--where", "tags.seed=CANARYinclude", "--format", "json"),
        ("query", "--db", str(db), "--kind", "module", "--format", "json"),
        ("slice", "--db", str(db), f"module.{stack}.aws_ssm_parameter.p"),
        ("slice", "--db", str(db), f"module.{stack}", "--format", "json"),
        ("map", "--db", str(db)),
        ("exposure", "--db", str(db), "--format", "json"),
        ("exposure", "--db", str(db), "--format", "sarif"),
    ]
    for argv in commands:
        _code, out, err = _run(capsys, *argv)
        for canary in CANARIES:
            assert canary not in out and canary not in err, f"{canary} printed by {argv[0]}"


def test_resync_and_a_variable_turning_sensitive_scrub_stack_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _repo(tmp_path)
    _w(root / "modules" / "app" / "main.tf", 'variable "payload" {}\nresource "aws_ssm_parameter" "p" {\n  name = var.payload\n}\n')
    _w(
        root / "live" / "app" / "terragrunt.hcl",
        'terraform {\n  source = "../../modules//app"\n}\ninputs = {\n  payload = "CANARYinput"\n}\n',
    )
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    assert b"CANARYinput" in _db_bytes(db)  # not declared sensitive yet: ordinary data
    _w(
        root / "modules" / "app" / "main.tf",
        'variable "payload" {\n  sensitive = true\n}\nresource "aws_ssm_parameter" "p" {\n  name = var.payload\n}\n',
    )
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    assert b"CANARYinput" not in _db_bytes(db)
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0  # idempotent
    assert b"CANARYinput" not in _db_bytes(db)


def test_canary_through_a_mapped_checkout_module(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _repo(tmp_path)
    checkout = tmp_path / "mods"
    _w(checkout / "app" / "main.tf", APP_MODULE)
    _w(
        root / "live" / "app" / "terragrunt.hcl",
        'terraform {\n  source = "git::https://example.com/org/mods.git//app"\n}\ninputs = {\n  payload = "CANARYmapped"\n  name = "visible-ok"\n}\n',
    )
    db = tmp_path / "g.db"
    code, _out, _err = _run(
        capsys, "sync", str(root), "--db", str(db), "--module-source", f"git::https://example.com/org/mods.git={checkout}"
    )
    assert code == 0
    assert b"CANARYmapped" not in _db_bytes(db)
    attrs = _stack_attrs(db, f"module.{terragrunt.stack_name('live/app')}")
    assert str(attrs["payload"]).startswith("<redacted>") and attrs["name"] == "visible-ok"
    ids = {r[0] for r in sqlite3.connect(db).execute("select id from nodes")}
    assert any(i.endswith("aws_ssm_parameter.p") for i in ids)  # the checkout really was read


# ------------------------------------------------- (1) every Terragrunt read is confined and budgeted


def test_include_symlinked_outside_the_boundary_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _repo(tmp_path)
    outside = _w(tmp_path / "outside.hcl", 'inputs = {\n  name = "CANARYinclude"\n}\n')
    (root / "live").mkdir()
    os.symlink(outside, root / "live" / "root.hcl")
    _w(
        root / "live" / "app" / "terragrunt.hcl",
        'include "root" {\n  path = find_in_parent_folders("root.hcl")\n}\nterraform {\n  source = "../../modules//app"\n}\n'
        'inputs = {\n  cidr = "1.2.3.4/32"\n}\n',
    )
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    assert b"CANARYinclude" not in _db_bytes(db)
    assert "FILE_OUTSIDE_BOUNDARY" in _codes(db)
    attrs = _stack_attrs(db, f"module.{terragrunt.stack_name('live/app')}")
    assert "unresolved" in str(attrs["cidr"]).lower()  # an include we could not apply may override anything
    assert _run(capsys, "query", "--db", str(db), "--count")[0] == 0  # the refusal is stable, not perpetually stale
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--kind", "resource", "--format", "json")
    assert {r["match"] for r in json.loads(out)["results"]} == {"possible"}


def test_fifo_var_file_and_oversized_include_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(confine, "MAX_FILE_BYTES", 4096)
    root = _repo(tmp_path)
    (root / "live").mkdir(exist_ok=True)
    os.mkfifo(root / "live" / "fifo.tfvars")
    _w(root / "live" / "big.hcl", "# " + "x" * 8192 + '\ninputs = {\n  name = "CANARYinclude"\n}\n')
    _w(
        root / "live" / "app" / "terragrunt.hcl",
        'include "big" {\n  path = "../big.hcl"\n}\nterraform {\n  source = "../../modules//app"\n  extra_arguments "vf" {\n'
        '    commands = ["apply"]\n    required_var_files = ["../fifo.tfvars"]\n  }\n}\ninputs = {\n  cidr = "1.2.3.4/32"\n}\n',
    )
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    codes = _codes(db)
    assert {"FILE_NOT_REGULAR", "FILE_TOO_LARGE"} <= codes
    assert b"CANARYinclude" not in _db_bytes(db)


def test_terragrunt_files_count_against_the_sync_budget_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _repo(tmp_path)
    for i in range(12):
        _w(root / "live" / f"s{i}" / "terragrunt.hcl", 'terraform {\n  source = "../../modules//app"\n}\ninputs = {\n  name = "n"\n}\n')
    db = tmp_path / "g.db"
    # 12 stack files plus one shared module file: the module is charged once, not once per stack
    monkeypatch.setattr(confine, "MAX_SYNC_FILES", 14)
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    assert "SYNC_BUDGET_EXCEEDED" not in _codes(db)
    # a budget too small for the stack files truncates the expansion: loud and `possible`
    monkeypatch.setattr(confine, "MAX_SYNC_FILES", 6)
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    assert "SYNC_BUDGET_EXCEEDED" in _codes(db)
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--kind", "resource", "--format", "json")
    payload = json.loads(out)
    assert payload["count"] > 0 and payload["possible"] == payload["count"] and payload["truncated"]
    assert _run(capsys, "query", "--db", str(db), "--count")[0] == 0
    conn = store.connect(str(db))
    try:
        assert store.incomplete_codes(conn) == ["SYNC_BUDGET_EXCEEDED"]
        assert all(f.confidence == "possible" for f in evaluate(conn).findings)
    finally:
        conn.close()


def test_mapped_checkout_is_an_allowed_root_and_nothing_beside_it_is(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _repo(tmp_path)
    checkout = tmp_path / "mods"
    _w(checkout / "app" / "main.tf", 'variable "name" { default = "n" }\nmodule "sib" {\n  source = "../../shared"\n}\n'
       'resource "aws_s3_bucket" "inside" {\n  bucket = var.name\n}\n')
    _w(tmp_path / "shared" / "main.tf", 'resource "aws_s3_bucket" "beside" {}\n')
    outside = _w(tmp_path / "elsewhere.tf", 'resource "aws_s3_bucket" "linked" {}\n')
    os.symlink(outside, checkout / "app" / "link.tf")
    _w(
        root / "live" / "app" / "terragrunt.hcl",
        'terraform {\n  source = "git::https://example.com/org/mods.git//app"\n}\ninputs = {}\n',
    )
    db = tmp_path / "g.db"
    mapping = f"git::https://example.com/org/mods.git={checkout}"
    assert _run(capsys, "sync", str(root), "--db", str(db), "--module-source", mapping)[0] == 0
    ids = {r[0] for r in sqlite3.connect(db).execute("select id from nodes")}
    assert any(i.endswith("aws_s3_bucket.inside") for i in ids)
    assert not any("beside" in i or "linked" in i for i in ids)
    assert "FILE_OUTSIDE_BOUNDARY" in _codes(db)
    # without the mapping the checkout is simply not read
    db2 = tmp_path / "g2.db"
    assert _run(capsys, "sync", str(root), "--db", str(db2))[0] == 0
    assert not any(i.endswith("aws_s3_bucket.inside") for (i,) in sqlite3.connect(db2).execute("select id from nodes"))


# ------------------------------------------------- (3) staleness tracks every file a stack read


def test_staleness_tracks_included_read_var_files_and_mapped_checkouts(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _secret_stack(root)
    checkout = tmp_path / "mods"
    _w(checkout / "app" / "main.tf", APP_MODULE)
    _w(
        root / "live" / "mapped" / "terragrunt.hcl",
        'terraform {\n  source = "git::https://example.com/org/mods.git//app"\n  extra_arguments "o" {\n    commands = ["apply"]\n'
        '    optional_var_files = ["opt.tfvars"]\n  }\n}\ninputs = {}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db, module_sources=[f"git::https://example.com/org/mods.git={checkout}"])
    conn = store.connect(db)
    try:
        assert store.is_stale(conn, root) == []
        for path, rel, text in (
            (root / "live" / "root.hcl", "live/root.hcl", 'inputs = {\n  seed = "other"\n}\n'),
            (root / "live" / "app" / "cfg.hcl", "live/app/cfg.hcl", 'inputs = {\n  shard = "other"\n}\n'),
            (root / "live" / "app" / "secret.tfvars", "live/app/secret.tfvars", 'blob = "other"\n'),
            (checkout / "app" / "main.tf", "../mods/app/main.tf", APP_MODULE + "# changed\n"),
            (root / "live" / "mapped" / "opt.tfvars", "live/mapped/opt.tfvars", 'name = "late"\n'),  # probed missing, now present
        ):
            original = path.read_text() if path.exists() else None
            _w(path, text)
            assert rel in store.is_stale(conn, root), rel
            if original is None:
                path.unlink()
            else:
                path.write_text(original)
            assert store.is_stale(conn, root) == [], rel
        (root / "live" / "root.hcl").unlink()
        assert "live/root.hcl" in store.is_stale(conn, root)
    finally:
        conn.close()


def test_a_refused_terragrunt_file_is_not_perpetually_stale(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    outside = _w(tmp_path / "outside.hcl", 'inputs = {\n  name = "x"\n}\n')
    (root / "live").mkdir()
    os.symlink(outside, root / "live" / "root.hcl")
    _w(
        root / "live" / "app" / "terragrunt.hcl",
        'include "root" {\n  path = find_in_parent_folders("root.hcl")\n}\nterraform {\n  source = "../../modules//app"\n}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        assert store.is_stale(conn, root) == []
        outside.write_text('inputs = {\n  name = "changed"\n}\n')  # beyond the boundary: never read, never tracked
        assert store.is_stale(conn, root) == []
    finally:
        conn.close()


# ------------------------------------------------- (4) caps and truncation inside a stack propagate as possible


def test_module_cap_inside_a_stack_marks_findings_possible(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _repo(tmp_path)
    _w(
        root / "modules" / "capped" / "main.tf",
        'module "m" {\n  source = "./inner"\n  count  = 600\n}\n',
    )
    _w(
        root / "modules" / "capped" / "inner" / "main.tf",
        'resource "aws_instance" "i" {\n  ami = "a"\n  metadata_options {\n    http_endpoint = "disabled"\n  }\n}\n',
    )
    _w(root / "live" / "cap" / "terragrunt.hcl", 'terraform {\n  source = "../../modules//capped"\n}\ninputs = {}\n')
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--type", "aws_instance", "--count", "--format", "json")
    payload = json.loads(out)
    assert payload["truncated"] and payload["possible"] == payload["count"] > 0
    stack = terragrunt.stack_name("live/cap")
    _code, out, _err = _run(capsys, "show", "--db", str(db), f"module.{stack}.module.m.aws_instance.i")
    assert "truncated" in out.lower()
    conn = store.connect(db)
    try:
        findings = [f for f in evaluate(conn).findings if f.rule_id == "HRD004"]
    finally:
        conn.close()
    assert findings and all(f.confidence == "possible" and f.status == "active" for f in findings)


def test_stack_count_over_the_cap_is_possible_not_silently_dropped(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _repo(tmp_path)
    _w(
        root / "modules" / "many" / "main.tf",
        'variable "n" {}\nresource "aws_instance" "i" {\n  count = var.n\n  ami = "a"\n  metadata_options {\n    http_endpoint = "disabled"\n  }\n}\n',
    )
    _w(root / "live" / "many" / "terragrunt.hcl", 'terraform {\n  source = "../../modules//many"\n}\ninputs = {\n  n = 600\n}\n')
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--type", "aws_instance", "--count", "--format", "json")
    payload = json.loads(out)
    assert payload["truncated"] and payload["possible"] == payload["count"] > 0
    conn = store.connect(db)
    try:
        findings = [f for f in evaluate(conn).findings if f.rule_id == "HRD004"]
    finally:
        conn.close()
    assert findings and all(f.confidence == "possible" and f.status == "active" for f in findings)


# ------------------------------------------------- (5) --format json stays valid for stacks


def test_every_json_output_is_valid_for_stacks(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _repo(tmp_path)
    _secret_stack(root)
    _w(
        root / "live" / "dep" / "terragrunt.hcl",
        'terraform {\n  source = "../../modules//app"\n}\ndependency "app" {\n  config_path = "../app"\n  mock_outputs = { x = "y" }\n}\n'
        'inputs = {\n  name = dependency.app.outputs.x\n  cidr = get_env("NOPE")\n}\n',
    )
    _w(root / "live" / "broken" / "terragrunt.hcl", 'terraform {{ source = \n')
    _w(root / "live" / "weird‮" / "terragrunt.hcl", 'terraform {\n  source = "../../modules//app"\n}\ninputs = { name = "a\\u202eb" }\n')
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    stack = terragrunt.stack_name("live/app")
    commands = [
        ("query", "--db", str(db), "--count", "--format", "json"),
        ("query", "--db", str(db), "--format", "json"),
        ("query", "--db", str(db), "--module", "stack.live/app", "--format", "json"),
        ("query", "--db", str(db), "--module", "stack.live/nothing", "--count", "--format", "json"),
        ("query", "--db", str(db), "--refs-to", "stack.live/app", "--format", "json"),
        ("show", "--db", str(db), "stack.live/app", "--format", "json"),
        ("show", "--db", str(db), "stack.live/dep", "--format", "json"),
        ("show", "--db", str(db), f"module.{stack}.aws_security_group.sg", "--format", "json"),
        ("slice", "--db", str(db), "stack.live/dep", "--format", "json"),
        ("map", "--db", str(db), "--format", "json"),
        ("map", "--db", str(db), "--format", "json", "--max-tokens", "40"),
        ("exposure", "--db", str(db), "--format", "json"),
        ("route", "--db", str(db), "--prompt", "security group", "--format", "json"),
        ("impact", "--db", str(db), f"module.{stack}.aws_security_group.sg", "--format", "json"),
        ("delta", "--base-db", str(db), "--head-db", str(db), "--format", "json"),
    ]
    for argv in commands:
        code, out, _err = _run(capsys, *argv)
        assert code in (0, 2), argv  # 2 = a clean error (e.g. no such stack); stdout must still be JSON or empty
        if out.strip():
            json.loads(out)
    code, out, _err = _run(capsys, "show", "--db", str(db), "stack.live/app", "--format", "json")
    assert code == 0 and json.loads(out)["stack"]["path"] == "live/app"
