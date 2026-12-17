"""Regression tests for the v0.1 release blockers: secret leak, silent caps, file confinement,
JSON contract, tfvars staleness. Each fails on the code before the fix."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from infragraph_slicer import confine, store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.tf_extractor import sync_root

CANARIES = ("CANARYqq7", "CANARYmod", "CANARYdef", "CANARYfn", "CANARYauto", "CANARYnest")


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


def _secret_root(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "root"
    (root / "m").mkdir(parents=True)
    (root / "main.tf").write_text(
        'variable "conn" {\n  type      = string\n  sensitive = true\n}\n'
        'variable "other" {\n  default   = "CANARYdef"\n  sensitive = true\n}\n'
        'variable "viaauto" {\n  sensitive = true\n}\n'
        'variable "nested" {\n  sensitive = true\n}\n'
        'locals {\n  wrapped = sensitive("CANARYfn")\n}\n'
        'module "m" {\n  source = "./m"\n  pw     = "CANARYmod"\n  plain  = "visible-ok"\n}\n'
        'resource "aws_db_instance" "d" {\n  identifier = var.conn\n  tag = local.wrapped\n  other = var.viaauto\n}\n'
    )
    (root / "m" / "main.tf").write_text(
        'variable "pw" {\n  sensitive = true\n}\n'
        'variable "plain" {}\n'
        'resource "aws_ssm_parameter" "p" {\n  name = "x"\n  value = var.pw\n  note = var.plain\n}\n'
    )
    (root / "terraform.tfvars").write_text('conn = "CANARYqq7"\nnested = { a = "CANARYnest" }\n')
    (root / "zz.auto.tfvars").write_text('viaauto = "CANARYauto"\n')
    return root, tmp_path / "g.db"


def test_sensitive_values_never_reach_sqlite_or_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, db = _secret_root(tmp_path)
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    blob = _db_bytes(db)
    for canary in CANARIES:
        assert canary.encode() not in blob, f"{canary} persisted in SQLite"
    commands = [
        ("show", "--db", str(db), "aws_db_instance.d"),
        ("show", "--db", str(db), "module.m.aws_ssm_parameter.p"),
        ("show", "--db", str(db), "module.m"),
        ("show", "--db", str(db), "var.conn", "--format", "json"),
        ("query", "--db", str(db), "--where", "identifier=CANARYqq7"),
        ("query", "--db", str(db), "--where", "value=CANARYmod"),
        ("query", "--db", str(db), "--where", "value=CANARYfn", "--format", "json"),
        ("query", "--db", str(db), "--kind", "variable", "--format", "json"),
        ("slice", "--db", str(db), "module.m"),
        ("slice", "--db", str(db), "aws_db_instance.d", "--format", "json"),
        ("slice", "--db", str(db), "var.other"),
        ("map", "--db", str(db)),
        ("map", "--db", str(db), "--format", "json"),
        ("exposure", "--db", str(db), "--format", "json"),
        ("exposure", "--db", str(db), "--format", "sarif"),
    ]
    for argv in commands:
        _code, out, err = _run(capsys, *argv)
        for canary in CANARIES:
            assert canary not in out + err, f"{canary} leaked by {' '.join(argv[:1] + argv[3:4])}"
    code, out, _err = _run(capsys, "show", "--db", str(db), "aws_db_instance.d")
    assert code == 0 and "UNRESOLVED" in out  # derived values stay unresolved, never guessed


def test_sensitive_tfvars_match_is_possible_not_definite(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, db = _secret_root(tmp_path)
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--where", "identifier=CANARYqq7", "--format", "json")
    rows = json.loads(out)["results"]
    assert rows and all(row["match"] == "possible" for row in rows)
    # the non-sensitive module input still resolves exactly
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--where", "note=visible-ok", "--format", "json")
    assert [r["match"] for r in json.loads(out)["results"]] == ["yes"]


def test_resync_is_stable_and_clean(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, db = _secret_root(tmp_path)
    for _ in range(2):
        assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
        for canary in CANARIES:
            assert canary.encode() not in _db_bytes(db)
        assert _run(capsys, "query", "--db", str(db), "--count")[0] == 0


def test_variable_turning_sensitive_scrubs_earlier_snapshot(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "root"
    (root / "m").mkdir(parents=True)
    (root / "main.tf").write_text('module "m" {\n  source = "./m"\n  pw = "CANARYmod"\n}\n')
    (root / "m" / "main.tf").write_text('variable "pw" {}\nresource "aws_ssm_parameter" "p" {\n  name = var.pw\n}\n')
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    assert b"CANARYmod" in _db_bytes(db)  # not sensitive yet: the input is ordinary data
    (root / "m" / "main.tf").write_text('variable "pw" {\n  sensitive = true\n}\nresource "aws_ssm_parameter" "p" {\n  name = var.pw\n}\n')
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    assert b"CANARYmod" not in _db_bytes(db)


# ---------------------------------------------------------------- silent caps


def _count_module(tmp_path: Path, count: int, body: str | None = None) -> Path:
    root = tmp_path / "caproot"
    (root / "m").mkdir(parents=True)
    (root / "main.tf").write_text(f'module "m" {{\n  source = "./m"\n  count  = {count}\n}}\n')
    (root / "m" / "main.tf").write_text(
        body
        or 'resource "aws_instance" "i" {\n  ami = "a"\n  metadata_options {\n    http_endpoint = "disabled"\n  }\n}\n'
    )
    return root


def test_module_count_65_expands_65_instances(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _count_module(tmp_path, 65)
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--type", "aws_instance", "--count", "--format", "json")
    payload = json.loads(out)
    assert payload["count"] == 65 and payload["possible"] == 0 and "truncated" not in payload


def test_module_cap_is_loud_in_query_show_and_survives_filters(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _count_module(tmp_path, 600)
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--type", "aws_instance", "--count", "--format", "json")
    payload = json.loads(out)
    assert payload["truncated"] and payload["possible"] == payload["count"] > 0
    # a filter that leaves zero rows must still carry the notice
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--type", "aws_instance", "--where", "ami=nomatch", "--count", "--format", "json")
    payload = json.loads(out)
    assert payload["count"] == 0 and payload["truncated"]
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--type", "aws_instance", "--where", "ami=nomatch", "--count")
    assert out.startswith("0") and "TRUNCATED" in out
    _code, out, _err = _run(capsys, "show", "--db", str(db), "module.m.aws_instance.i")
    assert "truncated" in out.lower()


def test_resource_cap_marks_possible_and_blocks_mitigation(tmp_path: Path) -> None:
    root = tmp_path / "res"
    root.mkdir()
    body = 'resource "aws_instance" "big" {{\n  count = {n}\n  ami = "a"\n  metadata_options {{\n    http_endpoint = "disabled"\n  }}\n}}\n'
    (root / "main.tf").write_text(body.format(n=600))
    db = tmp_path / "res.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        findings = [f for f in evaluate(conn).findings if f.rule_id == "HRD004"]
    finally:
        conn.close()
    assert findings and all(f.confidence == "possible" and f.status == "active" for f in findings)
    (root / "main.tf").write_text(body.format(n=3))
    sync_root(root, db)
    conn = store.connect(db)
    try:
        findings = [f for f in evaluate(conn).findings if f.rule_id == "HRD004"]
    finally:
        conn.close()
    assert findings and all(f.status == "mitigated" for f in findings)  # control: uncapped proof still holds


def test_module_cap_marks_inner_findings_possible_and_unmitigated(tmp_path: Path) -> None:
    root = _count_module(tmp_path, 600)
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        findings = [f for f in evaluate(conn).findings if f.rule_id == "HRD004"]
    finally:
        conn.close()
    assert findings and all(f.confidence == "possible" and f.status == "active" for f in findings)


# ---------------------------------------------------------------- confinement


def _codes(db: Path) -> set[str]:
    conn = store.connect(db)
    try:
        return {d["code"] for d in store.load_diagnostics(conn)}
    finally:
        conn.close()


def test_symlinked_tf_outside_boundary_is_not_parsed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    outside = tmp_path / "outside.tf"
    outside.write_text('resource "aws_s3_bucket" "escaped" {}\n')
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    (repo / "main.tf").write_text('resource "aws_s3_bucket" "ok" {}\n')
    os.symlink(outside, repo / "link.tf")
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(repo), "--db", str(db))[0] == 0
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--kind", "resource", "--format", "ids")
    assert "aws_s3_bucket.escaped" not in out and "aws_s3_bucket.ok" in out
    assert "FILE_OUTSIDE_BOUNDARY" in _codes(db)
    # the refusal is stable: the snapshot is not perpetually stale
    assert _run(capsys, "query", "--db", str(db), "--count")[0] == 0
    # and it is incomplete, so answers are possible
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--kind", "resource", "--format", "json")
    assert {r["match"] for r in json.loads(out)["results"]} == {"possible"}


def test_symlink_inside_boundary_is_followed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "root"
    (root / "real").mkdir(parents=True)
    (root / "real" / "x.tf").write_text('resource "aws_s3_bucket" "inner" {}\n')
    os.symlink(root / "real" / "x.tf", root / "link.tf")
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--kind", "resource", "--format", "ids")
    assert "aws_s3_bucket.inner" in out
    assert "FILE_OUTSIDE_BOUNDARY" not in _codes(db)


def test_symlinked_tfvars_outside_boundary_is_ignored(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    outside = tmp_path / "vars.tfvars"
    outside.write_text('n = "CANARYqq7"\n')
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    (repo / "main.tf").write_text('variable "n" {}\nresource "aws_s3_bucket" "b" {\n  bucket = var.n\n}\n')
    os.symlink(outside, repo / "terraform.tfvars")
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(repo), "--db", str(db))[0] == 0
    assert b"CANARYqq7" not in _db_bytes(db)
    assert "FILE_OUTSIDE_BOUNDARY" in _codes(db)
    assert _run(capsys, "query", "--db", str(db), "--count")[0] == 0


def test_fifo_is_rejected_without_blocking(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "main.tf").write_text('resource "aws_s3_bucket" "ok" {}\n')
    os.mkfifo(root / "pipe.tf")
    os.mkfifo(root / "deploy.sh")
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    assert "FILE_NOT_REGULAR" in _codes(db)
    assert _run(capsys, "query", "--db", str(db), "--count")[0] == 0


def test_oversized_file_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(confine, "MAX_FILE_BYTES", 2048)
    root = tmp_path / "root"
    root.mkdir()
    (root / "main.tf").write_text('resource "aws_s3_bucket" "ok" {}\n')
    (root / "big.tf").write_text('# ' + "x" * 4096 + '\nresource "aws_s3_bucket" "huge" {}\n')
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    assert "FILE_TOO_LARGE" in _codes(db)
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--kind", "resource", "--format", "ids")
    assert "huge" not in out


def test_sync_budget_marks_snapshot_incomplete(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(confine, "MAX_SYNC_FILES", 2)
    root = tmp_path / "root"
    root.mkdir()
    for i in range(4):
        (root / f"f{i}.tf").write_text(f'resource "aws_s3_bucket" "b{i}" {{}}\n')
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    assert "SYNC_BUDGET_EXCEEDED" in _codes(db)
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--kind", "resource", "--format", "json")
    payload = json.loads(out)
    assert payload["count"] == 2 and payload["possible"] == 2 and payload["truncated"]
    assert _run(capsys, "query", "--db", str(db), "--count")[0] == 0  # not perpetually stale


def test_symlinked_modules_json_and_scripts_are_confined(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    secret = tmp_path / "evil.sh"
    secret.write_text("aws s3 ls s3://leaked-bucket\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    (repo / "main.tf").write_text('resource "aws_s3_bucket" "ok" {}\n')
    os.symlink(secret, repo / "run.sh")
    manifest = tmp_path / "modules.json"
    manifest.write_text('{"Modules": []}')
    (repo / ".terraform" / "modules").mkdir(parents=True)
    os.symlink(manifest, repo / ".terraform" / "modules" / "modules.json")
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(repo), "--db", str(db))[0] == 0
    conn = store.connect(db)
    try:
        assert not [n for n in store.load_nodes(conn) if n["kind"] == "cli_call"]
    finally:
        conn.close()
    assert "FILE_OUTSIDE_BOUNDARY" in _codes(db)
    assert b"leaked-bucket" not in _db_bytes(db)


# ---------------------------------------------------------------- JSON contract


def test_every_json_output_is_valid_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, db = _secret_root(tmp_path)
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    cases = [
        ("query", "--db", str(db), "--count", "--format", "json"),
        ("query", "--db", str(db), "--where", "identifier=nomatch", "--count", "--format", "json"),
        ("query", "--db", str(db), "--format", "json"),
        ("show", "--db", str(db), "aws_db_instance.d", "--format", "json"),
        ("map", "--db", str(db), "--format", "json"),
        ("map", "--db", str(db), "--format", "json", "--max-tokens", "40"),
        ("map", "--db", str(db), "--format", "json", "--max-tokens", "5"),
        ("slice", "--db", str(db), "aws_db_instance.d", "--format", "json"),
        ("exposure", "--db", str(db), "--format", "json"),
        ("route", "--db", str(db), "--prompt", "database", "--format", "json"),
        ("impact", "--db", str(db), "aws_db_instance.d", "--format", "json"),
        ("delta", "--base-db", str(db), "--head-db", str(db), "--format", "json"),
    ]
    for argv in cases:
        _code, out, _err = _run(capsys, *argv)
        json.loads(out)  # raises on any non-JSON stdout


def test_query_count_json_shape(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, db = _secret_root(tmp_path)
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--kind", "variable", "--count", "--format", "json")
    assert json.loads(out)["count"] == 6


def test_errors_stay_on_stderr_with_json_format(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, db = _secret_root(tmp_path)
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    code, out, err = _run(capsys, "show", "--db", str(db), "no.such.node", "--format", "json")
    assert code != 0 and out.strip() == "" and err


def test_map_json_truncation_keeps_valid_json_and_flags_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "main.tf").write_text("".join(f'resource "aws_s3_bucket" "b{i}" {{}}\nresource "aws_sqs_queue" "q{i}" {{}}\n' for i in range(40)))
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    _code, out, _err = _run(capsys, "map", "--db", str(db), "--format", "json", "--max-tokens", "60")
    payload = json.loads(out)
    assert payload["truncated"]


# ---------------------------------------------------------------- staleness


@pytest.mark.parametrize("name", ["terraform.tfvars", "prod.auto.tfvars"])
def test_tfvars_change_makes_snapshot_stale(tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "main.tf").write_text('variable "n" {}\nresource "aws_s3_bucket" "b" {\n  count = var.n\n}\n')
    (root / name).write_text("n = 1\n")
    db = tmp_path / "g.db"
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    assert _run(capsys, "query", "--db", str(db), "--count")[0] == 0
    (root / name).write_text("n = 2\n")
    code, _out, err = _run(capsys, "query", "--db", str(db), "--count")
    assert code == 2 and "StaleSnapshotError" in err and name in err
    assert _run(capsys, "sync", str(root), "--db", str(db))[0] == 0
    assert _run(capsys, "query", "--db", str(db), "--count")[0] == 0
    (root / "new.auto.tfvars").write_text("n = 3\n")
    assert _run(capsys, "query", "--db", str(db), "--count")[0] == 2
