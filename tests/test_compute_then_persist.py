"""Compute-then-persist: nothing sensitive is ever written, whatever path it took through the graph.

One repository carries a unique canary string on every path a secret can travel. After a sync the
canaries must be absent from the database file (also after VACUUM, which exposes free pages) and from
the stdout/stderr of every command in every output format. The mutation tests then switch single
pieces of the sensitivity closure off and require canaries to appear, so the suite cannot pass with
a dead closure."""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import sensitivity
from infragraph_slicer.cli import main

CANARIES = {
    "def-sens": "CANARY-def-sens",  # declared-sensitive root variable default
    "tfvars-sens": "CANARY-tfvars-sens",  # tfvars value of that variable
    "auto-tfvars": "CANARY-auto-tfvars",  # *.auto.tfvars value, root var feeding a sensitive child
    "upstream-default": "CANARY-upstream-default",  # default of a root var feeding a sensitive child
    "modinput": "CANARY-modinput",  # literal module input bound to a sensitive child variable
    "local-obj": "CANARY-local-obj",  # local feeding a sensitive child variable
    "local-derived": "CANARY-local-derived",  # local derived from a secret, used in a resource
    "sensfn": "CANARY-sensfn",  # sensitive("...")
    "eachkey": "CANARY-eachkey",  # for_each key feeding a sensitive child variable
    "heredoc": "CANARY-heredoc",
    "obj1": "CANARY-obj1",  # multi-line object bound to a sensitive variable
    "obj2": "CANARY-obj2",
    "json": "CANARY-json",  # jsonencode(...) bound to a sensitive variable
    "out-literal": "CANARY-out-literal",  # sensitive output, literal
    "out-derived": "CANARY-out-derived",  # sensitive output derived from a secret
    "parse-pw": "CANARY-parse-pw",  # next to a syntax error
    "parse-bare": "CANARY-parse-bare",
    "tg-parse": "CANARY-tg-parse",  # Terragrunt parse error
    "tg-input": "CANARY-tg-input",  # Terragrunt input bound to a sensitive variable
    "keyname": "CANARY-keyname",  # key-name heuristic
    "mapkey": "CANARY-mapkey",  # for_each over a sensitive map
    "plan-after-sens": "CANARY-plan-after-sens",  # plan JSON after_sensitive
    "plan-before-sens": "CANARY-plan-before-sens",  # plan JSON before_sensitive
    "plan-closure": "CANARY-plan-closure",  # plan value of an attribute the closure found secret
    "plan-key": "CANARY-plan-key",  # plan instance key that derives from a secret
    "state-sens": "CANARY-state-sens",
}

MAIN = '''
variable "db_pw" {
  sensitive = true
  default   = "CANARY-def-sens"
}
variable "api_pw" {}
variable "root_feed" {
  default = "CANARY-upstream-default"
}
variable "map_secret" {
  sensitive = true
  default   = { "CANARY-mapkey" = "x" }
}
variable "keys" {
  default = ["CANARY-plan-key"]
}

locals {
  conn  = "postgres://admin:${var.db_pw}@host/db"
  fn    = sensitive("CANARY-sensfn")
  pl    = { a = "CANARY-local-obj", b = "plain-b" }
  plain = "visible-plain"
  derived = "CANARY-local-derived-${local.conn}"
}

resource "aws_db_instance" "d" {
  identifier = local.plain
  connection = local.conn
  extra      = local.fn
  note       = local.derived
  password   = "CANARY-keyname"
  tags = {
    token = "CANARY-keyname"
    team  = "payments"
  }
  instance_class = "db.t3.micro"
}

resource "aws_ssm_parameter" "m" {
  for_each = var.map_secret
  name     = "p"
  value    = "v"
}

resource "aws_s3_bucket" "plain" {
  bucket = "visible-bucket"
}

module "child" {
  source     = "./child"
  password   = "CANARY-modinput"
  from_root  = var.root_feed
  from_tfv   = var.api_pw
  from_local = local.pl
  doc        = <<EOT
{"token": "CANARY-heredoc"}
EOT
  cfg = {
    alpha = "CANARY-obj1"
    nested = {
      beta = "CANARY-obj2"
    }
  }
  payload = jsonencode({ k = "CANARY-json", n = 1 })
}

module "each" {
  source   = "./child2"
  for_each = toset(var.keys)
  password = each.key
}

output "root_derived" {
  value     = "${local.derived}-CANARY-out-derived"
  sensitive = true
}
output "via_child" {
  value = module.child.derived
}
output "visible" {
  value = "visible-out"
}
'''

CHILD = '''
variable "password" {
  sensitive = true
}
variable "from_root" {
  sensitive = true
}
variable "from_tfv" {
  sensitive = true
}
variable "from_local" {
  sensitive = true
}
variable "doc" {
  sensitive = true
}
variable "cfg" {
  sensitive = true
}
variable "payload" {
  sensitive = true
}

resource "aws_ssm_parameter" "p" {
  name  = "child-param"
  value = var.password
}
resource "aws_s3_bucket" "b" {
  bucket = "child-bucket"
}

output "lit" {
  value     = "CANARY-out-literal"
  sensitive = true
}
output "derived" {
  value     = var.password
  sensitive = true
}
output "plain" {
  value = "child-plain"
}
'''

CHILD2 = '''
variable "password" {
  sensitive = true
}
resource "aws_ssm_parameter" "p" {
  name  = "each-param"
  value = var.password
}
'''

BROKEN = 'resource "aws_x" "y" {\n  oops = = CANARY-parse-bare\n  password = "CANARY-parse-pw"\n}\n'

APP_MODULE = '''
variable "name" {}
variable "db_password" {
  sensitive = true
}
resource "aws_ssm_parameter" "app" {
  name  = var.name
  value = var.db_password
}
'''

TG_OK = '''
terraform {
  source = "../../modules/app"
}
inputs = {
  name        = "app-name"
  db_password = "CANARY-tg-input"
}
'''

TG_BAD = '''
inputs = {
  token = "CANARY-tg-parse"
  x = =
}
'''

PLAN = {
    "resource_changes": [
        {
            "address": "aws_db_instance.d",
            "change": {
                "actions": ["update"],
                "after": {
                    "identifier": "visible-plain",
                    "password": "CANARY-plan-after-sens",
                    "extra": "CANARY-plan-before-sens",
                    "connection": "CANARY-plan-closure",
                    "instance_class": "db.t3.micro",
                },
                "after_sensitive": {"password": True},
                "before_sensitive": {"extra": True},
                "after_unknown": {},
            },
        },
        {
            "address": 'module.each["CANARY-plan-key"].aws_ssm_parameter.p',
            "change": {"actions": ["create"], "after": {"name": "each-param"}, "after_sensitive": {}},
        },
        {
            "address": 'aws_ssm_parameter.unknown["CANARY-plan-key"]',
            "change": {"actions": ["create"], "after": {"name": "x"}},
        },
    ]
}

STATE = {
    "values": {
        "root_module": {
            "resources": [
                {
                    "address": "aws_db_instance.d",
                    "type": "aws_db_instance",
                    "name": "d",
                    "values": {"identifier": "visible-plain", "extra": "CANARY-state-sens", "instance_class": "db.t3.micro"},
                    "sensitive_values": {"extra": True},
                }
            ]
        }
    }
}


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _build_repo(root: Path) -> None:
    (root / ".git").mkdir(parents=True)
    _write(root / "main.tf", MAIN)
    _write(root / "child" / "main.tf", CHILD)
    _write(root / "child2" / "main.tf", CHILD2)
    _write(root / "broken.tf", BROKEN)
    _write(root / "terraform.tfvars", 'db_pw = "CANARY-tfvars-sens"\n')
    _write(root / "secrets.auto.tfvars", 'api_pw = "CANARY-auto-tfvars"\n')
    _write(root / "modules" / "app" / "main.tf", APP_MODULE)
    _write(root / "live" / "app" / "terragrunt.hcl", TG_OK)
    _write(root / "live" / "bad" / "terragrunt.hcl", TG_BAD)


def _blob(db: Path) -> bytes:
    data = b""
    for suffix in ("", "-journal", "-wal", "-shm"):
        path = Path(str(db) + suffix)
        if path.exists():
            data += path.read_bytes()
    return data


def _vacuumed(db: Path, tmp: Path) -> bytes:
    copy = tmp / "vacuumed.db"
    shutil.copy(db, copy)
    conn = sqlite3.connect(copy)
    conn.execute("VACUUM")
    conn.close()
    return copy.read_bytes()


def _found(text: str | bytes) -> set[str]:
    raw = text if isinstance(text, bytes) else text.encode()
    return {name for name, canary in CANARIES.items() if canary.encode() in raw}


def _node_ids(db: Path) -> list[str]:
    conn = sqlite3.connect(db)
    try:
        return [str(r[0]) for r in conn.execute("SELECT id FROM nodes ORDER BY id")]
    finally:
        conn.close()


def _commands(db: Path, db2: Path, ids: list[str]) -> list[list[str]]:
    base = ["--db", str(db)]
    cmds: list[list[str]] = [["map", *base]]
    cmds += [["map", *base, "--format", "json"], ["map", *base, "--recommend-workflow"]]
    for fmt in ("markdown", "ids", "json"):
        cmds.append(["query", *base, "--format", fmt])
        cmds.append(["query", *base, "--kind", "variable", "--format", fmt])
        cmds.append(["query", *base, "--kind", "output", "--format", fmt])
    for where in ("password=x", "extra=x", "connection=x", "identifier=visible-plain", "token=x", "value=x", "default=x"):
        cmds.append(["query", *base, "--where", where, "--format", "json"])
    for fmt in ("markdown", "json", "sarif"):
        cmds.append(["exposure", *base, "--format", fmt])
    cmds.append(["route", *base, "--prompt", "which resources are public"])
    cmds.append(["route", *base, "--prompt", "which resources are public", "--format", "markdown"])
    for fmt in ("json", "markdown"):
        cmds.append(["delta", "--base-db", str(db), "--head-db", str(db2), "--format", fmt, "--full"])
    for node in ids:
        for fmt in ("markdown", "json"):
            cmds.append(["show", *base, node, "--format", fmt])
        for fmt in ("xml", "markdown", "json"):
            cmds.append(["slice", *base, node, "--format", fmt, "--depth", "2"])
        for fmt in ("markdown", "json", "hybrid"):
            cmds.append(["impact", *base, node, "--format", fmt])
    return cmds


def _scan(tmp_path: Path, capsys: pytest.CaptureFixture[str], with_plan: bool = True) -> dict[str, Any]:
    """Build the repo, sync it twice, run everything; return where each canary was seen."""
    root = tmp_path / "repo"
    _build_repo(root)
    plan = tmp_path / "plan.json"
    state = tmp_path / "state.json"
    plan.write_text(json.dumps(PLAN))
    state.write_text(json.dumps(STATE))
    db, db2 = tmp_path / "g.db", tmp_path / "h.db"
    args = ["sync", str(root), "--db", str(db)]
    if with_plan:
        args += ["--plan", str(plan), "--state", str(state)]
    assert main(args) == 0
    assert main(["sync", str(root), "--db", str(db2)]) == 0
    capsys.readouterr()
    seen: dict[str, Any] = {"db": _found(_blob(db)), "vacuum": _found(_vacuumed(db, tmp_path)), "out": {}, "db_path": db}
    for argv in _commands(db, db2, _node_ids(db)):
        main(argv)
        captured = capsys.readouterr()
        hit = _found(captured.out + captured.err)
        if hit:
            seen["out"][" ".join(argv[:3])] = hit
    return seen


@pytest.fixture
def scan(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    return _scan(tmp_path, capsys)


def test_no_canary_reaches_the_database_or_any_command(scan: dict[str, Any]) -> None:
    assert scan["db"] == set(), f"persisted in SQLite: {scan['db']}"
    assert scan["vacuum"] == set(), f"persisted in free pages: {scan['vacuum']}"
    assert scan["out"] == {}, f"printed by a command: {scan['out']}"


def test_general_questions_still_work(scan: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    db = scan["db_path"]
    capsys.readouterr()
    assert main(["query", "--db", str(db), "--where", "instance_class=db.t3.micro", "--format", "ids"]) == 0
    assert "aws_db_instance.d" in capsys.readouterr().out.split()
    assert main(["query", "--db", str(db), "--where", "bucket=visible-bucket", "--format", "ids"]) == 0
    assert "aws_s3_bucket.plain" in capsys.readouterr().out.split()
    assert main(["query", "--db", str(db), "--where", "bucket=child-bucket", "--format", "ids"]) == 0
    assert "module.child.aws_s3_bucket.b" in capsys.readouterr().out.split()
    assert main(["show", "--db", str(db), "aws_db_instance.d"]) == 0
    out = capsys.readouterr().out
    assert "visible-plain" in out and "payments" in out  # ordinary values and tags still resolve
    assert main(["show", "--db", str(db), "output.visible"]) == 0
    assert "visible-out" in capsys.readouterr().out


def test_secret_paths_are_unresolved_never_guessed(scan: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    db = scan["db_path"]
    capsys.readouterr()
    assert main(["show", "--db", str(db), "aws_db_instance.d", "--format", "json"]) == 0
    attrs = {a["path"]: a for a in json.loads(capsys.readouterr().out)["attributes"]}
    for secret in ("connection", "extra", "note", "password", "tags.token"):
        assert "unresolved" in attrs[secret], secret
    assert attrs["identifier"]["value"] == "visible-plain"


def test_references_survive_scrubbing_as_edges(scan: dict[str, Any]) -> None:
    conn = sqlite3.connect(scan["db_path"])
    try:
        edges = {(r[0], r[1], r[2]) for r in conn.execute("SELECT src, dst, kind FROM edges")}
    finally:
        conn.close()
    assert ("local.conn", "aws_db_instance.d", "REFERENCES") not in edges  # direction: resource -> local
    assert ("aws_db_instance.d", "local.conn", "REFERENCES") in edges
    assert ("var.root_feed", "module.child.var.from_root", "MODULE_INPUT") in edges
    assert ("local.pl", "module.child.var.from_local", "MODULE_INPUT") in edges
    assert ("aws_db_instance.d", "local.fn", "REFERENCES") in edges


def test_upstream_taint_marks_root_variables(scan: dict[str, Any]) -> None:
    conn = sqlite3.connect(scan["db_path"])
    try:
        rows = {r[0]: json.loads(r[1]) for r in conn.execute("SELECT id, attrs_json FROM nodes WHERE kind = 'variable'")}
    finally:
        conn.close()
    assert rows["var.root_feed"]["sensitive"] is True and rows["var.root_feed"]["sensitive_inferred"] is True
    assert rows["var.api_pw"]["sensitive"] is True
    assert rows["var.root_feed"]["default"] == "<redacted>"
    assert "sensitive_inferred" not in rows["var.db_pw"]


def test_instance_labels_derived_from_a_secret_are_opaque(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "repo"
    _build_repo(root)
    db = tmp_path / "noplan.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    capsys.readouterr()
    assert main(["query", "--db", str(db), "--kind", "resource", "--format", "ids"]) == 0
    ids = capsys.readouterr().out.split()
    assert 'aws_ssm_parameter.m["<redacted:1>"]' in ids  # for_each over a sensitive map
    assert not any("CANARY" in i for i in ids)
    assert main(["query", "--db", str(db), "--module", "module.each*", "--kind", "resource", "--format", "json"]) == 0
    rows = json.loads(capsys.readouterr().out)["results"]
    assert rows and all(r["match"] == "possible" for r in rows)  # the set of instances is never claimed


def test_plan_values_are_scrubbed_and_keys_masked(scan: dict[str, Any]) -> None:
    conn = sqlite3.connect(scan["db_path"])
    try:
        rows = conn.execute("SELECT node_id, instance, address, planned_json, state_values_json FROM plan_data").fetchall()
        diag = conn.execute("SELECT message FROM diagnostics WHERE code = 'PLAN_UNMATCHED'").fetchall()
    finally:
        conn.close()
    by_node = {r[0]: r for r in rows}
    planned = json.loads(by_node["aws_db_instance.d"][3])
    assert planned["identifier"] == "visible-plain" and planned["instance_class"] == "db.t3.micro"
    for attr in ("password", "extra", "connection"):
        assert planned[attr] == "<redacted>", attr
    state = json.loads(by_node["aws_db_instance.d"][4])
    assert state["extra"] == "<redacted>"
    each = by_node["module.each.aws_ssm_parameter.p"]
    assert each[1] == "<redacted:1>" and each[2] == 'module.each["<redacted:1>"].aws_ssm_parameter.p'
    assert diag and all("CANARY" not in d[0] for d in diag)


def test_plan_file_is_read_through_confine(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import os

    root = tmp_path / "repo"
    _build_repo(root)
    fifo = tmp_path / "plan.fifo"
    os.mkfifo(fifo)
    db = tmp_path / "g.db"
    assert main(["sync", str(root), "--db", str(db), "--plan", str(fifo)]) == 2  # not a regular file: refused, no hang
    assert "not a regular file" in capsys.readouterr().err
    assert not db.exists()  # a failed sync leaves nothing behind
    big = tmp_path / "big.json"
    big.write_text("{}")
    from infragraph_slicer import confine

    old = confine.MAX_AUTHORIZED_BYTES
    try:
        confine.MAX_AUTHORIZED_BYTES = 1
        assert main(["sync", str(root), "--db", str(db), "--plan", str(big)]) == 2
    finally:
        confine.MAX_AUTHORIZED_BYTES = old


def test_failed_sync_keeps_the_previous_database(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "repo"
    _build_repo(root)
    db = tmp_path / "g.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    before = db.read_bytes()
    assert main(["sync", str(root), "--db", str(db), "--plan", str(tmp_path / "missing.json")]) == 2
    assert db.read_bytes() == before
    assert not Path(str(db) + ".sync-tmp").exists()


def test_old_database_contents_never_survive_a_resync(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "repo"
    _build_repo(root)
    db = tmp_path / "g.db"
    conn = sqlite3.connect(db)  # a database written by an older tool, secret in a free page
    conn.execute("CREATE TABLE junk(x TEXT)")
    conn.execute("INSERT INTO junk VALUES ('CANARY-def-sens')")
    conn.commit()
    conn.close()
    assert main(["sync", str(root), "--db", str(db)]) == 0
    assert b"CANARY-def-sens" not in _blob(db)


def test_parse_errors_carry_code_line_and_fixed_message(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "repo"
    _build_repo(root)
    db = tmp_path / "g.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    conn = sqlite3.connect(db)
    rows = conn.execute("SELECT file, line, code, message FROM diagnostics WHERE code IN ('PARSE_ERROR', 'TG_PARSE_ERROR')").fetchall()
    files = conn.execute("SELECT path, error FROM files WHERE parsed_ok = 0").fetchall()
    conn.close()
    tf = [r for r in rows if r[0] == "broken.tf"]
    assert tf and tf[0][1] == 2 and tf[0][3] == "file could not be parsed (syntax error)"
    tg = [r for r in rows if r[2] == "TG_PARSE_ERROR"]
    assert tg and all("CANARY" not in r[3] for r in tg)
    assert all("CANARY" not in str(f[1]) for f in files)


def test_every_reader_uses_the_confined_budgeted_reader(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Registry manifest, declaration pre-scan and tfvars digests all spend the sync budget."""
    from infragraph_slicer import confine

    root = tmp_path / "repo"
    _build_repo(root)
    (root / ".terraform" / "modules").mkdir(parents=True)
    (root / ".terraform" / "modules" / "modules.json").write_text('{"Modules": []}')
    charged: list[str] = []
    original = confine.SyncBudget.charge

    def charge(self: confine.SyncBudget, size: int) -> bool:
        charged.append("x")
        return original(self, size)

    monkeypatch.setattr(confine.SyncBudget, "charge", charge)
    db = tmp_path / "g.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    conn = sqlite3.connect(db)
    digests = json.loads(conn.execute("SELECT value FROM meta WHERE key = 'tfvars_digests'").fetchone()[0])
    conn.close()
    assert set(digests) == {"terraform.tfvars", "secrets.auto.tfvars"}
    # one charge per distinct file: .tf, tfvars, manifest and terragrunt files, never twice for one file
    n_files = len([p for p in root.rglob("*") if p.is_file() and ".git" not in p.parts])
    assert 0 < len(charged) <= n_files


def test_sensitive_value_in_a_security_decision_is_possible_never_mitigated(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "repo"
    _write(
        root / "main.tf",
        'variable "cidr" {\n  sensitive = true\n  default   = "198.51.100.77/32"\n}\n'
        'resource "aws_security_group" "s" {\n  name = "s"\n  ingress {\n    from_port = 22\n    to_port = 22\n'
        '    protocol = "tcp"\n    cidr_blocks = [var.cidr]\n  }\n}\n'
        'resource "aws_db_instance" "db" {\n  identifier = "db"\n  publicly_accessible = true\n'
        "  vpc_security_group_ids = [aws_security_group.s.id]\n}\n",
    )
    db = tmp_path / "g.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    capsys.readouterr()
    assert main(["exposure", "--db", str(db), "--format", "json"]) == 0
    out = capsys.readouterr().out
    assert "198.51.100.77" not in out
    payload = json.loads(out)
    findings = [f for f in payload["findings"] if f["rule_id"] == "EXP001"]
    assert findings and all(f["confidence"] == "possible" for f in findings)  # UNRESOLVED, never dropped, never mitigated
    # the rest of the block is still queryable
    assert main(["query", "--db", str(db), "--where", "ingress.from_port=22", "--format", "ids"]) == 0
    assert "aws_security_group.s" in capsys.readouterr().out.split()


def test_sensitive_dependency_output_taints_the_consuming_stack(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "tg"
    (root / ".git").mkdir(parents=True)
    _write(root / "modules" / "b" / "main.tf", 'output "pw" {\n  value = "CANARY-dep-out"\n  sensitive = true\n}\noutput "pub" {\n  value = "public-value"\n}\n')
    _write(
        root / "modules" / "a" / "main.tf",
        'variable "plain" {}\nvariable "other" {}\nresource "aws_ssm_parameter" "p" {\n  name = var.other\n  value = var.plain\n}\n',
    )
    _write(root / "live" / "b" / "terragrunt.hcl", 'terraform {\n  source = "../../modules/b"\n}\n')
    _write(
        root / "live" / "a" / "terragrunt.hcl",
        'terraform {\n  source = "../../modules/a"\n}\ndependency "b" {\n  config_path = "../b"\n}\n'
        "inputs = {\n  plain = dependency.b.outputs.pw\n  other = dependency.b.outputs.pub\n}\n",
    )
    db = tmp_path / "g.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    assert b"CANARY-dep-out" not in _blob(db)
    conn = sqlite3.connect(db)
    rows = {r[0]: json.loads(r[1]) for r in conn.execute("SELECT id, attrs_json FROM nodes")}
    conn.close()
    # downstream of a sensitive dependency output: the whole text is withheld, the reference kept so the
    # resolver reports UNRESOLVED instead of losing the attribute; the secret itself lives in the scrubbed variable
    assert rows["module.stack_live__a.aws_ssm_parameter.p"]["value"] == "<redacted>${var.plain}"
    assert rows["module.stack_live__a.var.plain"]["sensitive"] is True
    assert rows["module.stack_live__a.aws_ssm_parameter.p"]["name"] == "${var.other}"  # the public output stays ordinary


# ---------------------------------------------------------------- mutation checks


def _unscrubbed(monkeypatch: pytest.MonkeyPatch) -> None:
    def passthrough(nodes: list[Any], tfvars: dict[str, Any] | None = None) -> sensitivity.Closure:
        return sensitivity.Closure(nodes=list(nodes), tfvars=dict(tfvars or {}))

    monkeypatch.setattr(sensitivity, "compute", passthrough)


def test_mutation_dead_closure_leaks(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    _unscrubbed(monkeypatch)
    seen = _scan(tmp_path, capsys)
    leaked = seen["db"]
    assert {"def-sens", "tfvars-sens", "auto-tfvars", "upstream-default", "modinput", "heredoc", "obj1", "json", "out-literal", "keyname"} <= leaked


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("_Solver.upstream", {"upstream-default", "auto-tfvars", "eachkey"}),
        ("_Solver.downstream", {"local-derived", "out-derived"}),
        ("has_sensitive_call", {"sensfn"}),
        ("key_is_secret", {"keyname"}),
    ],
)
def test_mutation_each_closure_rule_matters(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    target: str,
    expected: set[str],
) -> None:
    if target.startswith("_Solver."):
        monkeypatch.setattr(sensitivity._Solver, target.split(".", 1)[1], lambda self: False)  # pyright: ignore[reportPrivateUsage]
    elif target == "has_sensitive_call":
        monkeypatch.setattr(sensitivity, "has_sensitive_call", lambda value: False)
    else:
        monkeypatch.setattr(sensitivity, "key_is_secret", lambda key, value: False)
    seen = _scan(tmp_path, capsys, with_plan=False)
    leaked = seen["db"]
    assert leaked & expected, f"disabling {target} should leak one of {expected}, leaked {leaked}"
