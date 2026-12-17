"""One path: sensitivity.compute is the only place that decides what is secret.

Provenance records locations only; secret map keys reached by index, lookup, try, element or values are caught by the
closure; unresolved expressions print their (closure-scrubbed) raw text again; slices rebuild bodies from stored attrs."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import sensitivity, slicer, store, terragrunt, tg_provenance
from infragraph_slicer.cli import main
from infragraph_slicer.query import show
from infragraph_slicer.store import NodeRecord
from infragraph_slicer.tf_extractor import sync_root

MODULE = 'variable "name" { default = "d" }\nresource "aws_s3_bucket" "b" { bucket = var.name }\n'
MODULE_AF = "".join(f'variable "{v}" {{ default = "d" }}\n' for v in "abcdef") + 'resource "aws_s3_bucket" "b" { bucket = var.a }\n'
CANARIES = ("CANARY_ONE", "CANARY_TWO", "CANARY_THREE", "CANARY_FOUR", "CANARY_FIVE")


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _tg_root(tmp_path: Path, hcl: str, module: str = MODULE) -> Path:
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    _w(root / "mod" / "main.tf", module)
    _w(root / "live" / "a" / "terragrunt.hcl", hcl)
    return root


STACK = f"module.{terragrunt.stack_name('live/a')}"


def _db_bytes(db: Path) -> str:
    con = sqlite3.connect(db)
    return "\n".join(str(v) for table in ("nodes", "edges", "diagnostics", "meta") for row in con.execute(f"select * from {table}") for v in row)


def _all_stdout(db: Path, capsys: pytest.CaptureFixture[str], addresses: list[str]) -> str:
    """The stdout of every command that can print a node."""
    capsys.readouterr()
    chunks: list[str] = []
    for address in addresses:
        for fmt in ("markdown", "json"):
            main(["show", "--db", str(db), address, "--format", fmt, "--full-raw"])
            chunks.append(capsys.readouterr().out)
    for args in (["query", "--kind", "module", "--format", "json"], ["query", "--kind", "resource", "--format", "json"], ["query", "--kind", "variable", "--format", "json"]):
        main([args[0], "--db", str(db), *args[1:]])
        chunks.append(capsys.readouterr().out)
    for fmt in ("xml", "markdown", "json"):
        main(["slice", "--db", str(db), addresses[0], "--format", fmt])
        chunks.append(capsys.readouterr().out)
    return "\n".join(chunks)


# ------------------------------------------------------------------ secret map keys reached every way


SECRET_ACCESS_HCL = (
    'locals {\n  cfg = { db_password = "CANARY_ONE", api_token = "CANARY_TWO", region = "eu-west-1" }\n'
    '  nested = { creds = { secret_key = "CANARY_THREE" } }\n  tok = try(local.cfg.api_token, "x")\n}\n'
    'terraform { source = "../../mod" }\n'
    'remote_state {\n  backend = "s3"\n  config = {\n    bucket = local.cfg["db_password"]\n'
    '    key = lookup(local.cfg, "api_token", "x")\n    region = local.nested.creds["secret_key"]\n'
    '    dynamodb_table = local.tok\n    workspace_key_prefix = element(values(local.cfg), 0)\n  }\n}\n'
    'generate "p" {\n  path = "provider.tf"\n  contents = <<EOF\nprovider "aws" {\n  region = "${local.cfg["db_password"]}"\n'
    '  alias = "${lookup(local.cfg, "api_token", "x")}"\n  allowed_account_ids = ["${try(local.cfg.api_token, "x")}"]\n}\nEOF\n}\n'
    'inputs = {\n  a = local.cfg["db_password"]\n  b = lookup(local.cfg, "api_token", "x")\n  c = local.nested.creds["secret_key"]\n'
    '  d = try(local.cfg.api_token, "x")\n  e = element(values(local.cfg), 0)\n  f = local.cfg["region"]\n}\n'
)


def test_secret_keys_by_index_lookup_try_element_values_never_reach_the_db_or_any_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = tmp_path / "g.db"
    sync_root(_tg_root(tmp_path, SECRET_ACCESS_HCL, MODULE_AF), db)
    blob = _db_bytes(db) + _all_stdout(db, capsys, [STACK, "aws_s3_bucket.b"])
    for canary in CANARIES:
        assert canary not in blob, canary
    conn = store.connect(db)
    try:
        stack = show(conn, STACK)["stack"]
    finally:
        conn.close()
    state = stack["remote_state"]["config"]
    assert all(str(state[k]).startswith("<redacted>") for k in ("bucket", "key", "region", "dynamodb_table", "workspace_key_prefix"))
    (prov,) = stack["providers"]
    assert all(str(prov[k]).startswith("<redacted>") for k in ("region", "alias", "allowed_account_ids"))


def test_a_non_secret_key_of_the_same_map_is_not_over_redacted(tmp_path: Path) -> None:
    db = tmp_path / "g.db"
    sync_root(_tg_root(tmp_path, SECRET_ACCESS_HCL, MODULE_AF), db)
    con = sqlite3.connect(db)
    attrs = json.loads(con.execute("select attrs_json from nodes where id = ?", (STACK,)).fetchone()[0])
    assert attrs["f"] == "eu-west-1"
    assert all(str(attrs[k]).startswith("<redacted>") for k in "abcde")


def _node(kind: str, name: str, attrs: dict[str, Any]) -> NodeRecord:
    node_id = f"{kind}.{name}" if kind in ("local", "variable") else f"aws_x.{name}"
    return NodeRecord(node_id, kind, "aws_x" if kind == "resource" else kind, name, "", "main.tf", 1, 1, attrs)


def test_the_closure_taints_consumers_of_secret_keys_in_graph_nodes() -> None:
    cfg = _node("local", "cfg", {"value": {"db_password": "CANARY_ONE", "api_token": "CANARY_TWO", "region": "r"}})
    nested = _node("local", "nested", {"value": {"creds": {"secret_key": "CANARY_THREE"}, "name": "n"}})
    consumers = {
        "idx": '${local.cfg["db_password"]}-LIT',
        "look": '${lookup(local.cfg, "api_token", "x")}-LIT',
        "try": '${try(local.cfg.api_token, "x")}-LIT',
        "path": '${local.nested.creds["secret_key"]}-LIT',
        "whole": '${element(values(local.cfg), 0)}-LIT',
        "nest": '${jsonencode({a = "pre-${local.cfg.api_token}-post"})}',
        "plain": '${local.cfg["region"]}-LIT',
        "plain2": '${local.nested.name}-LIT',
    }
    res = _node("resource", "r", dict(consumers))
    out = sensitivity.compute([cfg, nested, res]).nodes
    got = next(n for n in out if n.kind == "resource").attrs
    for key in ("idx", "look", "try", "path", "whole"):
        assert "LIT" not in got[key] and got[key].startswith("<redacted>${"), key
    assert "pre-" not in got["nest"] and "-post" not in got["nest"] and "${local.cfg}" in got["nest"] and got["nest"].startswith("<redacted>")
    assert got["plain"] == consumers["plain"] and got["plain2"] == consumers["plain2"]  # an ordinary key is not over-redacted
    blob = json.dumps([n.attrs for n in out])
    assert not any(c in blob for c in CANARIES[:3])


def test_raw_text_is_kept_verbatim_only_when_nothing_in_it_looks_secret_or_tainted() -> None:
    sec = NodeRecord("var.pw", "variable", "variable", "pw", "", "main.tf", 1, 1, {"default": "x", "sensitive": True})
    ok = NodeRecord("var.pub", "variable", "variable", "pub", "", "main.tf", 1, 1, {"default": "y"})
    attrs = {
        "keep": '${jsonencode({a = "pre-${var.pub}-post", c = "plain"})}',
        "tainted": '${format("LIT %s", var.pw)}',
        "fallback": '${try(var.pw, "LIT")}',
        "keyword": '${jsonencode({db = {password = "LIT"}})}',
        "sens": '${sensitive("LIT")}',
    }
    out = sensitivity.compute([sec, ok, _node("resource", "r", attrs)]).nodes
    got = next(n for n in out if n.kind == "resource").attrs
    assert got["keep"] == attrs["keep"]
    for key in ("tainted", "fallback", "keyword", "sens"):
        assert got[key].startswith("<redacted>") and "LIT" not in got[key], key
    assert "${var.pw}" in got["tainted"] and "${var.pw}" in got["fallback"]  # the edge survives


# ------------------------------------------------------------------ provenance: locations only, no tracer decisions


def test_the_tracer_makes_no_secret_decision_and_provenance_holds_no_values(tmp_path: Path) -> None:
    assert not hasattr(tg_provenance, "expression_touches_secret")
    assert not hasattr(tg_provenance.Trace, "tainted") and "sensitive" not in tg_provenance.Trace.__dataclass_fields__
    hcl = (
        'locals {\n  env = "VALUE_LITERAL_XYZ"\n}\nterraform { source = "../../mod" }\n'
        'inputs = {\n  name = "${local.env}-VALUE_SUFFIX_XYZ"\n}\n'
    )
    db = tmp_path / "g.db"
    sync_root(_tg_root(tmp_path, hcl), db)
    conn = store.connect(db)
    try:
        stack = show(conn, STACK)["stack"]
    finally:
        conn.close()
    prov = json.dumps([stack["inputs_provenance"], stack.get("source_provenance")])
    assert "VALUE_LITERAL_XYZ" not in prov and "VALUE_SUFFIX_XYZ" not in prov
    entry = next(p for p in stack["inputs_provenance"] if p["input"] == "name")
    assert {k for src in entry["sources"] for k in src} <= {"file", "line", "kind", "via"}
    assert any("local.env" in step for src in entry["sources"] for step in src.get("via", []))
    assert "__derive__" not in _db_bytes(db)  # the derivation records never persist


def test_a_budget_cut_trace_is_unresolved_never_the_raw_value(tmp_path: Path) -> None:
    junk = ", ".join(f'"j{i}"' for i in range(600))
    hcl = (
        f'locals {{\n  junk = [{junk}]\n  v = "CANARY_FOUR"\n}}\nterraform {{ source = "../../mod" }}\n'
        'inputs = {\n  name = "${local.junk[0]}-${local.v}"\n}\n'
    )
    db = tmp_path / "g.db"
    sync_root(_tg_root(tmp_path, hcl), db)
    assert "CANARY_FOUR" not in _db_bytes(db)
    con = sqlite3.connect(db)
    attrs = json.loads(con.execute("select attrs_json from nodes where id = ?", (STACK,)).fetchone()[0])
    assert "tg_unresolved" in attrs["name"]


def test_generate_contents_that_are_not_inline_provider_text_are_unresolved_with_a_reason(tmp_path: Path) -> None:
    hcl = (
        'terraform { source = "../../mod" }\n'
        'generate "a" {\n  path = "a.tf"\n  contents = file("provider.tpl")\n}\n'
        'generate "b" {\n  path = "b.tf"\n  contents = templatefile("provider.tpl", { x = 1 })\n}\n'
        'generate "c" {\n  path = "c.tf"\n  contents = <<EOF\nprovider "aws" {\n  region = "${local.nope}"\n}\nEOF\n}\ninputs = {}\n'
    )
    db = tmp_path / "g.db"
    sync_root(_tg_root(tmp_path, hcl), db)
    conn = store.connect(db)
    try:
        providers = show(conn, STACK)["stack"]["providers"]
    finally:
        conn.close()
    by = {p["generate"]: p for p in providers}
    assert by["a"].get("unresolved") and by["b"].get("unresolved")
    assert str(by["c"]["region"]).startswith("UNRESOLVED")


# ------------------------------------------------------------------ show prints the raw expression again


IAM_TF = (
    'variable "ext" {\n  type = string\n  sensitive = true\n  default = "CANARY_FIVE"\n}\nvariable "acct" {}\n'
    'resource "aws_iam_role" "open" {\n  name = "open"\n  assume_role_policy = jsonencode({\n    Statement = [{\n'
    '      Effect = "Allow"\n      Principal = { AWS = "arn:aws:iam::${var.acct}:root" }\n      Action = "sts:AssumeRole"\n'
    '      Condition = { StringEquals = { "sts:ExternalId" = "fixed-${var.acct}" } }\n      NotPrincipal = { AWS = "arn:aws:iam::222:root" }\n    }]\n  })\n}\n'
    'resource "aws_iam_role" "guarded" {\n  name = "guarded"\n  assume_role_policy = jsonencode({\n    Statement = [{\n'
    '      Effect = "Allow"\n      Principal = { AWS = "arn:aws:iam::${var.acct}:root" }\n'
    '      Condition = { StringEquals = { "sts:ExternalId" = "pre-${var.ext}-post" } }\n    }]\n  })\n}\n'
)


def _iam_db(tmp_path: Path) -> Path:
    root = tmp_path / "iam"
    (root / ".git").mkdir(parents=True)
    _w(root / "main.tf", IAM_TF)
    db = tmp_path / "iam.db"
    sync_root(root, db)
    return db


def test_show_restores_the_raw_expression_of_an_unresolved_iam_policy(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _iam_db(tmp_path)
    capsys.readouterr()
    assert main(["show", "--db", str(db), "aws_iam_role.open"]) == 0
    out = capsys.readouterr().out
    assert "assume_role_policy = UNRESOLVED" in out
    for fragment in ("sts:ExternalId", "NotPrincipal", "arn:aws:iam::222:root", "sts:AssumeRole", "${var.acct}"):
        assert fragment in out, fragment
    conn = store.connect(db)
    try:
        (attr,) = [a for a in show(conn, "aws_iam_role.open")["attributes"] if a["path"] == "assume_role_policy"]
    finally:
        conn.close()
    assert "sts:ExternalId" in attr["raw"] and attr["refs"] == ["var.acct"]


def test_a_policy_that_references_a_sensitive_var_shows_the_reference_and_no_derived_text(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _iam_db(tmp_path)
    capsys.readouterr()
    assert main(["show", "--db", str(db), "aws_iam_role.guarded"]) == 0
    out = capsys.readouterr().out
    assert "UNRESOLVED" in out and "var.ext" in out and "var.acct" in out  # the edges stay, the text is withheld
    assert "sts:ExternalId" not in out and "arn:aws:iam::" not in out
    assert "pre-" not in out and "-post" not in out and "CANARY_FIVE" not in out
    assert "CANARY_FIVE" not in _db_bytes(db)


def test_long_raw_text_is_cut_with_a_marker_and_full_raw_shows_all(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "long"
    (root / ".git").mkdir(parents=True)
    pad = "x" * 400
    _w(root / "main.tf", f'variable "v" {{}}\nresource "aws_s3_bucket" "b" {{\n  bucket = "${{var.v}}-{pad}"\n}}\n')
    db = tmp_path / "long.db"
    sync_root(root, db)
    capsys.readouterr()
    main(["show", "--db", str(db), "aws_s3_bucket.b"])
    short = capsys.readouterr().out
    assert "truncated" in short and pad not in short
    main(["show", "--db", str(db), "aws_s3_bucket.b", "--full-raw"])
    assert pad in capsys.readouterr().out


def test_disabling_the_closure_on_raw_text_leaks_a_canary(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "mut"
    (root / ".git").mkdir(parents=True)
    _w(root / "main.tf", 'variable "s" {\n  sensitive = true\n}\nresource "aws_s3_bucket" "b" {\n  bucket = "${var.s}-CANARY_TAIL"\n}\n')

    def shown(db: Path) -> str:
        capsys.readouterr()
        main(["show", "--db", str(db), "aws_s3_bucket.b", "--full-raw"])
        return capsys.readouterr().out + _db_bytes(db)

    clean = tmp_path / "clean.db"
    sync_root(root, clean)
    assert "CANARY_TAIL" not in shown(clean)
    monkeypatch.setattr(sensitivity._Scrubber, "_redact_raw", lambda self, text: False)  # pyright: ignore[reportPrivateUsage]
    leaky = tmp_path / "leaky.db"
    sync_root(root, leaky)
    assert "CANARY_TAIL" in shown(leaky)  # the closure is what keeps raw text clean: remove it and the canary shows


# ------------------------------------------------------------------ slice bodies come from stored attributes


def test_slice_body_is_rebuilt_from_stored_attributes_not_from_the_source_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _iam_db(tmp_path)
    assert not hasattr(slicer, "confine")  # the slicer cannot read a source file
    capsys.readouterr()
    assert main(["slice", "--db", str(db), "aws_iam_role.open", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    body = payload["targets"][0]["source"]
    assert body.startswith('resource aws_iam_role "open" {') and "sts:ExternalId" in body and "assume_role_policy = jsonencode(" in body
    uses = {u["id"]: u for u in payload["targets"][0]["uses"]}
    assert "source" in uses["var.acct"]
    capsys.readouterr()
    main(["slice", "--db", str(db), "aws_iam_role.guarded", "--format", "json"])
    guarded = capsys.readouterr().out
    assert "CANARY_FIVE" not in guarded and "pre-" not in guarded


def test_slice_has_no_line_based_redactor() -> None:
    assert not hasattr(slicer, "_redact_line") and not hasattr(slicer, "_read_block")


# ------------------------------------------------------------------ review fixes: inline secrets, adjacent literals, adjacent templates

_INLINE = '''variable "unk" {}
variable "p" { default = "pp" }
variable "n" { default = "nn" }
resource "aws_instance" "b" {
  user_data   = jsonencode({ password = "CANARY_INLINE1", host = var.unk })
  description = "${var.unk}-${jsonencode({ token = "CANARY_INLINE2" })}"
  hostname    = merge(local.base, { api_key = "CANARY_INLINE3", u = var.unk })
  subnet_id   = var.unk == "x" ? "a" : jsonencode({ "db_password" = "CANARY_INLINE6" })
}
resource "aws_s3_bucket" "m" { bucket = "${var.p}-${var.n}" }
locals { base = {} }
'''


def _inline_db(tmp_path: Path) -> Path:
    src = tmp_path / "fx"
    _w(src / "main.tf", _INLINE)
    db = tmp_path / "d.db"
    assert main(["sync", "--db", str(db), str(src)]) == 0
    return db


def test_secret_keyed_literals_inside_expressions_and_literals_beside_a_secret_never_reach_sqlite_or_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _inline_db(tmp_path)
    blob = _db_bytes(db) + _all_stdout(db, capsys, ["aws_instance.b"])
    main(["show", "--db", str(db), "aws_instance.b"])
    blob += capsys.readouterr().out
    assert "CANARY_" not in blob


def test_adjacent_templates_keep_their_source_text_in_slice_and_show(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _inline_db(tmp_path)
    capsys.readouterr()
    main(["slice", "--db", str(db), "aws_s3_bucket.m", "--format", "json"])
    body = json.loads(capsys.readouterr().out)["targets"][0]["source"]
    assert 'bucket = "${var.p}-${var.n}"' in body
    from infragraph_slicer import values

    assert values.whole_template_body("${var.p}-${var.n}") is None
    assert values.whole_template_body("${var.p}") == "var.p"
