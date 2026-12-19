"""Every possible finding names what is unresolved and why; no fallback text hides a missing reason."""
from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest

from infragraph_slicer import store, unresolved
from infragraph_slicer.exposure import Finding, Hop, evaluate
from infragraph_slicer.tf_extractor import sync_root

FIX = Path(__file__).parent / "incidents"
CORPUS = Path(os.environ.get("INFRAGRAPH_CORPUS_DB") or "/nonexistent/infragraph-corpus.sqlite")  # set INFRAGRAPH_CORPUS_DB to run the corpus check


def _possible(db: Path):
    conn = store.connect(db)
    try:
        return [f for f in evaluate(conn).findings if f.confidence == "possible"]
    finally:
        conn.close()


def _mk(confidence: str = "confirmed", possible_reason: str = "") -> Finding:
    return Finding("EXP001", "high", "t", "a", [Hop("a", "f.tf", 1, "w")], "r",
                   confidence=confidence, possible_reason=possible_reason)


def test_constructor_refuses_possible_without_a_reason():
    with pytest.raises(ValueError):
        _mk(confidence="possible")
    with pytest.raises(ValueError):
        _mk(confidence="possible", possible_reason="value unresolved")
    assert _mk("possible", "var.x has no value (no default; no caller or input passes it)")


def test_to_dict_never_invents_a_reason():
    f = _mk()
    f.confidence = "possible"  # bypassing set_possible must not be papered over
    with pytest.raises(ValueError):
        f.to_dict()


def test_set_possible_requires_a_reason():
    f = _mk()
    with pytest.raises(ValueError):
        f.set_possible("")
    f.set_possible("some files were left out of the scan")
    assert f.confidence == "possible"


def test_service_principal_without_scoping_says_exactly_that(tmp_path):
    db = tmp_path / "g.db"
    sync_root(FIX / "v9_service_principal_reason" / "tf", db)
    possible = _possible(db)
    assert [f.rule_id for f in possible] == ["EXP002"]
    f = possible[0]
    assert "SourceArn" in f.possible_reason and "SourceAccount" in f.possible_reason
    assert "value unresolved" not in f.to_dict()["possible_reason"]
    assert all("value unresolved" not in h.why for h in f.path), [h.why for h in f.path]


@pytest.mark.skipif(not CORPUS.is_file(), reason="corpus db not present")
def test_corpus_has_no_blank_or_generic_possible_reason():
    conn = sqlite3.connect(f"file:{CORPUS}?mode=ro", uri=True)
    conn.close()
    bad = [(f.rule_id, f.anchor, f.possible_reason) for f in _possible(CORPUS) if unresolved.is_generic(f.possible_reason)]
    assert bad == []


_KINDS_TF = '''
variable "v" {}
data "aws_iam_role" "d" {
  name = "x"
}
module "m" {
  source = "./m"
}
''' + "".join(
    'resource "aws_iam_role" "%s" {\n  name = "%s"\n  assume_role_policy = jsonencode({Version = "2012-10-17", Statement = [{Effect = "Allow", '
    'Principal = { AWS = %s }, Action = "sts:AssumeRole"}]})\n}\n' % (name, name, expr)
    for name, expr in (("rvar", "var.v"), ("rdata", "data.aws_iam_role.d.arn"), ("rmod", "module.m.arn"))
)


def test_resolver_names_var_data_source_and_module_output(tmp_path):
    root = tmp_path / "t"
    (root / "m").mkdir(parents=True)
    (root / "main.tf").write_text(_KINDS_TF)
    (root / "m" / "main.tf").write_text('variable "inner" {}\noutput "arn" {\n  value = var.inner\n}\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    got = {f.anchor: f.possible_reason for f in _possible(db) if f.rule_id in ("EXP006", "EXP003")}
    assert "var.v has no value" in got["aws_iam_role.rvar"], got
    assert "data.aws_iam_role.d.arn is a data source" in got["aws_iam_role.rdata"], got
    assert got["aws_iam_role.rmod"].startswith(("var.inner has no value", "module.m.arn")), got
    assert not any(unresolved.is_generic(v) for v in got.values())
