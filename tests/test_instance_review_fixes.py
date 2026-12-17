"""Review fixes for instance resolution: nothing is pruned on a guess, and key sets stay exact."""

from __future__ import annotations

from pathlib import Path

import pytest

from infragraph_slicer import query as Q
from infragraph_slicer import store, values
from infragraph_slicer.exposure import _Graph  # pyright: ignore[reportPrivateUsage]
from infragraph_slicer.store import NodeRecord
from infragraph_slicer.tf_extractor import sync_root


def _graph(tmp_path: Path, files: dict[str, str]) -> _Graph:
    root = tmp_path / "stack"
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    db = tmp_path / "g.db"
    sync_root(root, db)
    return _Graph(store.connect(db))


def _entities(tmp_path: Path, files: dict[str, str], node_id: str) -> list[tuple[str, str]]:
    graph = _graph(tmp_path, files)
    node = graph.by_id.get(node_id)
    if node is None:
        return []
    return [(e.address, e.possible) for e in Q.entities_of(graph, node)]


def _resolve(expr: str) -> values.Resolution:
    node = NodeRecord("local.x", "local", "local", "x", "", "main.tf", 1, 1, {})
    return values.ValueResolver({}).resolve(node, "${" + expr + "}")


SRC = 'resource "aws_s3_bucket" "src" {\n  bucket = "src"\n}\n'
DATA = 'data "aws_caller_identity" "c" {}\n'
TARGET = 'resource "aws_s3_bucket_policy" "this" {\n  %s\n  bucket = "x"\n}\n'
NODE = "aws_s3_bucket_policy.this"


def _main(attr: str, extra: str = "") -> dict[str, str]:
    return {"main.tf": extra + SRC + TARGET % attr}


# ---- index after a list literal / for expression ------------------------------

def test_index_after_list_literal_resolves_the_element() -> None:
    assert _resolve('["a","b"][1]').values == ("b",)
    assert _resolve('["a","b"][1] == "b"').values == (True,)
    assert _resolve('[for x in ["a","b"] : x][0]').values == ("a",)


def test_unknown_element_index_stays_unresolved() -> None:
    assert _resolve('["a", aws_s3_bucket.src.id][1]').unresolved


def test_count_from_indexed_for_expression_is_kept(tmp_path: Path) -> None:
    attr = 'count = [for x in local.arr : x][0] == "a" ? 1 : 0'
    found = _entities(tmp_path, _main(attr, 'locals {\n  arr = ["a"]\n}\n'), NODE)
    assert found


def test_count_from_indexed_unknown_stays_possible(tmp_path: Path) -> None:
    found = _entities(tmp_path, _main('count = [aws_s3_bucket.src.id, "b"][0] == "x" ? 1 : 0'), NODE)
    assert found and found[0][1]


# ---- caller account id is not a literal ----------------------------------------

@pytest.mark.parametrize(
    "attr",
    [
        'count = data.aws_caller_identity.c.account_id == "123456789012" ? 1 : 0',
        'count = data.aws_caller_identity.c.account_id != "123456789012" ? 0 : 1',
        'count = contains(["1", "2"], data.aws_caller_identity.c.account_id) ? 1 : 0',
        'for_each = data.aws_caller_identity.c.account_id == "1" ? toset(["a"]) : toset([])',
    ],
)
def test_account_id_comparison_is_not_decided(tmp_path: Path, attr: str) -> None:
    found = _entities(tmp_path, _main(attr, DATA), NODE)
    assert found and all(why for _, why in found)


def test_account_id_equals_itself() -> None:
    hole = values.AccountIdHole("data.aws_caller_identity.c.account_id")
    assert values._apply_binary("==", hole, hole) is True  # pyright: ignore[reportPrivateUsage]


# ---- null predicate / null for optional and non-nullable inputs -----------------

OPT = 'variable "cfg" {\n  type = object({ enabled = optional(bool, true) })\n}\n'


def _child(variable: str) -> dict[str, str]:
    return {"child/main.tf": variable + TARGET % "count = var.%s ? 1 : 0"}


def test_null_for_optional_attribute_takes_default(tmp_path: Path) -> None:
    files = {
        "main.tf": 'module "m" {\n  source = "./child"\n  cfg = { enabled = null }\n}\n',
        "child/main.tf": OPT + TARGET % "count = var.cfg.enabled ? 1 : 0",
    }
    assert _entities(tmp_path, files, "module.m." + NODE) == [("module.m.aws_s3_bucket_policy.this[0]", "")]


def test_null_for_non_nullable_variable_takes_default(tmp_path: Path) -> None:
    files = {
        "main.tf": 'module "m" {\n  source = "./child"\n  create = null\n}\n',
        "child/main.tf": 'variable "create" {\n  default = true\n  nullable = false\n}\n' + TARGET % "count = var.create ? 1 : 0",
    }
    assert _entities(tmp_path, files, "module.m." + NODE) == [("module.m.aws_s3_bucket_policy.this[0]", "")]


def test_null_predicate_keeps_both_branches(tmp_path: Path) -> None:
    files = {
        "main.tf": 'module "m" {\n  source = "./child"\n  create = null\n}\n',
        "child/main.tf": 'variable "create" {\n  default = true\n}\n' + TARGET % "count = var.create ? 1 : 0",
    }
    found = _entities(tmp_path, files, "module.m." + NODE)
    assert found and found[0][1]


# ---- module for_each with an unknown key ----------------------------------------

def test_module_for_each_unknown_element_is_unresolved(tmp_path: Path) -> None:
    files = {
        "main.tf": SRC + 'locals {\n  l = [aws_s3_bucket.src.id, "b"]\n}\nmodule "m" {\n  source = "./child"\n  for_each = local.l\n}\n',
        "child/main.tf": TARGET % "",
    }
    found = _entities(tmp_path, files, "module.m." + NODE)
    assert [address for address, _ in found] == ["module.m.aws_s3_bucket_policy.this"]
    assert found[0][1]


# ---- duplicate keys, negative and string counts ----------------------------------

def test_toset_drops_duplicates(tmp_path: Path) -> None:
    found = _entities(tmp_path, _main('for_each = toset(["a","a","b"])'), NODE)
    assert [a for a, _ in found] == ['aws_s3_bucket_policy.this["a"]', 'aws_s3_bucket_policy.this["b"]']
    assert _resolve('tolist(["a","a"])').values == (["a", "a"],)


def test_negative_count_is_not_zero(tmp_path: Path) -> None:
    found = _entities(tmp_path, _main("count = -1"), NODE)
    assert found and found[0][1]


def test_string_count_converts(tmp_path: Path) -> None:
    found = _entities(tmp_path, _main('count = "2"'), NODE)
    assert [a for a, _ in found] == ["aws_s3_bucket_policy.this[0]", "aws_s3_bucket_policy.this[1]"]
