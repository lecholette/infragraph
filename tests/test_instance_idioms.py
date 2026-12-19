"""count/for_each idioms from real modules resolve to their instances, and the unresolved variants stay possible."""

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
    if node is None:  # zero-instance resources are pruned from the graph
        return []
    return [(e.address, e.possible) for e in Q.entities_of(graph, node)]


def _resolve(expr: str) -> values.Resolution:
    node = NodeRecord("local.x", "local", "local", "x", "", "main.tf", 1, 1, {})
    return values.ValueResolver({}).resolve(node, expr)


UNKNOWN_BUCKET = 'resource "aws_s3_bucket" "src" {\n  bucket = "src"\n}\n'
TARGET = 'resource "aws_s3_bucket_policy" "this" {\n  %s\n  bucket = "x"\n}\n'


def _main(attr: str, extra: str = "") -> dict[str, str]:
    return {"main.tf": extra + UNKNOWN_BUCKET + TARGET % attr}


# ---- map with an unknown leaf keeps its keys --------------------------------

LEAF_MAP = 'locals {\n  m = {\n    a = { arn = aws_s3_bucket.src.arn }\n    b = { x = 1 }\n  }\n}\n'


@pytest.mark.parametrize(
    "attr",
    [
        "for_each = local.m",
        "for_each = { for k, v in local.m : k => v if true }",
        "for_each = true ? local.m : {}",
        "for_each = toset(keys(local.m))",
    ],
)
def test_map_with_unknown_leaf_keeps_keys(tmp_path: Path, attr: str) -> None:
    found = _entities(tmp_path, _main(attr, LEAF_MAP), "aws_s3_bucket_policy.this")
    assert found == [('aws_s3_bucket_policy.this["a"]', ""), ('aws_s3_bucket_policy.this["b"]', "")]


def test_unknown_leaf_is_still_unresolved_when_read(tmp_path: Path) -> None:
    files = _main("for_each = local.m\n  policy = each.value.arn", LEAF_MAP)
    graph = _graph(tmp_path, files)
    node = graph.by_id["aws_s3_bucket_policy.this"]
    expansion = values.expand_instances(node, graph.resolver)
    envs = dict(expansion.envs)
    assert graph.resolver.resolve(node, node.attrs["policy"], envs["a"]).unresolved
    assert graph.resolver.resolve(node, "${each.value.x}", envs["b"]).values == (1,)
    assert graph.resolver.resolve(node, "${each.value}", envs["b"]).values == ({"x": 1},)
    assert graph.resolver.resolve(node, "${local.m}").unresolved


def test_unknown_key_still_blocks_instances(tmp_path: Path) -> None:
    locals_ = 'locals {\n  m = { (aws_s3_bucket.src.id) = 1 }\n}\n'
    found = _entities(tmp_path, _main("for_each = local.m", locals_), "aws_s3_bucket_policy.this")
    assert found == [("aws_s3_bucket_policy.this", "for_each expression ${local.m} is unresolved")]
    found = _entities(tmp_path, _main("for_each = toset([aws_s3_bucket.src.id])"), "aws_s3_bucket_policy.this")
    assert found == [("aws_s3_bucket_policy.this", "for_each aws_s3_bucket.src.id is known after apply")]


def test_unknown_condition_blocks_for_expression_keys(tmp_path: Path) -> None:
    attr = "for_each = { for k, v in local.m : k => v if v.x == aws_s3_bucket.src.id }"
    found = _entities(tmp_path, _main(attr, 'locals {\n  m = { a = { x = 1 } }\n}\n'), "aws_s3_bucket_policy.this")
    assert found == [("aws_s3_bucket_policy.this", "for_each aws_s3_bucket.src.id is known after apply (for condition unresolved)")]


# ---- count over a list with unknown elements; null checks on objects with unknown leaves

def test_length_of_list_with_unknown_elements(tmp_path: Path) -> None:
    locals_ = "locals {\n  l = [aws_s3_bucket.src.id, aws_s3_bucket.src.arn]\n}\n"
    found = _entities(tmp_path, _main("count = length(local.l) > 0 ? 1 : 0", locals_), "aws_s3_bucket_policy.this")
    assert found == [("aws_s3_bucket_policy.this[0]", "")]
    # An unknown element value is still unknown when read.
    assert _resolve("${length([1, 2])}").values == (2,)


def test_null_check_of_object_with_unknown_leaf(tmp_path: Path) -> None:
    locals_ = "locals {\n  o = { key = aws_s3_bucket.src.id, mode = \"async\" }\n}\n"
    attr = "count = local.o != null ? 1 : 0"
    assert _entities(tmp_path, _main(attr, locals_), "aws_s3_bucket_policy.this") == [("aws_s3_bucket_policy.this[0]", "")]
    # An unknown scalar may be null, and two objects with unknown leaves cannot be compared.
    scalar = _main("count = aws_s3_bucket.src.id != null ? 1 : 0")
    assert _entities(tmp_path, scalar, "aws_s3_bucket_policy.this")[0][1] == "multiple candidates"
    same = _main("count = local.o == { key = \"k\", mode = \"async\" } ? 1 : 0", locals_)
    assert _entities(tmp_path, same, "aws_s3_bucket_policy.this")[0][1] == "multiple candidates"


# ---- zero counts fixed by the module's own inputs ---------------------------

CHILD = 'variable "create" {\n  type    = bool\n  default = true\n}\n\nresource "aws_s3_bucket" "b" {\n  count  = var.create ? 1 : 0\n  bucket = "b"\n}\n'


def test_zero_count_from_caller_input_is_definite(tmp_path: Path) -> None:
    files = {"main.tf": 'module "off" {\n  source = "./child"\n  create = false\n}\n', "child/main.tf": CHILD}
    graph = _graph(tmp_path, files)
    assert "module.off.aws_s3_bucket.b" not in graph.by_id


def test_zero_count_from_module_default_is_definite(tmp_path: Path) -> None:
    child = CHILD.replace("default = true", "default = false")
    files = {"main.tf": 'module "off" {\n  source = "./child"\n}\n', "child/main.tf": child}
    assert "module.off.aws_s3_bucket.b" not in _graph(tmp_path, files).by_id


def test_zero_count_from_root_variable_stays_possible(tmp_path: Path) -> None:
    root = 'variable "enabled" {\n  default = false\n}\nresource "aws_s3_bucket" "b" {\n  count = var.enabled ? 1 : 0\n}\n'
    found = _entities(tmp_path, {"main.tf": root}, "aws_s3_bucket.b")
    assert found == [("aws_s3_bucket.b", "value depends on a variable")]


def test_zero_count_passed_down_from_root_variable_stays_possible(tmp_path: Path) -> None:
    files = {
        "main.tf": 'variable "on" {\n  default = false\n}\nmodule "m" {\n  source = "./child"\n  create = var.on\n}\n',
        "child/main.tf": CHILD,
    }
    found = _entities(tmp_path, files, "module.m.aws_s3_bucket.b")
    assert found == [("module.m.aws_s3_bucket.b", "value depends on a variable")]


def test_unset_required_module_input_stays_unresolved(tmp_path: Path) -> None:
    child = CHILD.replace('  default = true\n', "")
    files = {"main.tf": 'module "m" {\n  source = "./child"\n}\n', "child/main.tf": child}
    found = _entities(tmp_path, files, "module.m.aws_s3_bucket.b")
    assert found and found[0][1]


def test_module_for_each_empty_has_no_instances(tmp_path: Path) -> None:
    child = 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
    files = {
        "main.tf": 'locals {\n  fs = {}\n}\nmodule "m" {\n  source   = "./child"\n  for_each = local.fs\n}\n',
        "child/main.tf": child,
    }
    assert _entities(tmp_path, files, "module.m.aws_s3_bucket.b") == []


def test_module_for_each_empty_from_root_variable_stays_possible(tmp_path: Path) -> None:
    child = 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
    files = {
        "main.tf": 'variable "fs" {\n  default = {}\n}\nmodule "m" {\n  source   = "./child"\n  for_each = var.fs\n}\n',
        "child/main.tf": child,
    }
    found = _entities(tmp_path, files, "module.m.aws_s3_bucket.b")
    assert len(found) == 1 and found[0][1]


def test_module_for_each_literal_map_with_unknown_leaf(tmp_path: Path) -> None:
    child = 'variable "arns" {}\nresource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
    main = (
        UNKNOWN_BUCKET
        + 'module "m" {\n  source   = "./child"\n  for_each = {\n    one = { arns = [aws_s3_bucket.src.arn] }\n    two = {}\n  }\n  arns = each.value\n}\n'
    )
    found = _entities(tmp_path, {"main.tf": main, "child/main.tf": child}, "module.m.aws_s3_bucket.b")
    assert found == [('module.m["one"].aws_s3_bucket.b', ""), ('module.m["two"].aws_s3_bucket.b', "")]


# ---- optional() object attributes -------------------------------------------

TGS = (
    'variable "tgs" {\n  type = map(object({\n    create_attachment = optional(bool, true)\n    name = optional(string)\n'
    '    inner = optional(object({ n = optional(number, 3) }), {})\n  }))\n  default = {}\n}\n'
)


def test_optional_attribute_default_applies(tmp_path: Path) -> None:
    main = (
        TGS
        + 'module "m" {\n  source = "./child"\n  tgs = { a = {}, b = { create_attachment = false }, c = { create_attachment = true } }\n}\n'
    )
    child = TGS + 'resource "aws_s3_bucket" "this" {\n  for_each = { for k, v in var.tgs : k => v if v.create_attachment }\n}\n'
    found = _entities(tmp_path, {"main.tf": main, "child/main.tf": child}, "module.m.aws_s3_bucket.this")
    assert found == [('module.m.aws_s3_bucket.this["a"]', ""), ('module.m.aws_s3_bucket.this["c"]', "")]


def test_optional_without_default_is_null_and_nested_defaults_apply(tmp_path: Path) -> None:
    main = 'module "m" {\n  source = "./child"\n  tgs = { a = {} }\n}\n'
    child = TGS + (
        'resource "aws_s3_bucket" "this" {\n'
        '  count = var.tgs["a"].name == null && var.tgs["a"].inner.n == 3 ? 1 : 0\n}\n'
    )
    found = _entities(tmp_path, {"main.tf": main, "child/main.tf": child}, "module.m.aws_s3_bucket.this")
    assert found == [("module.m.aws_s3_bucket.this[0]", "")]


def test_missing_attribute_without_optional_stays_unresolved(tmp_path: Path) -> None:
    plain = TGS.replace("optional(bool, true)", "bool")
    main = 'module "m" {\n  source = "./child"\n  tgs = { a = {} }\n}\n'
    child = plain + 'resource "aws_s3_bucket" "this" {\n  for_each = { for k, v in var.tgs : k => v if v.create_attachment }\n}\n'
    found = _entities(tmp_path, {"main.tf": main, "child/main.tf": child}, "module.m.aws_s3_bucket.this")
    assert len(found) == 1 and found[0][1]


# ---- quoted template inside an expression ------------------------------------

ITEMS = 'locals {\n  items = [{ lk = "a", rk = "r1" }, { lk = "b", rk = "r2" }]\n}\n'


def test_template_key_in_for_expression_renders(tmp_path: Path) -> None:
    attr = 'for_each = { for v in local.items : "${v.lk}/${v.rk}" => v }'
    found = _entities(tmp_path, _main(attr, ITEMS), "aws_s3_bucket_policy.this")
    assert found == [('aws_s3_bucket_policy.this["a/r1"]', ""), ('aws_s3_bucket_policy.this["b/r2"]', "")]
    assert _resolve('${"${1}/${2}"}').values == ("1/2",)
    assert _resolve('${"a" == "b"}').values == (False,)


def test_template_key_with_unknown_piece_stays_unresolved(tmp_path: Path) -> None:
    attr = 'for_each = { for v in local.items : "${v.lk}/${aws_s3_bucket.src.id}" => v }'
    found = _entities(tmp_path, _main(attr, ITEMS), "aws_s3_bucket_policy.this")
    assert found == [("aws_s3_bucket_policy.this", "for_each aws_s3_bucket.src.id is known after apply")]


# ---- function spread, setproduct, zipmap, anytrue/alltrue ---------------------

def test_merge_of_values_spread(tmp_path: Path) -> None:
    locals_ = (
        'locals {\n  by = { x = { a = 1 }, y = { b = 2 }, z = {} }\n  all = merge(values(local.by)...)\n}\n'
    )
    found = _entities(tmp_path, _main("for_each = local.all", locals_), "aws_s3_bucket_policy.this")
    assert found == [('aws_s3_bucket_policy.this["a"]', ""), ('aws_s3_bucket_policy.this["b"]', "")]
    assert _resolve("${merge([{a = 1}, {b = 2}]...)}").values == ({"a": 1, "b": 2},)
    assert _resolve("${merge([]...)}").values == ({},)


def test_spread_of_unresolved_list_stays_unresolved(tmp_path: Path) -> None:
    attr = "for_each = merge(var.unset...)"
    found = _entities(tmp_path, _main(attr, 'variable "unset" {}\n'), "aws_s3_bucket_policy.this")
    assert found == [("aws_s3_bucket_policy.this", "for_each var.unset has no value (no default; no caller or input passes it)")]


def test_setproduct_keys(tmp_path: Path) -> None:
    attr = 'for_each = { for p in setproduct(["a", "b"], ["x"]) : "${p[0]}/${p[1]}" => p }'
    found = _entities(tmp_path, _main(attr), "aws_s3_bucket_policy.this")
    assert found == [('aws_s3_bucket_policy.this["a/x"]', ""), ('aws_s3_bucket_policy.this["b/x"]', "")]
    assert _resolve("${setproduct([1, 2], [3])}").values == ([[1, 3], [2, 3]],)
    assert _resolve("${setproduct(var.nope, [3])}").unresolved


def test_zipmap_keys(tmp_path: Path) -> None:
    attr = 'for_each = { for k, v in zipmap(["a", "b"], [true, null]) : k => v if v != null }'
    assert _entities(tmp_path, _main(attr), "aws_s3_bucket_policy.this") == [('aws_s3_bucket_policy.this["a"]', "")]
    assert _resolve('${zipmap(["a"], [1, 2])}').unresolved
    assert _resolve("${zipmap(var.nope, [1])}").unresolved


def test_anytrue_alltrue() -> None:
    assert _resolve("${anytrue([false, false])}").values == (False,)
    assert _resolve("${anytrue([])}").values == (False,)
    assert _resolve("${anytrue([false, true])}").values == (True,)
    assert _resolve("${alltrue([])}").values == (True,)
    assert _resolve("${alltrue([true, false])}").values == (False,)
    assert _resolve("${anytrue([false, 1])}").unresolved


def test_anytrue_with_unknown_elements(tmp_path: Path) -> None:
    unknown = "aws_s3_bucket.src.id != null"
    attr = f"count = anytrue([{unknown}, true]) ? 1 : 0"
    assert _entities(tmp_path, _main(attr), "aws_s3_bucket_policy.this") == [("aws_s3_bucket_policy.this[0]", "")]
    attr = f"count = anytrue([{unknown}, false]) ? 1 : 0"
    assert _entities(tmp_path, _main(attr), "aws_s3_bucket_policy.this")[0][1] == "multiple candidates"
    attr = "count = anytrue([false, false]) ? 1 : 0"
    assert _entities(tmp_path, _main(attr), "aws_s3_bucket_policy.this") == []


# ---- operators -----------------------------------------------------------------

def test_unary_not_binds_tighter_than_and_or() -> None:
    assert _resolve("${!true && false}").values == (False,)
    assert _resolve("${true && !true && true}").values == (False,)
    assert _resolve("${!false && !false}").values == (True,)
    assert _resolve("${!true || true}").values == (True,)
    assert _resolve("${!(true && false)}").values == (True,)
    assert _resolve("${!true == false}").values == (True,)
    assert _resolve("${true != false}").values == (True,)


def test_unary_not_with_unknown_operand() -> None:
    assert _resolve("${!var.nope && false}").values == (False,)
    assert _resolve("${!var.nope && true}").unresolved


def test_binary_chain_folds_left() -> None:
    assert _resolve("${10 - 3 - 2}").values == (5,)
    assert _resolve("${1 + 2 - 3 + 4}").values == (4,)


def test_long_or_chain_resolves(tmp_path: Path) -> None:
    terms = " || ".join(f"var.f{i}" for i in range(40))
    variables = "".join(f'variable "f{i}" {{\n  default = false\n}}\n' for i in range(40))
    child = variables + f'locals {{\n  any = {terms}\n}}\nresource "aws_s3_bucket" "b" {{\n  count = local.any ? 1 : 0\n}}\n'
    files = {"main.tf": 'module "m" {\n  source = "./child"\n}\n', "child/main.tf": child}
    assert _entities(tmp_path, files, "module.m.aws_s3_bucket.b") == []
    unset = child.replace('variable "f7" {\n  default = false\n}\n', 'variable "f7" {}\n')
    found = _entities(tmp_path, {**files, "child/main.tf": unset}, "module.m.aws_s3_bucket.b")
    assert found and found[0][1]


def test_try_falls_back_only_on_a_missing_attribute(tmp_path: Path) -> None:
    child = (
        'variable "website" {\n  default = {}\n}\n'
        'resource "aws_s3_bucket" "b" {\n  count = try(var.website.index_document, null) != null ? 1 : 0\n}\n'
    )
    files = {"main.tf": 'module "m" {\n  source = "./child"\n}\n', "child/main.tf": child}
    assert _entities(tmp_path, files, "module.m.aws_s3_bucket.b") == []
    # An unresolved argument may or may not have errored: the fallback is not assumed.
    unset = child.replace("  default = {}\n", "")
    found = _entities(tmp_path, {**files, "child/main.tf": unset}, "module.m.aws_s3_bucket.b")
    assert found and found[0][1]
    assert _resolve("${try(1, 5)}").values == (1,)


# ---- secrets redaction keeps boolean switches ----------------------------------

def test_boolean_input_named_like_a_secret_is_not_redacted(tmp_path: Path) -> None:
    main = (
        'module "m" {\n  source = "./child"\n  attach_secret_policy = true\n  rotate_password = false\n'
        '  password = "hunter2"\n  token = 12345\n}\n'
    )
    graph = _graph(tmp_path, {"main.tf": main, "child/main.tf": ""})
    attrs = graph.by_id["module.m"].attrs
    assert attrs["attach_secret_policy"] is True
    assert attrs["rotate_password"] is False
    assert attrs["password"] == "<redacted>"
    assert attrs["token"] == "<redacted>"
