from __future__ import annotations

import json
from pathlib import Path

import pytest

from infragraph_slicer import store
from infragraph_slicer.cli import build_parser, main
from infragraph_slicer.query import QueryError, QuerySpec, parse_where, query, render_query, show
from infragraph_slicer.tf_extractor import sync_root

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def inv_db(tmp_path_factory: pytest.TempPathFactory) -> Path:
    db = tmp_path_factory.mktemp("q") / "inv.db"
    sync_root(FIXTURES.parent / "query_fixtures" / "inventory", db)
    return db


@pytest.fixture(scope="module")
def chain_db(tmp_path_factory: pytest.TempPathFactory) -> Path:
    db = tmp_path_factory.mktemp("q") / "chain.db"
    sync_root(FIXTURES / "module_chain", db)
    return db


def _run(db: Path, **kw: object) -> list:
    conn = store.connect(db)
    try:
        return query(conn, QuerySpec(**kw))  # type: ignore[arg-type]
    finally:
        conn.close()


def _ids(db: Path, **kw: object) -> list[str]:
    return [r.address for r in _run(db, **kw)]


def test_kind_and_type_filters(inv_db: Path) -> None:
    assert _ids(inv_db, kind="data") == ["data.aws_ami.u", "data.aws_caller_identity.me"]
    assert _ids(inv_db, kind="variable", name="var.u*") == ["var.unset_policy"]
    assert len(_ids(inv_db, type="aws_lb_listener")) == 3
    assert len(_ids(inv_db, type="aws_lb*")) == 3
    assert _ids(inv_db, kind="data", type="aws_a*") == ["data.aws_ami.u"]
    assert _ids(inv_db, kind="output") == []


def test_name_glob_and_filters_and_together(inv_db: Path) -> None:
    assert _ids(inv_db, name="aws_lb_listener.l?") == [f"aws_lb_listener.l{i}" for i in (1, 2, 3)]
    assert _ids(inv_db, kind="data", name="aws_lb_listener.*") == []
    assert _ids(inv_db, type="aws_lb_listener", name="*.l2") == ["aws_lb_listener.l2"]


def test_where_eq_resolves_variables_and_marks_possible(inv_db: Path) -> None:
    rows = {r.address: r for r in _run(inv_db, type="aws_lb_listener", where=("ssl_policy=ELBSecurityPolicy-2016-08",))}
    assert rows["aws_lb_listener.l1"].match == "yes"  # via var.policy default
    assert "aws_lb_listener.l2" not in rows
    assert rows["aws_lb_listener.l3"].match == "possible"  # var without default: never dropped
    assert "ssl_policy" in rows["aws_lb_listener.l3"].why[0]


def test_where_ne_glob_and_isset(inv_db: Path) -> None:
    ne = {r.address: r.match for r in _run(inv_db, type="aws_lb_listener", where=("ssl_policy!=ELBSecurityPolicy-2016-08",))}
    assert ne == {"aws_lb_listener.l2": "yes", "aws_lb_listener.l3": "possible"}
    glob = {r.address: r.match for r in _run(inv_db, type="aws_lb_listener", where=("ssl_policy~ELBSecurityPolicy-TLS13*",))}
    assert glob == {"aws_lb_listener.l2": "yes", "aws_lb_listener.l3": "possible"}
    isset = {r.address for r in _run(inv_db, type="aws_instance", where=("metadata_options?",))}
    assert "aws_instance.bare" not in isset and "aws_instance.legacy" in isset
    assert _ids(inv_db, type="aws_instance", where=("ami?",)) == ["aws_instance.bare"]


def test_where_dotted_and_multiple_conditions_and(inv_db: Path) -> None:
    rows = _run(inv_db, type="aws_instance", where=("metadata_options.http_tokens=required",))
    got = {r.address: r.match for r in rows}
    assert got["aws_instance.web[0]"] == got["aws_instance.web[1]"] == "yes"
    assert got["aws_instance.legacy"] == "possible"  # var.tokens has no value
    both = _ids(inv_db, type="aws_lambda_function", where=("runtime=python3.12", "role?"))
    assert both == ['aws_lambda_function.f["a"]', 'aws_lambda_function.f["b"]']


def test_where_ne_on_unset_attribute_is_possible_not_dropped(inv_db: Path) -> None:
    rows = {r.address: r.match for r in _run(inv_db, type="aws_instance", where=("metadata_options.http_tokens!=required",))}
    assert rows["aws_instance.bare"] == "possible"
    assert "aws_instance.web[0]" not in rows


def test_instance_addresses_and_base_match(inv_db: Path) -> None:
    assert _ids(inv_db, name="aws_instance.web[1]") == ["aws_instance.web[1]"]
    assert _ids(inv_db, name="aws_instance.web") == ["aws_instance.web[0]", "aws_instance.web[1]"]
    assert _ids(inv_db, name='aws_lambda_function.f["b"]') == ['aws_lambda_function.f["b"]']
    assert _ids(inv_db, name='module.net["x"].*') == ['module.net["x"].aws_instance.in']
    assert _ids(inv_db, name="module.net.aws_instance.in") == [
        'module.net["x"].aws_instance.in',
        'module.net["y"].aws_instance.in',
    ]
    assert _ids(inv_db, kind="module") == ['module.net["x"]', 'module.net["y"]']


def test_module_instances_resolve_per_instance(inv_db: Path) -> None:
    rows = _run(inv_db, module="module.net", where=("metadata_options.http_tokens=required",))
    assert [(r.address, r.match) for r in rows] == [('module.net["x"].aws_instance.in', "yes")]
    assert _ids(inv_db, module='module.net["y"]', type="aws_instance") == ['module.net["y"].aws_instance.in']
    assert len(_ids(inv_db, module="module.n*")) >= 2
    assert _ids(inv_db, module="module.other") == []


def test_refs_to_direct_and_transitive(inv_db: Path) -> None:
    direct = _ids(inv_db, refs_to="aws_iam_role.r")
    assert 'aws_lambda_function.f["a"]' in direct and "local.role_arn" in direct
    assert "aws_lambda_function.g" not in direct
    deep = _run(inv_db, refs_to="aws_iam_role.r", depth=2, type="aws_lambda_function")
    assert {r.base for r in deep} == {"aws_lambda_function.f", "aws_lambda_function.g"}
    g = next(r for r in deep if r.base == "aws_lambda_function.g")
    assert g.depth == 2 and g.via == "role"
    f = next(r for r in deep if r.base == "aws_lambda_function.f")
    assert f.depth == 1 and f.via == "role"
    # instance address anchors resolve to the base node
    assert _ids(inv_db, refs_to='aws_lambda_function.f["a"]') == []


def test_refs_from_and_depth(inv_db: Path) -> None:
    assert set(_ids(inv_db, refs_from="aws_lambda_function.g")) == {"local.role_arn"}
    assert set(_ids(inv_db, refs_from="aws_lambda_function.g", depth=2)) == {"local.role_arn", "aws_iam_role.r"}
    both = _ids(inv_db, refs_to="aws_iam_role.r", refs_from="aws_lambda_function.g", depth=2)
    assert both == ["local.role_arn"]


def test_unknown_ref_target_and_bad_inputs(inv_db: Path) -> None:
    with pytest.raises(QueryError) as exc:
        _run(inv_db, refs_to="aws_iam_role.rr")
    assert "aws_iam_role.r" in exc.value.suggestions
    with pytest.raises(QueryError):
        _run(inv_db, kind="bogus")
    with pytest.raises(QueryError):
        parse_where("no-operator")
    with pytest.raises(QueryError):
        parse_where("a?b")


def test_module_chain_fixture(chain_db: Path) -> None:
    assert _ids(chain_db, module="module.app", type="aws_lb*") == [
        "module.app.aws_lb.main",
        "module.app.aws_lb_listener.https",
        "module.app.aws_lb_target_group.app",
    ]
    rows = _run(chain_db, type="aws_lb_listener", where=("ssl_policy=ELBSecurityPolicy-2016-08", "port=443"))
    assert [r.address for r in rows] == ["module.app.aws_lb_listener.https"]
    # module input flows through var.app_port -> module.app.var.app_port
    assert _ids(chain_db, type="aws_lb_target_group", where=("port=8080",)) == ["module.app.aws_lb_target_group.app"]
    assert _ids(chain_db, refs_to="module.network.aws_vpc.main", kind="resource") == [
        "module.network.aws_internet_gateway.main",
        "module.network.aws_route_table.public",
        "module.network.aws_subnet.public",
    ]
    payload = show(store.connect(chain_db), "module.app.aws_lb_listener.https")
    assert payload["module_chain"] == [{"id": "module.app", "file": "main.tf", "line": 45, "source": "./modules/app"}]
    attrs = {a["path"]: a for a in payload["attributes"]}
    assert attrs["ssl_policy"]["value"] == "ELBSecurityPolicy-2016-08"
    assert "known after apply" in attrs["load_balancer_arn"]["unresolved"]
    out = {(r["attr"], r["node"]) for r in payload["refs_out"]}
    assert ("load_balancer_arn", "module.app.aws_lb.main") in out
    assert ("value", "module.app.output.load_balancer_dns_name") not in out
    lb = show(store.connect(chain_db), "module.app.aws_lb.main")
    assert {"attr": "load_balancer_arn", "kind": "REFERENCES", "line": 30, "node": "module.app.aws_lb_listener.https"} in lb["refs_in"]


def test_show_instances_and_unresolved(inv_db: Path) -> None:
    conn = store.connect(inv_db)
    try:
        base = show(conn, "aws_lambda_function.f")
        assert base["instances"] == ['aws_lambda_function.f["a"]', 'aws_lambda_function.f["b"]']
        inst = show(conn, 'module.net["x"].aws_instance.in')
        y = show(conn, 'module.net["y"].aws_instance.in')
        legacy = show(conn, "aws_instance.legacy")
        with pytest.raises(QueryError) as exc:
            show(conn, "aws_instance.web[9]")
        with pytest.raises(QueryError):
            show(conn, "aws_nope.x")
    finally:
        conn.close()
    assert inst["attributes"][0]["value"] == "required" and y["attributes"][0]["value"] == "optional"
    assert inst["module_chain"][0]["id"] == "module.net"
    tok = legacy["attributes"][0]
    assert tok["path"] == "metadata_options.http_tokens" and tok["unresolved"] and tok["refs"] == ["var.tokens"] and tok["raw"] in ("${var.tokens}", "var.tokens")  # a reference name is not a value; var.tokens is not secret
    assert exc.value.suggestions == ["aws_instance.web[0]", "aws_instance.web[1]"]


def test_cli_formats_count_and_help(inv_db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = ["query", "--db", str(inv_db)]
    assert main([*base, "--type", "aws_instance", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "6 (4 nodes)"
    assert main([*base, "--kind", "data", "--format", "ids"]) == 0
    assert capsys.readouterr().out.split() == ["data.aws_ami.u", "data.aws_caller_identity.me"]
    assert main([*base, "--type", "aws_lb_listener", "--where", "ssl_policy=ELBSecurityPolicy-2016-08", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 2 and payload["possible"] == 1
    assert main([*base, "--type", "aws_lb_listener", "--where", "ssl_policy=nope"]) == 0
    md = capsys.readouterr().out
    assert md.startswith("1 results (1 possible)") and "?possible" in md
    assert main([*base, "--refs-to", "nope.x"]) == 2
    assert "unknown node" in capsys.readouterr().err
    assert main(["show", "--db", str(inv_db), "aws_instance.web", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["instances"] == ["aws_instance.web[0]", "aws_instance.web[1]"]
    assert main(["show", "--db", str(inv_db), "aws_instance.legacy"]) == 0
    assert "UNRESOLVED" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        build_parser().parse_args(["query", "--help"])
    assert "--refs-to" in capsys.readouterr().out


# ---------------------------------------------------------------- review fixes


def _sync(tmp_path: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        target = tmp_path / "tf" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    db = tmp_path / "g.db"
    sync_root(tmp_path / "tf", db)
    return db


def test_unresolved_instances_are_possible_in_query(tmp_path: Path) -> None:
    db = _sync(
        tmp_path,
        {
            "main.tf": """
variable "names" { type = list(string) }
variable "tok" {}
resource "aws_s3_bucket" "b" { for_each = { for n in var.names : n => n } }
resource "aws_s3_bucket" "c" { count = var.tok == "x" ? 1 : 0 }
module "unk" {
  for_each = toset(var.names)
  source = "./m"
}
""",
            "m/main.tf": 'resource "aws_instance" "n" { ami = "a" }\n',
        },
    )
    by = {r.address: r for r in _run(db, kind="resource")}
    assert by["aws_s3_bucket.b"].match == "possible" and by["aws_s3_bucket.b"].why
    assert by["aws_s3_bucket.c[0]"].match == "possible"
    assert all(r.match == "possible" for r in _run(db, kind="resource", module="module.unk"))
    assert all(r.match == "possible" for r in _run(db, type="aws_s3_bucket", where=("id!=zz",)))


def test_truncated_instances_are_flagged(tmp_path: Path) -> None:
    db = _sync(tmp_path, {"main.tf": 'resource "aws_instance" "big" {\n  count = 2500\n  ami = "a"\n}\n'})
    rows = _run(db, name="aws_instance.big")
    assert len(rows) == 512 and rows[0].truncated
    spec = QuerySpec(name="aws_instance.big")
    assert "TRUNCATED" in render_query(rows, spec, count=True)
    conn = store.connect(db)
    try:
        payload = show(conn, "aws_instance.big")
        assert "2500" in payload["truncated"]
        with pytest.raises(QueryError, match="incomplete"):
            show(conn, "aws_instance.big[2400]")
    finally:
        conn.close()


def test_where_on_one_nested_block_needs_same_block(tmp_path: Path) -> None:
    db = _sync(
        tmp_path,
        {
            "main.tf": """
resource "aws_security_group" "split" {
  ingress { from_port = 22
    cidr_blocks = ["10.0.0.0/8"] }
  ingress { from_port = 80
    cidr_blocks = ["0.0.0.0/0"] }
}
resource "aws_security_group" "open" {
  ingress { from_port = 22
    cidr_blocks = ["0.0.0.0/0"] }
  ingress { from_port = 80
    cidr_blocks = ["10.0.0.0/8"] }
}
"""
        },
    )
    where = ("ingress.from_port=22", "ingress.cidr_blocks=0.0.0.0/0")
    assert _ids(db, type="aws_security_group", where=where) == ["aws_security_group.open"]


def test_where_dotted_map_keys_and_float_numbers(tmp_path: Path) -> None:
    db = _sync(
        tmp_path,
        {
            "main.tf": """
resource "aws_subnet" "s" { tags = { "kubernetes.io/role/elb" = "1", Name = "n" } }
resource "aws_db_instance" "k" { port = 5432.0 }
"""
        },
    )
    assert _ids(db, type="aws_subnet", where=("tags.kubernetes.io/role/elb=1",)) == ["aws_subnet.s"]
    assert _ids(db, type="aws_subnet", where=('tags["kubernetes.io/role/elb"]=1',)) == ["aws_subnet.s"]
    assert _ids(db, type="aws_subnet", where=("tags.Name=n",)) == ["aws_subnet.s"]
    assert _ids(db, type="aws_db_instance", where=("port=5432",)) == ["aws_db_instance.k"]
    assert _ids(db, type="aws_db_instance", where=("port=5432.0",)) == ["aws_db_instance.k"]


def test_depth_must_be_positive(inv_db: Path) -> None:
    with pytest.raises(QueryError, match="depth"):
        _run(inv_db, refs_to="aws_lb_listener.l1", depth=0)


_REFS_FILES = {
    "main.tf": """
module "net" {
  for_each = toset(["a", "b"])
  source = "./net"
}
resource "aws_eip" "e" { instance = module.net["a"].id }
output "o" { value = module.net["a"].id }
""",
    "net/main.tf": """
resource "aws_instance" "n" { ami = "a" }
output "id" { value = aws_instance.n.id }
""",
}


def test_refs_to_is_scoped_to_instance(tmp_path: Path) -> None:
    db = _sync(tmp_path, _REFS_FILES)
    assert _ids(db, refs_to='module.net["b"]') == []
    assert sorted(_ids(db, refs_to='module.net["a"]')) == ["aws_eip.e", "output.o"]
    assert sorted(_ids(db, refs_to="module.net")) == ["aws_eip.e", "output.o"]


def test_refs_to_crosses_module_outputs(tmp_path: Path) -> None:
    db = _sync(tmp_path, _REFS_FILES)
    got = _ids(db, refs_to="module.net.aws_instance.n", depth=3, kind="resource") + _ids(
        db, refs_to="module.net.aws_instance.n", depth=3, kind="output"
    )
    assert "aws_eip.e" in got and "output.o" in got


def test_module_key_non_ascii_matches_resource_key(tmp_path: Path) -> None:
    db = _sync(
        tmp_path,
        {
            "main.tf": 'module "u" {\n  for_each = toset(["é"])\n  source = "./m"\n}\n',
            "m/main.tf": 'resource "aws_instance" "i" { ami = "a" }\n',
        },
    )
    assert _ids(db, type="aws_instance") == ['module.u["é"].aws_instance.i']
    assert len(_run(db, module='module.u["é"]')) == 1


def test_show_never_leaks_the_account_arn_repr(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "main.tf").write_text(
        'data "aws_caller_identity" "current" {}\n'
        'resource "aws_iam_role" "r" {\n  name = "x"\n'
        '  path = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"\n'
        '  description = data.aws_caller_identity.current.account_id\n'
        '  tags = { owner = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }\n}\n'
    )
    db = tmp_path / "a.db"
    sync_root(src, db)
    conn = store.connect(db)
    try:
        payload = show(conn, "aws_iam_role.r")
    finally:
        conn.close()
    from infragraph_slicer.query import render_show

    for fmt in ("markdown", "json"):
        text = render_show(payload, fmt)
        assert "AccountArn(" not in text and "AccountIdHole(" not in text, text
    md = render_show(payload, "markdown")
    assert "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" in md


# ---------------------------------------------------------------- policy attributes read through the IAM authority

POLICY_CASE = Path(__file__).parent / "incidents" / "policy_views_follow_iam_authority" / "tf"


@pytest.fixture(scope="module")
def policy_db(tmp_path_factory: pytest.TempPathFactory) -> Path:
    db = tmp_path_factory.mktemp("policy") / "g.db"
    sync_root(POLICY_CASE, db)
    return db


def _attr(db: Path, address: str, path: str) -> dict:
    conn = store.connect(db)
    try:
        return next(a for a in show(conn, address)["attributes"] if a["path"] == path)
    finally:
        conn.close()


def test_show_renders_the_statements_exposure_reads_from_a_policy_document(policy_db: Path) -> None:
    attr = _attr(policy_db, "aws_iam_role_policy.read", "policy")
    assert "unresolved" not in attr
    assert attr["statements"] == [
        {"effect": "Allow", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::acme-artifacts/*"],
         "source": "data.aws_iam_policy_document.read"},
        {"effect": "Allow", "actions": ["s3:ListBucket"], "resources": ["arn:aws:s3:::acme-logs"],
         "source": "data.aws_iam_policy_document.read"},
    ]
    trust = _attr(policy_db, "aws_iam_role.app", "assume_role_policy")
    assert trust["statements"] == [{"effect": "Allow", "actions": ["sts:AssumeRole"], "principals": {"Service": ["ec2.amazonaws.com"]},
                                    "source": "data.aws_iam_policy_document.trust"}]
    inline = _attr(policy_db, "aws_iam_policy.inline", "policy")
    assert inline["statements"] == [{"effect": "Allow", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::acme-artifacts/*"]}]


def test_a_hole_in_any_statement_field_keeps_the_policy_unresolved(policy_db: Path) -> None:
    hole = _attr(policy_db, "aws_iam_policy.hole", "policy")
    assert "statements" not in hole
    # the hole is var.unset in the second statement, not the document the policy points at
    assert hole["unresolved"] == "var.unset has no value (no default; no caller or input passes it) (statement 2: resources)"
    irsa = _attr(policy_db, "aws_iam_role.irsa", "assume_role_policy")
    assert irsa["unresolved"].startswith("condition key not evaluated: ${var.issuer}:sub")
    assert "statement 1" in irsa["unresolved"]


def test_policy_value_the_iam_reader_does_not_see_whole_stays_unresolved(policy_db: Path) -> None:
    # source_policy_documents adds statements the reader does not parse; a statement built by an expression or a
    # dynamic principals block is dropped by the parse; a choice between documents is not the union the reader
    # returns. None may read as a complete, resolved policy.
    for address, path in (("aws_iam_policy.merged", "policy"), ("aws_iam_policy.built", "policy"),
                          ("aws_iam_role.dyn", "assume_role_policy"), ("aws_iam_policy.choice", "policy")):
        attr = _attr(policy_db, address, path)
        assert attr["unresolved"] and "statements" not in attr, address


def test_show_never_calls_resolved_a_policy_exposure_reads_with_a_hole(policy_db: Path) -> None:
    from infragraph_slicer import iam
    from infragraph_slicer.exposure import _Graph  # pyright: ignore[reportPrivateUsage]

    conn = store.connect(policy_db)
    try:
        graph = _Graph(conn)
        checked = 0
        for node in graph.nodes:
            for attr in iam.POLICY_ATTRS.get(node.type, ()) if node.kind == "resource" else ():
                if attr not in node.attrs:
                    continue
                shown = next(a for a in show(conn, node.id)["attributes"] if a["path"] == attr)
                if any(s.holes() for s in graph.statements(node.id)):
                    assert "unresolved" in shown, node.id
                checked += 1
    finally:
        conn.close()
    assert checked == 9


def test_show_policy_markdown_lists_each_statement(policy_db: Path) -> None:
    from infragraph_slicer.query import render_show

    conn = store.connect(policy_db)
    try:
        md = render_show(show(conn, "aws_iam_role_policy.read"), "markdown")
    finally:
        conn.close()
    assert "  policy = 2 statements (as exposure reads them)" in md
    assert '"resources":["arn:aws:s3:::acme-logs"]' in md and '"actions":["s3:GetObject"]' in md


def test_policy_statements_resolve_per_instance_and_per_module_instance(tmp_path: Path) -> None:
    db = _sync(tmp_path, {
        "main.tf": (
            'variable "svcs" {\n  default = { a = "ec2.amazonaws.com", b = "lambda.amazonaws.com" }\n}\n'
            'resource "aws_iam_role" "r" {\n  for_each = var.svcs\n  name = each.key\n'
            '  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = each.value } }] })\n}\n'
            'module "m" {\n  for_each = { x = "ecs-tasks.amazonaws.com", y = "events.amazonaws.com" }\n  source = "./m"\n  svc = each.value\n}\n'
        ),
        "m/main.tf": (
            'variable "svc" {}\n'
            'data "aws_iam_policy_document" "t" {\n  statement {\n    actions = ["sts:AssumeRole"]\n'
            '    principals {\n      type = "Service"\n      identifiers = [var.svc]\n    }\n  }\n}\n'
            'resource "aws_iam_role" "r" {\n  name = "m"\n  assume_role_policy = data.aws_iam_policy_document.t.json\n}\n'
        ),
    })
    a = _attr(db, 'aws_iam_role.r["a"]', "assume_role_policy")
    b = _attr(db, 'aws_iam_role.r["b"]', "assume_role_policy")
    assert a["statements"][0]["principals"] == {"Service": ["ec2.amazonaws.com"]}
    assert b["statements"][0]["principals"] == {"Service": ["lambda.amazonaws.com"]}
    assert _attr(db, "aws_iam_role.r", "assume_role_policy")["varies"] is True
    for key, svc in (("x", "ecs-tasks.amazonaws.com"), ("y", "events.amazonaws.com")):
        m = _attr(db, f'module.m["{key}"].aws_iam_role.r', "assume_role_policy")
        assert m["statements"] == [{"effect": "Allow", "actions": ["sts:AssumeRole"], "principals": {"Service": [svc]},
                                    "source": "module.m.data.aws_iam_policy_document.t"}]


def test_policy_principal_with_caller_account_shows_its_source_not_a_repr(tmp_path: Path) -> None:
    db = _sync(tmp_path, {"main.tf": (
        'data "aws_caller_identity" "current" {}\n'
        'resource "aws_iam_role" "r" {\n  name = "x"\n'
        '  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole",'
        ' Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" } }] })\n}\n'
    )})
    conn = store.connect(db)
    try:
        payload = show(conn, "aws_iam_role.r")
    finally:
        conn.close()
    from infragraph_slicer.query import render_show

    attr = next(a for a in payload["attributes"] if a["path"] == "assume_role_policy")
    assert attr["statements"][0]["principals"] == {"AWS": ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]}
    for fmt in ("markdown", "json"):
        assert "AccountArn(" not in render_show(payload, fmt)


def test_policy_hole_names_the_resource_that_computes_it(tmp_path: Path) -> None:
    db = _sync(tmp_path, {"main.tf": (
        'resource "aws_s3_bucket" "b" {\n  bucket_prefix = "x"\n}\n'
        'data "aws_iam_policy_document" "d" {\n  statement {\n    actions = ["s3:GetObject"]\n'
        '    resources = ["${aws_s3_bucket.b.arn}/*"]\n  }\n}\n'
        'resource "aws_iam_policy" "p" {\n  name = "p"\n  policy = data.aws_iam_policy_document.d.json\n}\n'
    )})
    # the document only carries the hole; the bucket computes it
    assert _attr(db, "aws_iam_policy.p", "policy")["unresolved"] == "aws_s3_bucket.b.arn is known after apply (statement 1: resources)"
