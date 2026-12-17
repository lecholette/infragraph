from __future__ import annotations

import json
from pathlib import Path

import pytest

from infragraph_slicer import store
from infragraph_slicer.cli import build_parser, main
from infragraph_slicer.query import QueryError, QuerySpec, parse_where, query, show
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
    assert tok["path"] == "metadata_options.http_tokens" and tok["unresolved"] and tok["raw"] == "var.tokens"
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
