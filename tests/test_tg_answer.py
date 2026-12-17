"""Terragrunt answers an agent can quote: input provenance, safe stack metadata, original source form, instance keys."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import sensitivity, store, terragrunt, tg_provenance, tg_source
from infragraph_slicer.cli import main
from infragraph_slicer.query import show
from infragraph_slicer.store import NodeRecord
from infragraph_slicer.tf_extractor import sync_root

MODULE = """\
variable "name" { default = "d" }
variable "region" { default = "d" }
variable "size" { default = 1 }
variable "api_url" { default = "d" }
resource "aws_s3_bucket" "b" {
  bucket = var.name
  tags   = { region = var.region, size = var.size, url = var.api_url }
}
"""


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _repo(tmp_path: Path, module: str = MODULE) -> Path:
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    _w(root / "mod" / "main.tf", module)
    return root


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def _blob(db: Path) -> str:
    con = sqlite3.connect(db)
    return "\n".join(str(v) for row in con.execute("select attrs_json from nodes") for v in row)


def _stack(db: Path, rel: str) -> dict[str, Any]:
    conn = store.connect(db)
    try:
        return show(conn, f"module.{terragrunt.stack_name(rel)}")["stack"]
    finally:
        conn.close()


def _prov(meta: dict[str, Any], name: str) -> dict[str, Any]:
    return next(p for p in meta["inputs_provenance"] if p["input"] == name)


def _locs(entry: dict[str, Any]) -> list[tuple[str, int]]:
    return [(s["file"], s["line"]) for s in entry["sources"]]


def _live(root: Path) -> tuple[Path, Path]:
    """live/root.hcl (includes env/region files via read_terragrunt_config) + live/prod/app/terragrunt.hcl."""
    _w(root / "live" / "account.hcl", 'locals {\n  account = "acct-1"\n}\n')
    _w(root / "live" / "prod" / "env.hcl", '# env\nlocals {\n  unused = 1\n  env = "prod"\n}\n')
    _w(root / "live" / "prod" / "region.hcl", 'locals {\n  region = "eu-west-1"\n}\n')
    _w(
        root / "_envcommon" / "app.hcl",
        'locals {\n'
        '  env_vars = read_terragrunt_config(find_in_parent_folders("env.hcl"))\n'
        '  env      = local.env_vars.locals.env\n'
        '}\n'
        'terraform {\n  source = "${get_repo_root()}/mod"\n}\n'
        'inputs = {\n'
        '  name   = "app-${local.env}"\n'
        '  size   = 5\n'
        '  region = "common-default"\n'
        '}\n',
    )
    stack = _w(
        root / "live" / "prod" / "app" / "terragrunt.hcl",
        'include "common" {\n  path   = "${get_repo_root()}/_envcommon/app.hcl"\n  expose = true\n}\n'
        'locals {\n'
        '  region_vars = read_terragrunt_config(find_in_parent_folders("region.hcl"))\n'
        '}\n'
        'inputs = {\n'
        '  region  = local.region_vars.locals.region\n'
        '  api_url = get_env("API_URL", "http://x")\n'
        '}\n',
    )
    return root, stack


# ------------------------------------------------------------------ (1) provenance


def test_input_provenance_follows_includes_locals_and_read_configs(tmp_path: Path) -> None:
    root, _ = _live(_repo(tmp_path))
    db = tmp_path / "g.db"
    sync_root(root, db)
    meta = _stack(db, "live/prod/app")
    size = _prov(meta, "size")
    assert _locs(size) == [("_envcommon/app.hcl", 10)]  # the included file wins: it is the only definition
    name = _prov(meta, "name")
    assert ("_envcommon/app.hcl", 9) in _locs(name)  # the literal "app-" prefix
    assert ("live/prod/env.hcl", 4) in _locs(name)  # the env literal, through local.env -> read_terragrunt_config
    via = next(s for s in name["sources"] if s["file"] == "live/prod/env.hcl")["via"]
    assert any("local.env_vars" in v for v in via) and any("read_terragrunt_config(live/prod/env.hcl)" in v for v in via)
    region = _prov(meta, "region")
    assert _locs(region) == [("live/prod/region.hcl", 2)]  # the stack's input overrides the include's "common-default"
    assert region["file"] == "live/prod/app/terragrunt.hcl"  # where the winning definition sits
    assert meta["source_provenance"]["sources"][0]["file"] == "_envcommon/app.hcl"


def test_provenance_marks_unresolved_inputs_and_says_why(tmp_path: Path) -> None:
    root, _ = _live(_repo(tmp_path))
    db = tmp_path / "g.db"
    sync_root(root, db)
    url = _prov(_stack(db, "live/prod/app"), "api_url")
    assert "environment-dependent" in url["unresolved"]
    assert _locs(url) == [("live/prod/app/terragrunt.hcl", 10)]  # the literal default sits on the input's own line


def test_provenance_of_a_merged_input_expression_picks_the_defining_map(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "a" / "terragrunt.hcl", 'terraform { source = "../../mod" }\nlocals {\n  base = { name = "n1", region = "r1" }\n  more = { region = "r2" }\n}\ninputs = merge(local.base, local.more)\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    meta = _stack(db, "live/a")
    assert _locs(_prov(meta, "name")) == [("live/a/terragrunt.hcl", 3)]
    assert ("live/a/terragrunt.hcl", 4) in _locs(_prov(meta, "region"))


def test_show_prints_where_each_input_is_set_and_resources_inherit_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, _ = _live(_repo(tmp_path))
    db = tmp_path / "g.db"
    sync_root(root, db)
    sid = f"module.{terragrunt.stack_name('live/prod/app')}"
    _code, out, _err = _run(capsys, "show", "--db", str(db), sid)
    assert "size set at _envcommon/app.hcl:10" in out
    assert "region set at live/prod/region.hcl:2 [via inputs.region (live/prod/app/terragrunt.hcl:9)" in out
    _code, out, _err = _run(capsys, "show", "--db", str(db), f"{sid}.aws_s3_bucket.b")
    assert "value from stack input size set at _envcommon/app.hcl:10" in out
    assert "value from stack input region set at live/prod/region.hcl:2" in out
    _code, out, _err = _run(capsys, "show", "--db", str(db), f"{sid}.aws_s3_bucket.b", "--format", "json")
    attrs = {a["path"]: a for a in json.loads(out)["attributes"]}
    assert attrs["bucket"]["stack_inputs"][0]["input"] == "name"
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--kind", "module", "--format", "json")
    row = next(r for r in json.loads(out)["results"] if r["node"] == sid)
    assert {p["input"] for p in row["inputs_provenance"]} >= {"name", "size", "region"}


def test_exposed_include_locals_are_traced(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "root.hcl", 'locals {\n  tier = "gold"\n}\n')
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'include "root" {\n  path = find_in_parent_folders("root.hcl")\n  expose = true\n}\nterraform { source = "../../mod" }\ninputs = {\n  name = include.root.locals.tier\n}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    assert _locs(_prov(_stack(db, "live/a"), "name")) == [("live/root.hcl", 2)]


def test_line_locator_handles_strings_heredocs_comments_and_nesting() -> None:
    text = (
        '# comment inputs = {\n'
        'locals {\n'
        '  a = "x { y"\n'
        '  b = <<EOT\n'
        'inputs = { fake = 1 }\n'
        'EOT\n'
        '  c = { d = 1, "e" = "${lookup({ k = "v" }, "k")}" }\n'
        '}\n'
        'inputs = {\n'
        '  tags = {\n'
        '    Env = "x"\n'
        '  }\n'
        '  plain = merge(\n'
        '    a,\n'
        '    b)\n'
        '  last = 1\n'
        '}\n'
    )
    lines = tg_provenance.locate(text)
    assert lines[("locals", "a")] == 3 and lines[("locals", "b")] == 4 and lines[("locals", "c")] == 7
    assert lines[("locals", "c", "d")] == 7 and lines[("locals", "c", "e")] == 7
    assert lines[("inputs",)] == 9 and lines[("inputs", "tags", "Env")] == 11
    assert lines[("inputs", "plain")] == 13 and lines[("inputs", "last")] == 16
    assert ("inputs", "fake") not in lines


# ------------------------------------------------------------------ (2) safe metadata


def _state_repo(tmp_path: Path, state_body: str, provider: str = "", inputs: str = "") -> Path:
    root = _repo(tmp_path)
    _w(
        root / "live" / "root.hcl",
        'locals {\n  region = "us-west-2"\n  db_password = "CANARYpass"\n}\n'
        + state_body
        + (f'generate "provider" {{\n  path = "provider.tf"\n  if_exists = "overwrite"\n  contents = <<EOF\n{provider}\nEOF\n}}\n' if provider else ""),
    )
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'include "root" { path = find_in_parent_folders("root.hcl") }\nterraform { source = "../../mod" }\ninputs = {\n' + inputs + "}\n",
    )
    return root


def test_remote_state_keeps_only_allowlisted_resolved_keys(tmp_path: Path) -> None:
    root = _state_repo(
        tmp_path,
        'remote_state {\n  backend = "s3"\n  config = {\n    bucket = "tf-${local.region}"\n    key = "${path_relative_to_include()}/terraform.tfstate"\n'
        '    region = local.region\n    encrypt = true\n    dynamodb_table = "locks"\n    workspace_key_prefix = "ws"\n'
        '    access_key = "CANARYaccess"\n    role_arn = "arn:aws:iam::1:role/CANARYrole"\n    profile = "CANARYprofile"\n  }\n}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    state = _stack(db, "live/a")["remote_state"]
    assert state["backend"] == "s3"
    assert state["config"] == {  # key is relative to the included root.hcl's directory
        "bucket": "tf-us-west-2", "key": "a/terraform.tfstate", "region": "us-west-2", "encrypt": True,
        "dynamodb_table": "locks", "workspace_key_prefix": "ws",
    }
    blob = _blob(db)
    for canary in ("CANARYaccess", "CANARYrole", "CANARYprofile", "CANARYpass"):
        assert canary not in blob


def test_remote_state_values_from_secret_sources_are_redacted_and_unresolved_ones_say_so(tmp_path: Path) -> None:
    root = _state_repo(
        tmp_path,
        'remote_state {\n  backend = "s3"\n  config = {\n    bucket = local.db_password\n    key = sensitive("CANARYkey")\n    region = get_env("AWS_REGION")\n  }\n}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    config = _stack(db, "live/a")["remote_state"]["config"]
    assert config["bucket"].startswith("<redacted>") and config["key"].startswith("<redacted>")
    assert config["region"].startswith("UNRESOLVED")
    blob = _blob(db)
    assert "CANARYpass" not in blob and "CANARYkey" not in blob


def test_provider_metadata_is_an_allowlist_read_never_as_a_module(tmp_path: Path) -> None:
    provider = (
        'provider "aws" {\n  alias = "west"\n  region = "${local.region}"\n  access_key = "CANARYak"\n  secret_key = "CANARYsk"\n'
        '  allowed_account_ids = ["111111111111"]\n  forbidden_account_ids = ["222222222222"]\n'
        '  assume_role {\n    role_arn = "arn:aws:iam::111111111111:role/deploy"\n    external_id = "CANARYext"\n  }\n'
        '  default_tags {\n    tags = { Team = "x", Env = "y" }\n  }\n  token = "CANARYtok"\n}\n'
        'resource "aws_s3_bucket" "evil" { bucket = "CANARYbucket" }\n'
    )
    root = _state_repo(tmp_path, "", provider=provider)
    db = tmp_path / "g.db"
    sync_root(root, db)
    (prov,) = _stack(db, "live/a")["providers"]
    assert prov["name"] == "aws" and prov["alias"] == "west" and prov["region"] == "us-west-2"
    assert prov["allowed_account_ids"] == ["111111111111"] and prov["forbidden_account_ids"] == ["222222222222"]
    assert prov["assume_role"] == {"role_arn": "arn:aws:iam::111111111111:role/deploy"}
    assert prov["default_tags"] == ["Env", "Team"]
    assert set(prov) <= {"name", "generate", "file", "line", "alias", "region", "allowed_account_ids", "forbidden_account_ids", "assume_role", "default_tags", "where"}
    blob = _blob(db)
    for canary in ("CANARYak", "CANARYsk", "CANARYext", "CANARYtok", "CANARYbucket"):
        assert canary not in blob
    conn = store.connect(db)
    try:
        assert not any(n["id"].endswith("aws_s3_bucket.evil") for n in store.load_nodes(conn))  # never a module file
    finally:
        conn.close()


def test_provider_values_that_cannot_resolve_are_unresolved_and_secret_ones_redacted(tmp_path: Path) -> None:
    provider = 'provider "aws" {\n  region = var.region\n  allowed_account_ids = [local.db_password]\n  alias = get_env("X")\n}\n'
    root = _state_repo(tmp_path, "", provider=provider)
    db = tmp_path / "g.db"
    sync_root(root, db)
    (prov,) = _stack(db, "live/a")["providers"]
    assert str(prov["region"]).startswith("UNRESOLVED")
    assert str(prov["alias"]).startswith("UNRESOLVED")
    assert all(str(v).startswith("<redacted>") for v in prov["allowed_account_ids"]) or str(prov["allowed_account_ids"]).startswith("<redacted>")
    assert "CANARYpass" not in _blob(db)


def test_provider_contents_that_do_not_parse_are_unresolved(tmp_path: Path) -> None:
    root = _state_repo(tmp_path, "", provider='provider "aws" {{{ not hcl')
    db = tmp_path / "g.db"
    sync_root(root, db)
    (prov,) = _stack(db, "live/a")["providers"]
    assert "did not parse" in prov["unresolved"]


def test_sensitive_derived_stack_inputs_never_persist(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'terraform { source = "../../mod" }\nlocals {\n  api_token = "CANARYtoken"\n}\n'
        'inputs = {\n  name = "${local.api_token}-LITERALSUFFIX"\n  region = sensitive("CANARYsens")\n  size = 3\n}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    blob = _blob(db)
    for canary in ("CANARYtoken", "CANARYsens", "LITERALSUFFIX"):
        assert canary not in blob
    conn = store.connect(db)
    try:
        attrs = {n["id"]: json.loads(n["attrs_json"]) for n in store.load_nodes(conn)}
    finally:
        conn.close()
    stack = attrs[f"module.{terragrunt.stack_name('live/a')}"]
    assert stack["size"] == 3  # an ordinary input is not over-redacted
    assert stack["name"].startswith("<redacted>") and stack["region"].startswith("<redacted>")
    meta = stack[terragrunt.STACK_KEY]
    assert _locs(next(p for p in meta["inputs_provenance"] if p["input"] == "name")) == [("live/a/terragrunt.hcl", 6), ("live/a/terragrunt.hcl", 3)]


def test_a_source_derived_from_a_secret_is_unresolved_not_kept(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'locals {\n  api_token = "CANARYtoken"\n}\nterraform { source = "../../mod?ref=${local.api_token}" }\ninputs = {}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    assert "CANARYtoken" not in _blob(db)
    assert _stack(db, "live/a")["source_kind"] == "unresolved"


# ------------------------------------------------------------------ (3) source URL


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("git::ssh://git@github.com/acme/modules.git//lambda?ref=v1.4.0", "git::ssh://git@github.com/acme/modules.git//lambda?ref=v1.4.0"),
        ("git@github.com:acme/modules.git//lambda?ref=v1", "git@github.com:acme/modules.git//lambda?ref=v1"),
        ("git::https://user:CANARYpw@github.com/acme/m.git//x?ref=v1", "git::https://<redacted>@github.com/acme/m.git//x?ref=v1"),
        ("git::https://CANARYtok@github.com/acme/m.git?ref=v1&token=CANARYq&foo=CANARYfoo", "git::https://<redacted>@github.com/acme/m.git?ref=v1&token=<redacted>&foo=<redacted>"),
        ("github.com/acme/modules//x?ref=a b", "github.com/acme/modules//x?ref=<redacted>"),
        ("../../modules/app", "../../modules/app"),
    ],
)
def test_original_source_form_is_kept_with_credentials_scrubbed(raw: str, shown: str) -> None:
    got = tg_source.original_source(tg_source.parse_source(raw))
    assert got == shown
    assert "CANARY" not in got


def test_stack_source_is_the_scrubbed_original_and_the_normalized_form_is_separate(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    _w(root / "live" / "a" / "terragrunt.hcl", 'terraform { source = "git::ssh://git@github.com/acme/modules.git//lambda?ref=v1.4.0" }\ninputs = {}\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    meta = _stack(db, "live/a")
    assert meta["source"] == "git::ssh://git@github.com/acme/modules.git//lambda?ref=v1.4.0"
    assert meta["source_normalized"] == "github.com/acme/modules//lambda?ref=v1.4.0"
    assert meta["ref"] == "v1.4.0" and meta["subdir"] == "lambda"


# ------------------------------------------------------------------ (4) instance keys


def test_query_emits_one_row_per_instance_with_the_key_in_the_stack_address(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    module = (
        'variable "kinds" { default = ["x"] }\n'
        'resource "aws_launch_template" "this" {\n  for_each = toset(var.kinds)\n  name = each.key\n}\n'
    )
    root = _repo(tmp_path, module)
    _w(root / "live" / "a" / "terragrunt.hcl", 'terraform { source = "../../mod" }\ninputs = { kinds = ["general", "spot"] }\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    sid = f"module.{terragrunt.stack_name('live/a')}"
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--type", "aws_launch_template", "--format", "json")
    rows = json.loads(out)["results"]
    assert [r["stack_address"] for r in rows] == ['aws_launch_template.this["general"]', 'aws_launch_template.this["spot"]']
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--type", "aws_launch_template")
    lines = out.splitlines()
    assert lines[0] == "2 results"
    assert f'{sid}.aws_launch_template.this["general"]' in lines[1] and '[stack live/a: aws_launch_template.this["general"]]' in lines[1]
    assert '[stack live/a: aws_launch_template.this["spot"]]' in lines[2]
    assert "x2" not in out
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--type", "aws_launch_template", "--count")
    assert out.startswith("2")
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--type", "aws_launch_template", "--format", "ids")
    assert out.splitlines() == [f'{sid}.aws_launch_template.this["general"]', f'{sid}.aws_launch_template.this["spot"]']


# ------------------------------------------------------------------ (5) finding 17: no literal beside a secret reference


def test_raw_text_referencing_a_secret_keeps_references_not_literals() -> None:
    nodes = [
        NodeRecord("var.secret", "variable", "variable", "secret", "", "v.tf", 1, 1, {"sensitive": True}),
        NodeRecord(
            "aws_ssm_parameter.p", "resource", "aws_ssm_parameter", "p", "", "m.tf", 1, 1,
            {
                "a": "${var.secret}-CANARYliteral",
                "b": "CANARYprefix-${var.secret}",
                "c": "${var.secret}${local.x}CANARYmid${var.other}",
                "d": "${jsonencode({ Action = \"sts:AssumeRole\", Principal = var.secret })}",
                "e": "plain-CANARYplain",
            },
        ),
    ]
    scrubbed = {n.id: n.attrs for n in sensitivity.compute(nodes).nodes}["aws_ssm_parameter.p"]
    for key in "abc":
        assert "CANARY" not in scrubbed[key], key
        assert scrubbed[key].startswith("<redacted>") and "${var.secret}" in scrubbed[key]
    assert sorted(scrubbed["c"].removeprefix("<redacted>").replace("}${", "} ${").split()) == sorted(["${var.secret}", "${local.x}", "${var.other}"])
    assert scrubbed["d"].startswith("<redacted>") and "sts:AssumeRole" not in scrubbed["d"] and "${var.secret}" in scrubbed["d"]
    assert scrubbed["e"] == "plain-CANARYplain"  # no secret involved


def test_synced_attribute_beside_a_secret_reference_keeps_no_literal(tmp_path: Path) -> None:
    root = tmp_path / "plain"
    _w(
        root / "main.tf",
        'variable "s" {\n  sensitive = true\n}\nresource "aws_instance" "p" {\n  ami = "n"\n  user_data = "${var.s}-CANARYtail"\n'
        '  tags = { Name = "CANARYhead-${var.s}" }\n}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    blob = _blob(db)
    assert "ami" in blob and "CANARY" not in blob
    assert "${var.s}" in blob  # the reference itself stays, so the binding does


# ------------------------------------------------------------------ (6) generate path matching


def test_generate_path_matching_keeps_leading_dots_ignores_case_and_catches_escapes() -> None:
    mod = terragrunt._module_relative  # pyright: ignore[reportPrivateUsage]
    assert mod(".x.tf") == ".x.tf"
    assert mod("./.x.tf") == ".x.tf" and mod("././a/b.tf") == "a/b.tf"
    assert mod("../x.tf") is None and mod("a/../../x.tf") is None and mod("/etc/x.tf") is None and mod("..") is None and mod("") is None
    assert terragrunt.same_file("mod/Main.tf", "main.tf") and terragrunt.same_file("main.TF", "Main.tf")
    assert not terragrunt.same_file("mod/xmain.tf", "main.tf")


def _generate_files(tmp_path: Path, path: str) -> list[str]:
    root = _repo(tmp_path)
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        f'terraform {{ source = "../../mod" }}\ngenerate "g" {{\n  path = "{path}"\n  if_exists = "overwrite"\n  contents = "x"\n}}\ninputs = {{}}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    return _stack(db, "live/a")["generate_files"]


@pytest.mark.parametrize(
    ("path", "expected"),
    [(".x.tf", [".x.tf"]), ("Override.TF", ["*"]), ("Main.tf", ["Main.tf"]), ("../other/main.tf", ["*"]), ("a/../../main.tf", ["*"]), ("./sub/x.tf", ["sub/x.tf"])],
)
def test_generate_names(tmp_path: Path, path: str, expected: list[str]) -> None:
    assert _generate_files(tmp_path, path) == expected


def test_a_generated_file_with_other_case_still_makes_the_module_file_possible(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _repo(tmp_path)
    _w(
        root / "live" / "a" / "terragrunt.hcl",
        'terraform { source = "../../mod" }\ngenerate "g" {\n  path = "MAIN.TF"\n  if_exists = "overwrite"\n  contents = "x"\n}\ninputs = {}\n',
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    _code, out, _err = _run(capsys, "query", "--db", str(db), "--type", "aws_s3_bucket", "--format", "json")
    row = json.loads(out)["results"][0]
    assert row["match"] == "possible" and "generate" in " ".join(row["why"])


def test_new_stack_fields_are_scrubbed_by_the_closure_like_the_rest_of_the_node() -> None:
    meta = {
        "inputs_provenance": [{"input": "db_password", "file": "a.hcl", "line": 3, "sources": [{"file": "a.hcl", "line": 3, "kind": "literal"}]}],
        "remote_state": {"backend": "s3", "config": {"bucket": "b"}, "access_key": "CANARYak"},
        "providers": [{"name": "aws", "token": "CANARYtok"}],
    }
    node = NodeRecord("module.stack_a", "module", "module", "stack_a", "", "a.hcl", 1, 1, {terragrunt.STACK_KEY: meta})
    out = sensitivity.compute([node]).nodes[0].attrs[terragrunt.STACK_KEY]
    assert out["inputs_provenance"][0]["input"] == "db_password"  # a location is not a secret
    assert out["remote_state"]["access_key"] == sensitivity.REDACTED
    assert out["providers"][0]["token"] == sensitivity.REDACTED
    assert out["remote_state"]["config"] == {"bucket": "b"}
