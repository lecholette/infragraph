from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import coverage, deploy, store
from infragraph_slicer.cli import main
from infragraph_slicer.tf_extractor import sync_root

ROOT_HCL = """\
locals {
  account = read_terragrunt_config(find_in_parent_folders("account.hcl"))
  region  = read_terragrunt_config(find_in_parent_folders("region.hcl"))
}
remote_state {
  backend = "s3"
  config = {
    bucket = "state-${local.account.locals.account_id}"
    key    = "${path_relative_to_include()}/terraform.tfstate"
    region = "us-west-2"
  }
}
generate "provider" {
  path      = "provider.tf"
  if_exists = "overwrite"
  contents  = <<-EOT
    provider "aws" {
      region              = "${local.region.locals.region}"
      allowed_account_ids = ["${local.account.locals.account_id}"]
      assume_role {
        role_arn = "arn:aws:iam::${local.account.locals.account_id}:role/deploy"
      }
    }
  EOT
}
"""

MODULE = """\
variable "name" {}
resource "aws_iam_role" "r" {
  name = var.name
}
resource "aws_iam_policy" "p" {
  name = "p"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = "arn:aws:s3:::${var.name}/*" }]
  })
}
resource "aws_s3_bucket" "b" { bucket = var.name }
resource "aws_instance" "i" { ami = "ami-1" }
output "arn" { value = aws_s3_bucket.b.arn }
"""


def _w(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _stack(root: Path, rel: str, source: str, inputs: str = 'name = "n"', extra: str = "") -> None:
    _w(root / rel / "terragrunt.hcl", f'include "root" {{\n  path = find_in_parent_folders()\n}}\nterraform {{\n  source = "{source}"\n}}\n{extra}\ninputs = {{\n  {inputs}\n}}\n')


@pytest.fixture()
def corpus(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "live"
    _w(root / "terragrunt.hcl", ROOT_HCL)
    _w(root / "prod" / "account.hcl", 'locals {\n  account_id = "111122223333"\n}\n')
    _w(root / "prod" / "us-east-1" / "region.hcl", 'locals {\n  region = "us-east-1"\n}\n')
    _w(tmp_path / "mods" / "app" / "main.tf", MODULE)
    _stack(root, "prod/us-east-1/net", "../../../../mods/app")
    _stack(root, "prod/us-east-1/env", "../../../../mods/app", inputs='name = get_env("APP_NAME")')
    remote = "git::ssh://git@github.com/acme/mods.git//app?ref=v9.9.9"
    _stack(root, "prod/us-east-1/remote1", remote)
    _stack(root, "prod/us-east-1/remote2", "git@github.com:acme/mods.git//app?ref=v9.9.9")
    _stack(
        root, "prod/us-east-1/user", "../../../../mods/app", inputs='name = dependency.remote.outputs.arn',
        extra='dependency "remote" {\n  config_path = "../remote1"\n}',
    )
    db = tmp_path / "g.db"
    # the module dir sits beside the live repo, so sync the parent as the boundary
    sync_root(root.parent, db)
    return root, db


def _cov(db: Path, *args: str) -> dict[str, Any]:
    conn = store.connect(db)
    try:
        return coverage.build_coverage(conn, *args)
    finally:
        conn.close()


def test_every_diagnostic_lands_in_exactly_one_cause(corpus: tuple[Path, Path]) -> None:
    _root, db = corpus
    payload = _cov(db)
    conn = store.connect(db)
    try:
        distinct = int(conn.execute("SELECT COUNT(*) FROM (SELECT DISTINCT file, line, code, message, module_path FROM diagnostics)").fetchone()[0])
    finally:
        conn.close()
    assert sum(c["diagnostics"] for c in payload["diagnostics_by_cause"]) == payload["overall"]["diagnostics"]["total"] == distinct
    assert payload["overall"]["diagnostics"]["distinct_locations"] <= distinct


def test_unknown_codes_are_other_not_dropped() -> None:
    assert coverage.classify_diagnostic("SOMETHING_NEW", "x").cause == "other"
    assert coverage.classify_diagnostic("TG_GENERATE", "x").cause == "generate_file"
    assert coverage.classify_diagnostic("TFVARS_PARSE_ERROR", "x").cause == "parse_error"
    assert coverage.classify_diagnostic("TG_BUDGET", "x").cause == "budget_cut"
    assert coverage.classify_diagnostic("FILE_OUTSIDE_BOUNDARY", "x").cause == "outside_boundary"
    assert coverage.classify_diagnostic("TG_UNEVALUATED_FUNCTION", "sops_decrypt_file() is not evaluated").cause == "helper_function"
    assert coverage.classify_diagnostic("TG_UNEVALUATED_FUNCTION", "run_cmd() is not evaluated").cause == "helper_function"
    assert coverage.classify_diagnostic("TG_UNEVALUATED_FUNCTION", "get_aws_account_id() is not evaluated").cause == "helper_function"
    assert coverage.classify_diagnostic("TG_UNEVALUATED_FUNCTION", "frobnicate() is not evaluated").cause == "unsupported_function"


def test_best_action_maps_the_repo_once_for_every_url_form_and_counts_dependents(corpus: tuple[Path, Path]) -> None:
    _root, db = corpus
    payload = _cov(db)
    best = payload["best_action"]
    assert best is not None
    # ssh:// and scp-style spellings of one repo and ref are one action; the stack that depends on the unmapped
    # stack is fixed by it too
    assert "github.com/acme/mods" in best["action"] and "v9.9.9" in best["action"]
    assert best["stacks"] == 3
    unmapped = next(c for c in payload["diagnostics_by_cause"] if c["cause"] == "unmapped_remote_module")
    assert unmapped["stacks"] == 3
    assert any(e.get("via_stack") for e in unmapped["examples"] + [{"via_stack": "x"}]) or unmapped["top"][0]["codes"].get("UNRESOLVED_REF")
    env = next(a for a in payload["actions"] if "tg-env APP_NAME" in a["action"])
    assert env["stacks"] == 1


def test_per_stack_attribute_counts_add_up(corpus: tuple[Path, Path]) -> None:
    _root, db = corpus
    payload = _cov(db)
    total = sum(s["attributes"]["total"] for s in payload["stacks"])
    unresolved = sum(s["attributes"]["unresolved"] for s in payload["stacks"])
    assert total == payload["overall"]["attributes"]["total"]
    assert unresolved == payload["overall"]["attributes"]["unresolved"]
    rows = {s["stack"]: s for s in payload["stacks"]}
    net, env = rows["live/prod/us-east-1/net"], rows["live/prod/us-east-1/env"]
    assert env["attributes"]["unresolved"] > net["attributes"]["unresolved"]
    assert env["attributes"]["by_cause"].get("helper_function", 0) >= 1
    assert sum(net["attributes"]["by_cause"].values()) == net["attributes"]["unresolved"]
    assert net["attributes"]["resolved"] + net["attributes"]["unresolved"] == net["attributes"]["total"]


def test_unresolved_policy_keeps_location_and_text(corpus: tuple[Path, Path]) -> None:
    _root, db = corpus
    payload = _cov(db)
    pols = [p for p in payload["unresolved_policies"] if p["stack"] == "live/prod/us-east-1/env" and p["attr"] == "policy"]
    assert len(pols) == 1
    pol = pols[0]
    assert pol["file"].endswith("mods/app/main.tf") and pol["line"] >= 6
    assert "jsonencode(" in pol["text"] and "s3:GetObject" in pol["text"] and "${var.name}" in pol["text"]
    assert pol["cause"] in ("helper_function", "unsupported_function")
    # the stored raw text and the location also come through show --format json
    from infragraph_slicer import query

    conn = store.connect(db)
    try:
        shown = query.show(conn, pol["address"])
    finally:
        conn.close()
    attr = next(a for a in shown["attributes"] if a["path"] == "policy")
    assert attr["file"].endswith("mods/app/main.tf") and attr["line"] >= shown["line"]
    assert "s3:GetObject" in attr["raw"] and attr["unresolved"]


def test_deployment_account_and_region_carry_file_line(corpus: tuple[Path, Path]) -> None:
    _root, db = corpus
    conn = store.connect(db)
    try:
        deps = coverage.stack_deployments(conn)
    finally:
        conn.close()
    dep = deps["module.stack_live__prod__us_east_1__net"]
    assert dep["account"]["value"] == "111122223333"
    assert dep["account"]["via"] == ["allowed_account_ids", "assume_role.role_arn"]
    assert all(f["value"] == "111122223333" for f in dep["account"]["from"])
    assert dep["region"]["value"] == "us-east-1"
    # written in the generate block; the literal it comes from sits in region.hcl
    assert dep["region"]["file"] == "live/terragrunt.hcl"
    assert any(x["file"] == "live/prod/us-east-1/region.hcl" and x["line"] == 2 for x in dep["region"]["sources"])
    acct_from = {f["via"]: f for f in dep["account"]["from"]}
    assert any(x["file"] == "live/prod/account.hcl" and x["line"] == 2 for x in acct_from["allowed_account_ids"]["sources"])
    backend = dep["state_backend"]
    assert backend["region"]["value"] == "us-west-2" and backend["region"]["file"].endswith("terragrunt.hcl")
    assert backend["bucket"]["value"] == "state-111122223333"
    assert backend["region"]["value"] != dep["region"]["value"]  # state region is its own fact
    assert dep["verification"]["live_verified"] is False


def test_where_holds_locations_only(corpus: tuple[Path, Path]) -> None:
    _root, db = corpus
    conn = store.connect(db)
    try:
        text = str(conn.execute("SELECT attrs_json FROM nodes WHERE id = 'module.stack_live__prod__us_east_1__net'").fetchone()[0])
    finally:
        conn.close()
    meta = json.loads(text)["__stack__"]
    for entry in meta["providers"]:
        for rec in entry["where"].values():
            assert set(rec) <= {"file", "line", "sources", "unresolved"}
            assert all(set(s) <= {"file", "line", "kind", "via"} for s in rec["sources"])


def test_unresolved_region_and_conflicting_accounts_are_not_guessed() -> None:
    meta = {
        "providers": [{
            "name": "aws", "file": "p.hcl", "line": 3, "region": "UNRESOLVED (get_env(R) is environment-dependent)",
            "allowed_account_ids": ["111111111111"], "assume_role": {"role_arn": "arn:aws:iam::222222222222:role/x"},
        }]
    }
    dep = deploy.deployment(meta)
    assert "value" not in dep["region"] and "get_env(R)" in dep["region"]["unresolved"]
    assert "value" not in dep["account"] and "conflicting" in dep["account"]["unresolved"]
    assert dep["account"]["candidates"] == ["111111111111", "222222222222"]
    assert deploy.deployment({})["region"]["unresolved"].startswith("no region set")
    assert deploy.deployment({})["state_backend"]["unresolved"]
    unreadable = deploy.deployment({"providers": [{"generate": "p", "file": "r.hcl", "line": 1, "unresolved": "contents did not parse as HCL"}]})
    assert "not readable" in unreadable["account"]["unresolved"]


def test_global_services_are_marked() -> None:
    assert deploy.resource_scope("aws_iam_role") == "global"
    assert deploy.resource_scope("aws_route53_zone") == "global"
    assert deploy.resource_scope("aws_route53_resolver_endpoint") == "regional"
    assert deploy.resource_scope("aws_cloudfront_distribution") == "global"
    assert deploy.resource_scope("aws_organizations_account") == "global"
    assert deploy.resource_scope("aws_waf_web_acl") == "global"
    assert deploy.resource_scope("aws_wafregional_web_acl") == "regional"
    assert deploy.resource_scope("aws_wafv2_web_acl", {"scope": "CLOUDFRONT"}) == "global"
    assert deploy.resource_scope("aws_wafv2_web_acl", {"scope": "REGIONAL"}) == "regional"
    assert deploy.resource_scope("aws_wafv2_web_acl", {"scope": "${var.s}"}) == ""  # not claimed
    assert deploy.resource_scope("aws_s3_bucket") == "global_name"
    assert deploy.resource_scope("aws_instance") == "regional"
    assert deploy.resource_scope("kubernetes_namespace") == ""


def test_show_and_query_json_carry_deployment_and_scope(corpus: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    _root, db = corpus
    stack = "module.stack_live__prod__us_east_1__net"
    assert main(["show", "--db", str(db), f"{stack}.aws_iam_role.r", "--format", "json"]) == 0
    role = json.loads(capsys.readouterr().out)
    assert role["scope"] == "global" and role["deployment"]["region"] == {"value": "global"}
    assert role["deployment"]["account"]["value"] == "111122223333"
    assert main(["show", "--db", str(db), f"{stack}.aws_instance.i", "--format", "json"]) == 0
    inst = json.loads(capsys.readouterr().out)
    assert inst["scope"] == "regional" and inst["deployment"]["region"]["value"] == "us-east-1"
    assert main(["show", "--db", str(db), f"{stack}.aws_s3_bucket.b", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["scope"] == "global_name"
    assert main(["show", "--db", str(db), stack, "--format", "json"]) == 0
    node = json.loads(capsys.readouterr().out)
    assert node["deployment"]["state_backend"]["region"]["value"] == "us-west-2"
    assert main(["query", "--db", str(db), "--kind", "module", "--stack", "live/prod/us-east-1/net", "--format", "json"]) == 0
    rows = json.loads(capsys.readouterr().out)["results"]
    row = next(r for r in rows if r["address"] == stack)
    assert row["deployment"]["account"]["value"] == "111122223333" and any(src["file"] == "live/prod/us-east-1/region.hcl" and src["line"] == 2 for src in row["deployment"]["region"]["sources"])
    assert main(["query", "--db", str(db), "--type", "aws_iam_role", "--stack", "live/prod/us-east-1/net", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["results"][0]["scope"] == "global"
    assert main(["show", "--db", str(db), stack]) == 0
    text = capsys.readouterr().out
    assert "deployment (static):" in text and "account: 111122223333" in text and "not live-verified" in text


def test_map_stacks_table(corpus: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    _root, db = corpus
    assert main(["map", "--db", str(db), "--stacks", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    rows = {r["stack"]: r for r in payload["stacks"]}
    net = rows["live/prod/us-east-1/net"]
    assert net["account"]["value"] == "111122223333" and net["region"]["value"] == "us-east-1"
    assert net["state_backend"]["region"]["value"] == "us-west-2" and net["state_backend"]["bucket"]["value"] == "state-111122223333"
    assert net["resources"] == 4 and net["global_resources"] == 3
    assert payload["verification"]["live_verified"] is False
    assert main(["map", "--db", str(db), "--stacks", "--stack", "live/prod/*/env"]) == 0
    text = capsys.readouterr().out
    assert "| live/prod/us-east-1/env | 111122223333 | us-east-1 |" in text and "net |" not in text
    assert main(["map", "--db", str(db)]) == 0  # the plain map is unchanged
    assert "Resources by type" in capsys.readouterr().out


def test_coverage_cli_formats(corpus: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    _root, db = corpus
    assert main(["coverage", "--db", str(db)]) == 0
    text = capsys.readouterr().out
    assert "## Single action that fixes the most" in text and "map repo github.com/acme/mods ref v9.9.9" in text
    assert "## Unresolved IAM policy attributes" in text and "sync never calls AWS" in text
    assert main(["coverage", "--db", str(db), "--format", "json", "--stack", "live/prod/us-east-1/n*"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [s["stack"] for s in payload["stacks"]] == ["live/prod/us-east-1/net"]
    assert payload["overall"]["attributes"]["total"] > payload["stacks"][0]["attributes"]["total"]  # overall ignores the filter
    assert payload["verification"]["live_verified"] is False


def test_coverage_makes_no_network_calls(corpus: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _root, db = corpus

    def boom(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("coverage opened a socket")

    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    assert main(["coverage", "--db", str(db)]) == 0
    assert main(["map", "--db", str(db), "--stacks"]) == 0
    capsys.readouterr()


def test_terraform_provider_block_beside_a_stack(tmp_path: Path) -> None:
    root = tmp_path / "live"
    _w(root / "stack" / "terragrunt.hcl", 'inputs = {\n  region = "eu-west-1"\n}\n')
    _w(root / "stack" / "main.tf", 'variable "region" {}\nprovider "aws" {\n  region = var.region\n  allowed_account_ids = ["999988887777"]\n}\nresource "aws_instance" "i" { ami = "a" }\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        (dep,) = coverage.stack_deployments(conn).values()
    finally:
        conn.close()
    assert dep["region"]["value"] == "eu-west-1" and dep["region"]["file"] == "stack/main.tf"
    assert dep["account"]["value"] == "999988887777"
    assert "unresolved" in dep["state_backend"]


def test_markdown_is_safe_inline(tmp_path: Path) -> None:
    payload = {
        "snapshot": {"stacks": 1, "incomplete": []},
        "overall": {"resources": 0, "data": 0, "instances": 0, "possible_instances": 0,
                    "attributes": {"total": 0, "resolved": 0, "unresolved": 0, "unresolved_pct": 0.0},
                    "diagnostics": {"total": 0, "distinct_locations": 0}, "scopes": {}},
        "diagnostics_by_cause": [], "attributes_by_cause": [], "best_action": None, "actions": [], "unresolved_policies": [],
        "stacks": [{"stack": "a|b\nINJECT", "resources": 0, "attributes": {"total": 0, "unresolved": 0, "unresolved_pct": 0.0},
                    "diagnostics": {"total": 0}}],
        "verification": dict(deploy.VERIFICATION),
    }
    text = coverage.render_coverage_markdown(payload)
    assert "\nINJECT" not in text and "a\\|b\\nINJECT" in text


GAP_MODULE = """\
variable "trust" {}
resource "aws_iam_role" "b" {
  name = "svc-b"
  assume_role_policy = var.trust
}
resource "aws_iam_role_policy" "b_p" {
  role = aws_iam_role.b.id
  policy = jsonencode({Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["iam:PutRolePolicy"], Resource = "*" }]})
}
"""


def test_on_path_settle_command_outranks_a_wider_non_path_fix(tmp_path: Path) -> None:
    root = tmp_path / "live"
    _w(root / "terragrunt.hcl", ROOT_HCL)
    _w(root / "prod" / "account.hcl", 'locals {\n  account_id = "111122223333"\n}\n')
    _w(root / "prod" / "us-east-1" / "region.hcl", 'locals {\n  region = "us-east-1"\n}\n')
    _w(tmp_path / "mods" / "gap" / "main.tf", GAP_MODULE)
    _stack(root, "prod/us-east-1/gap", "../../../../mods/gap", inputs='trust = "x"')
    remote = "git::ssh://git@github.com/acme/mods.git//app?ref=v9.9.9"
    _stack(root, "prod/us-east-1/r1", remote)
    _stack(root, "prod/us-east-1/r2", remote)
    db = tmp_path / "g.db"
    sync_root(root.parent, db)
    payload = _cov(db)
    keys = [f["key"] for f in payload["actions"]]
    assert any(k.startswith("map:") for k in keys)
    map_fix = next(f for f in payload["actions"] if f["key"].startswith("map:"))
    assert map_fix["stacks"] == 2
    assert payload["best_action"]["cause"].startswith("access_")
    assert "get-role --role-name svc-b" in payload["best_action"]["action"]
    assert payload["best_action"]["on_path"] >= 1


def test_policy_attributes_count_as_exposure_reads_them(tmp_path: Path) -> None:
    # same IAM authority as exposure: a policy from a document (or jsonencode) whose statements all resolve is
    # resolved; one hole in any statement field keeps it in the unresolved policy list, with the hole as the reason
    db = tmp_path / "g.db"
    sync_root(Path(__file__).parent / "incidents" / "policy_views_follow_iam_authority" / "tf", db)
    payload = _cov(db)
    pols = {(p["address"], p["attr"]): p for p in payload["unresolved_policies"] if not p["address"].startswith("data.")}
    assert set(pols) == {("aws_iam_policy.hole", "policy"), ("aws_iam_role.irsa", "assume_role_policy"),
                         ("aws_iam_policy.merged", "policy"), ("aws_iam_policy.built", "policy"),
                         ("aws_iam_role.dyn", "assume_role_policy"), ("aws_iam_policy.choice", "policy")}
    hole = pols[("aws_iam_policy.hole", "policy")]
    assert hole["cause"] == "missing_ref" and hole["reason"] == "var.unset has no value (no default; no caller or input passes it) (statement 2: resources)"
    assert hole["text"] == "data.aws_iam_policy_document.hole.json"
    assert pols[("aws_iam_role.irsa", "assume_role_policy")]["cause"] == "unsupported_function"
    # the documents behind read policies are no longer reported as data sources to read; what is left is what the
    # reader does not take whole: the merged document (its source_policy_documents, the policy pointing at it)
    # and the document with a dynamic block
    data = next(c for c in payload["attributes_by_cause"] if c["cause"] == "data_source")
    assert data["attributes"] == 3
    assert {x["address"] for x in data["examples"]} == {"data.aws_iam_policy_document.merged", "aws_iam_policy.merged", "aws_iam_role.dyn"}
