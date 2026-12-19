"""A stack's account from the path convention (aws/<env>/<acct>/<region>/<stack>): one source for show, coverage, exposure.

A path-inferred account is shown and used for settle commands, but never clears a finding on its own."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from infragraph_slicer import coverage, deploy, query, store
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.tf_extractor import sync_root

STACK = "live/aws/prod/111111111111/us-east-1/app"
PROVIDER_NONE = 'provider "aws" {\n  region = "us-east-1"\n}\n'
PROVIDER_111 = 'provider "aws" {\n  region = "us-east-1"\n  allowed_account_ids = ["111111111111"]\n}\n'
PROVIDER_222 = 'provider "aws" {\n  region = "us-east-1"\n  allowed_account_ids = ["222222222222"]\n}\n'

TRUST_MODULE = '''
resource "aws_iam_role" "r" {
  name = "r"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::111111111111:root" }, Action = "sts:AssumeRole" }] })
}
'''

CALLER_MODULE = '''
variable "aws_account_id" {}
data "aws_caller_identity" "current" {}
resource "aws_iam_role" "r" {
  name = "r"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }, Action = "sts:AssumeRole" }] })
}
resource "aws_iam_role" "v" {
  name = "v"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::${var.aws_account_id}:root" }, Action = "sts:AssumeRole" }] })
}
'''


def _tree(root: Path, module: str, provider: str, stack: str = STACK, inputs: str = "") -> None:
    hcl = root / stack / "terragrunt.hcl"
    hcl.parent.mkdir(parents=True, exist_ok=True)
    gen = f'generate "provider" {{\n  path = "provider.tf"\n  if_exists = "overwrite"\n  contents = <<EOF2\n{provider}EOF2\n}}\n'
    depth = len(stack.split("/"))
    hcl.write_text(f'terraform {{ source = "{"../" * depth}modules//app" }}\n{gen}inputs = {{\n{inputs}\n}}\n')
    mod = root / "modules" / "app" / "main.tf"
    mod.parent.mkdir(parents=True, exist_ok=True)
    mod.write_text(module)


def _db(tmp_path: Path, **kw: Any) -> Any:
    db = tmp_path / "g.db"
    sync_root(tmp_path / "repo", db, **kw)
    return store.connect(db)


def _repo(tmp_path: Path, module: str, provider: str, stack: str = STACK, inputs: str = "") -> Any:
    _tree(tmp_path / "repo", module, provider, stack, inputs)
    return _db(tmp_path)


def _findings(conn: Any, rule: str) -> list[Any]:
    return [f for f in evaluate(conn).findings if f.rule_id == rule]


def test_path_convention_parse():
    assert deploy.path_account("live/aws/prod/111111111111/us-east-1/app") == ("111111111111", "live/aws/prod/111111111111")
    assert deploy.path_account("a/222222222222/b") == ("222222222222", "a/222222222222")
    assert deploy.path_account("live/aws/prod/us-east-1/app") is None
    assert deploy.path_account("a/111111111111/b/222222222222") is None  # two accounts: no convention
    assert deploy.path_account("a/1111111111111/b") is None  # 13 digits
    assert deploy.path_account("a/11111111111/b") is None


def test_account_fact_is_labelled_path_convention(tmp_path):
    conn = _repo(tmp_path, TRUST_MODULE, PROVIDER_NONE)
    found = coverage.stack_account_of(_graph(conn), "module.stack_live__aws__prod__111111111111__us_east_1__app")
    assert found is not None
    fact = found[1]
    assert fact["value"] == "111111111111" and fact["inferred"] is True and fact["via"] == ["path convention"]
    assert "path convention" in deploy.short(fact) and "111111111111" in deploy.short(fact)


def _graph(conn: Any) -> Any:
    from infragraph_slicer.exposure import _Graph  # pyright: ignore[reportPrivateUsage]
    return _Graph(conn, set())


def test_provider_decided_account_beats_path_and_is_not_inferred(tmp_path):
    conn = _repo(tmp_path, TRUST_MODULE, PROVIDER_222)
    fact = coverage.stack_account_of(_graph(conn), "module.stack_live__aws__prod__111111111111__us_east_1__app")[1]  # type: ignore[index]
    assert fact["value"] == "222222222222" and not fact.get("inferred")


def test_same_account_trust_decided_by_provider_clears(tmp_path):
    conn = _repo(tmp_path, TRUST_MODULE, PROVIDER_111)
    assert _findings(conn, "EXP003") == []


def test_same_account_trust_inferred_from_path_stays_possible(tmp_path):
    conn = _repo(tmp_path, TRUST_MODULE, PROVIDER_NONE)
    found = _findings(conn, "EXP003")
    assert len(found) == 1
    assert found[0].confidence == "possible"
    assert "account inferred from path live/aws/prod/111111111111" in found[0].possible_reason
    assert "unresolved" not in found[0].possible_reason  # the principal is a literal: its account is not what is unresolved


def test_other_account_trust_is_unaffected_by_path(tmp_path):
    conn = _repo(tmp_path, TRUST_MODULE, PROVIDER_222)
    found = _findings(conn, "EXP003")
    assert len(found) == 1 and found[0].confidence == "confirmed"


def test_no_path_account_keeps_baseline(tmp_path):
    conn = _repo(tmp_path, TRUST_MODULE, PROVIDER_NONE, stack="live/dev/app")
    found = _findings(conn, "EXP003")
    assert len(found) == 1 and found[0].confidence == "confirmed"


def test_caller_identity_binds_to_provider_decided_account(tmp_path):
    conn = _repo(tmp_path, CALLER_MODULE, PROVIDER_111, inputs='aws_account_id = "111111111111"')
    # caller_identity resolves to the decided account, so the same-account trust is not foreign
    assert _findings(conn, "EXP003") == []


def test_caller_identity_path_only_keeps_finding_possible_with_path_reason(tmp_path):
    conn = _repo(tmp_path, CALLER_MODULE, PROVIDER_NONE, inputs="aws_account_id = get_aws_account_id()")
    found = _findings(conn, "EXP003")
    assert found, "unresolved account principals must not vanish"
    for f in found:
        assert f.confidence == "possible"
        assert "account inferred from path live/aws/prod/111111111111" in f.possible_reason


def test_get_aws_account_id_binds_to_provider_decided_account(tmp_path):
    conn = _repo(tmp_path, CALLER_MODULE, PROVIDER_111, inputs="aws_account_id = get_aws_account_id()")
    assert _findings(conn, "EXP003") == []


def test_account_reads_the_same_in_show_coverage_and_exposure(tmp_path):
    conn = _repo(tmp_path, CALLER_MODULE, PROVIDER_NONE, inputs="aws_account_id = get_aws_account_id()")
    stack = "module.stack_live__aws__prod__111111111111__us_east_1__app"
    cov = coverage.build_coverage(conn)
    row = next(s for s in cov["stacks"] if s["stack"].endswith("/app") or "app" in s["stack"])
    shown = query.render_show(query.show(conn, f"{stack}.aws_iam_role.r"))
    text = shown
    assert "111111111111" in deploy.short(row["account"]) and "path convention" in deploy.short(row["account"])
    assert "account 111111111111" in text and "path convention" in text
    reason = " ".join(f.possible_reason for f in _findings(conn, "EXP003"))
    assert "111111111111" in reason


def _resolve(conn: Any, tail: str, expr: str) -> Any:
    g = _graph(conn)
    node = g.by_id["module.stack_live__aws__prod__111111111111__us_east_1__app." + tail]
    return g.resolver.resolve(node, expr)


def test_resolver_path_only_account_is_a_labelled_hole_not_a_value(tmp_path):
    from infragraph_slicer import values

    conn = _repo(tmp_path, CALLER_MODULE, PROVIDER_NONE, inputs="aws_account_id = get_aws_account_id()")
    res = _resolve(conn, "aws_iam_role.r", "${data.aws_caller_identity.current.account_id}")
    assert [type(v) for v in res.values] == [values.AccountIdHole] and res.values[0].inferred == "111111111111"
    assert _resolve(conn, "aws_iam_role.r", "${var.aws_account_id}").unresolved


def test_resolver_decided_account_is_a_value(tmp_path):
    conn = _repo(tmp_path, CALLER_MODULE, PROVIDER_111, inputs="aws_account_id = get_aws_account_id()")
    assert _resolve(conn, "aws_iam_role.r", "${data.aws_caller_identity.current.account_id}").values == ("111111111111",)
    assert _resolve(conn, "aws_iam_role.r", "${var.aws_account_id}").values == ("111111111111",)


def test_inferred_account_reason_gets_a_fixed_read_only_settle_command(tmp_path):
    conn = _repo(tmp_path, TRUST_MODULE, PROVIDER_NONE)
    f = _findings(conn, "EXP003")[0]
    cmds = [s for s in f.settle if s.kind == "command"]
    assert any(s.cmd == ("aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text") and "111111111111" in s.text for s in cmds)


PROVIDER_ASSUME_222 = 'provider "aws" {\n  region = "us-east-1"\n  assume_role {\n    role_arn = "arn:aws:iam::222222222222:role/deployer"\n  }\n}\n'

ALIAS_MODULE = '''
provider "aws" {
  alias  = "sec"
  region = "us-east-1"
  assume_role { role_arn = "arn:aws:iam::222222222222:role/x" }
}
data "aws_caller_identity" "sec" { provider = aws.sec }
resource "aws_iam_role" "r" {
  name = "r"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.sec.account_id}:root" }, Action = "sts:AssumeRole" }] })
}
'''


def test_caller_identity_on_a_provider_alias_is_not_the_default_provider_account(tmp_path):
    # the default provider is pinned to 111111111111, but this data source reads through aws.sec (another account)
    conn = _repo(tmp_path, ALIAS_MODULE, PROVIDER_111)
    found = _findings(conn, "EXP003")
    assert found and all(f.confidence == "possible" for f in found), "an aliased caller_identity must not read as the default account"


def test_get_aws_account_id_is_not_the_account_a_provider_assumes_into(tmp_path):
    # get_aws_account_id() is the runtime credentials' account; assume_role only changes the provider's account
    conn = _repo(tmp_path, CALLER_MODULE, PROVIDER_ASSUME_222, inputs="aws_account_id = get_aws_account_id()")
    assert [f for f in _findings(conn, "EXP006") + _findings(conn, "EXP003") if f.confidence == "possible"], "finding must stay"
    assert _resolve(conn, "aws_iam_role.v", "${var.aws_account_id}").unresolved


def test_caller_identity_binds_to_the_account_a_provider_assumes_into(tmp_path):
    conn = _repo(tmp_path, CALLER_MODULE, PROVIDER_ASSUME_222, inputs='aws_account_id = "222222222222"')
    assert _resolve(conn, "aws_iam_role.r", "${data.aws_caller_identity.current.account_id}").values == ("222222222222",)


def test_path_text_in_a_reason_is_sanitized(tmp_path):
    import json

    stack = "live/\x1b[31mRED\x1b[0m`x`[a](http:evil)/111111111111/app"
    conn = _repo(tmp_path, TRUST_MODULE, PROVIDER_NONE, stack=stack)
    f = _findings(conn, "EXP003")[0]
    text = json.dumps(f.to_dict()["possible_reason"]) + f.possible_reason
    assert "\x1b" not in f.possible_reason and "`" not in f.possible_reason
    assert "111111111111" in f.possible_reason and "inferred from path" in f.possible_reason
