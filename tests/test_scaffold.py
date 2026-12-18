from pathlib import Path

import hcl2
import pytest

from infragraph_slicer import __version__
from infragraph_slicer.cli import SUBCOMMANDS, main

FIXTURES = Path(__file__).parent / "fixtures"
NOW = "not implemented yet"


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def load_parsed(fixture: str) -> dict[str, dict]:
    parsed: dict[str, dict] = {}
    for path in sorted((FIXTURES / fixture).rglob("*.tf")):
        with path.open() as fh:
            parsed[path.relative_to(FIXTURES / fixture).as_posix()] = hcl2.load(fh)
    return parsed


def resources(parsed: dict[str, dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for data in parsed.values():
        for block in data.get("resource", []):
            for rtype_raw, named in block.items():
                if rtype_raw == "__is_block__":
                    continue
                rtype = _unquote(rtype_raw)
                for name_raw, body in named.items():
                    out[f"{rtype}.{_unquote(name_raw)}"] = body
    return out


def data_sources(parsed: dict[str, dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for data in parsed.values():
        for block in data.get("data", []):
            for dtype_raw, named in block.items():
                if dtype_raw == "__is_block__":
                    continue
                dtype = _unquote(dtype_raw)
                for name_raw, body in named.items():
                    out[f"{dtype}.{_unquote(name_raw)}"] = body
    return out


def modules(parsed: dict[str, dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for data in parsed.values():
        for block in data.get("module", []):
            for name_raw, body in block.items():
                if name_raw == "__is_block__":
                    continue
                out[_unquote(name_raw)] = body
    return out


def all_tf_files():
    return sorted(FIXTURES.rglob("*.tf"))


def test_version_flag(capsys):
    assert __version__ == "0.1.0"
    try:
        rc = main(["--version"])
    except SystemExit as exc:
        rc = exc.code
    assert rc == 0
    captured = capsys.readouterr()
    assert "0.1.0" in captured.out


def test_subcommand_names():
    assert set(SUBCOMMANDS) == {
        "sync",
        "map",
        "route",
        "slice",
        "impact",
        "exposure",
        "delta",
        "drift",
        "verify",
        "replay",
    }


@pytest.mark.parametrize(
    "command",
    [
        c
        for c in SUBCOMMANDS
        if c not in ("sync", "map", "slice", "route", "exposure", "impact", "delta", "replay", "drift", "verify")
    ],
)
def test_subcommand_not_implemented(command, capsys):
    assert main([command]) == 2
    captured = capsys.readouterr()
    assert NOW in captured.err


def test_help_flag(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    for command in SUBCOMMANDS:
        assert command in captured.out


@pytest.mark.parametrize(
    "path",
    all_tf_files(),
    ids=lambda p: p.relative_to(FIXTURES).as_posix(),
)
def test_fixture_tf_parses(path):
    with path.open() as fh:
        data = hcl2.load(fh)
    assert isinstance(data, dict)
    assert data


EXPECTED_ADDRESSES = {
    "public_s3": {"aws_s3_bucket.data"},
    "open_sg_rds": {
        "aws_vpc.main",
        "aws_subnet.public_a",
        "aws_subnet.public_b",
        "aws_security_group.db",
        "aws_db_subnet_group.main",
        "aws_kms_key.rds",
        "aws_db_instance.main",
    },
    "wildcard_iam": {
        "aws_iam_role.worker",
        "aws_iam_role_policy.worker",
        "aws_iam_instance_profile.worker",
        "aws_instance.worker",
    },
    "cross_account_trust": {
        "aws_iam_role.deployer",
        "aws_iam_role_policy.deployer",
    },
    "module_chain": {
        "aws_vpc.main",
        "aws_subnet.public",
        "aws_internet_gateway.main",
        "aws_route_table.public",
        "aws_lb.main",
        "aws_lb_listener.https",
    },
    "cli_script": {
        "aws_s3_bucket.logs",
        "aws_lambda_function.ingest",
    },
}


@pytest.mark.parametrize("fixture", sorted(EXPECTED_ADDRESSES))
def test_vulnerable_fixture_contains_planted_resources(fixture):
    parsed = load_parsed(fixture)
    found = resources(parsed)
    assert EXPECTED_ADDRESSES[fixture] <= set(found)


def test_cross_account_trust_data_source_present():
    parsed = load_parsed("cross_account_trust")
    data = data_sources(parsed)
    assert "aws_iam_policy_document.deployer_assume" in data
    statements = data["aws_iam_policy_document.deployer_assume"]["statement"]
    assert statements
    assert "condition" not in statements[0]
    principals = statements[0]["principals"][0]
    assert _unquote(principals["identifiers"][0]) == "arn:aws:iam::999999999999:root"


def test_module_chain_wiring():
    parsed = load_parsed("module_chain")
    mods = modules(parsed)
    assert _unquote(mods["network"]["source"]) == "./modules/network"
    assert _unquote(mods["app"]["source"]) == "./modules/app"
    assert _unquote(mods["app"]["vpc_id"]) == "${module.network.vpc_id}"
    root_outputs = parsed["main.tf"]["output"]
    output_names = {_unquote(next(iter(block))) for block in root_outputs}
    assert {"vpc_id", "load_balancer_dns_name"} <= output_names
    listener = resources(parsed)["aws_lb_listener.https"]
    assert _unquote(listener["ssl_policy"]) == "ELBSecurityPolicy-2016-08"


def test_public_s3_vulnerable():
    parsed = load_parsed("public_s3")
    found = resources(parsed)
    assert "aws_s3_bucket_public_access_block.data" not in found
    policy = found["aws_s3_bucket_policy.data"]["policy"]
    assert 'Principal = "*"' in policy
    assert "s3:GetObject" in policy


def test_public_s3_hardened():
    parsed = load_parsed("public_s3_hardened")
    found = resources(parsed)
    pab = found["aws_s3_bucket_public_access_block.data"]
    for flag in (
        "block_public_acls",
        "block_public_policy",
        "ignore_public_acls",
        "restrict_public_buckets",
    ):
        assert pab[flag] is True
    policy = found["aws_s3_bucket_policy.data"]["policy"]
    assert 'Principal = "*"' not in policy
    assert "arn:aws:iam::123456789012:root" in policy
    sse = found["aws_s3_bucket_server_side_encryption_configuration.data"]["rule"][0][
        "apply_server_side_encryption_by_default"
    ][0]
    assert _unquote(sse["sse_algorithm"]) == "aws:kms"


def test_open_sg_rds_vulnerable():
    found = resources(load_parsed("open_sg_rds"))
    ingress = found["aws_security_group.db"]["ingress"]
    assert any(
        "0.0.0.0/0" in [_unquote(cidr) for cidr in rule.get("cidr_blocks", [])]
        for rule in ingress
    )
    db = found["aws_db_instance.main"]
    assert db["publicly_accessible"] is True
    assert db["storage_encrypted"] is False


def test_open_sg_rds_hardened():
    found = resources(load_parsed("open_sg_rds_hardened"))
    db_sg = found["aws_security_group.db"]
    for rule in db_sg.get("ingress", []):
        cidrs = [_unquote(cidr) for cidr in rule.get("cidr_blocks", [])]
        assert "0.0.0.0/0" not in cidrs
    assert any(
        "${aws_security_group.app.id}" in rule.get("security_groups", [])
        for rule in db_sg.get("ingress", [])
    )
    db = found["aws_db_instance.main"]
    assert db["publicly_accessible"] is False
    assert db["storage_encrypted"] is True
    assert _unquote(db["kms_key_id"]) == "${aws_kms_key.rds.arn}"


def test_wildcard_iam_vulnerable():
    found = resources(load_parsed("wildcard_iam"))
    policy = found["aws_iam_role_policy.worker"]["policy"]
    assert 'Action = "*"' in policy
    assert 'Resource = "*"' in policy
    metadata = found["aws_instance.worker"]["metadata_options"][0]
    assert _unquote(metadata["http_tokens"]) == "optional"


def test_wildcard_iam_hardened():
    found = resources(load_parsed("wildcard_iam_hardened"))
    policy = found["aws_iam_role_policy.worker"]["policy"]
    assert 'Action = "*"' not in policy
    assert 'Resource = "*"' not in policy
    assert "arn:aws:s3:::acme-worker-data/*" in policy
    metadata = found["aws_instance.worker"]["metadata_options"][0]
    assert _unquote(metadata["http_tokens"]) == "required"


def test_cross_account_trust_vulnerable():
    found = resources(load_parsed("cross_account_trust"))
    policy = found["aws_iam_role_policy.deployer"]["policy"]
    assert 'Resource = "*"' in policy


def test_cross_account_trust_hardened():
    parsed = load_parsed("cross_account_trust_hardened")
    data = data_sources(parsed)
    statements = data["aws_iam_policy_document.deployer_assume"]["statement"]
    assert statements
    conditions = statements[0]["condition"]
    assert any(
        _unquote(cond["variable"]) == "sts:ExternalId" for cond in conditions
    )
    found = resources(parsed)
    policy = found["aws_iam_role_policy.deployer"]["policy"]
    assert 'Resource = "*"' not in policy
    assert "arn:aws:iam::123456789012:role/deploy-target" in policy


def test_module_chain_hardened():
    parsed = load_parsed("module_chain_hardened")
    listener = resources(parsed)["aws_lb_listener.https"]
    assert _unquote(listener["ssl_policy"]) == "ELBSecurityPolicy-TLS13-1-2-2021-06"


def test_cli_script_deploy_script():
    script = (FIXTURES / "cli_script" / "deploy.sh").read_text()
    assert "aws s3 cp build.zip s3://acme-logs-bucket/" in script
    assert "aws lambda update-function-code --function-name ingest" in script
