from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from infragraph_slicer import exposure, netcheck, store, values
from infragraph_slicer.exposure import ExposureResult, evaluate
from infragraph_slicer.store import NodeRecord
from infragraph_slicer.tf_extractor import sync_root

OWNED = {"000000000042"}


def _node() -> NodeRecord:
    return NodeRecord(
        "local.x", "local", "local", "x", "", "main.tf", 1, 1, {}
    )


def _resolve(expr: str) -> values.Resolution:
    return values.ValueResolver({}).resolve(_node(), expr)


def _consumer(tmp_path: Path, name: str, hcl: str) -> ExposureResult:
    root = tmp_path / name
    root.mkdir(parents=True, exist_ok=True)
    (root / "main.tf").write_text(hcl, encoding="utf-8")
    db = tmp_path / f"{name}.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        return evaluate(conn, owned_accounts=OWNED)
    finally:
        conn.close()


def _by_rule(result: ExposureResult, rule_id: str) -> list[Any]:
    return [finding for finding in result.findings if finding.rule_id == rule_id]


def _why(findings: list[Any]) -> str:
    return " ".join(
        hop.why for finding in findings for hop in finding.path
    )


def _ingress(cidr_line: str, attr: str = "cidr_ipv4") -> str:
    return f"""
resource "aws_vpc_security_group_ingress_rule" "r" {{
  security_group_id = "sg-0123456789abcdef0"
  {attr} = {cidr_line}
  from_port = 22
  to_port = 22
  ip_protocol = "tcp"
}}
"""


def _role_trust(principal_line: str) -> str:
    return f"""
resource "aws_iam_role" "r" {{
  name = "r"
  assume_role_policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Effect = "Allow"
      Principal = {{ AWS = {principal_line} }}
      Action = "sts:AssumeRole"
    }}]
  }})
}}
"""


def _role_policy(statement: str) -> str:
    return f"""
resource "aws_iam_role" "r" {{
  name = "r"
  assume_role_policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Effect = "Allow"
      Principal = {{ Service = "ec2.amazonaws.com" }}
      Action = "sts:AssumeRole"
    }}]
  }})
}}
resource "aws_iam_role_policy" "p" {{
  role = aws_iam_role.r.name
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{statement}]
  }})
}}
"""


def test_row01_conditional_unresolved_branch_possible_internet(
    tmp_path: Path,
) -> None:
    expr = '${var.c ? "10.0.0.0/8" : var.cidr}'
    assert _resolve(expr).unresolved
    result = _consumer(
        tmp_path,
        "row01",
        'variable "c" {}\nvariable "cidr" {}\n'
        + _ingress('var.c ? "10.0.0.0/8" : var.cidr'),
    )
    findings = _by_rule(result, "EXP007")
    assert findings and findings[0].confidence == "possible"


def test_row02_lookup_unknown_key_both_cidrs(tmp_path: Path) -> None:
    expr = (
        '${lookup({a = "10.0.0.0/8", b = "0.0.0.0/0"}, '
        'var.c ? "a" : "b")}'
    )
    assert set(_resolve(expr).values) == {"10.0.0.0/8", "0.0.0.0/0"}
    result = _consumer(
        tmp_path,
        "row02",
        'variable "c" {}\n'
        + _ingress(
            'lookup({a = "10.0.0.0/8", b = "0.0.0.0/0"}, '
            'var.c ? "a" : "b")'
        ),
    )
    findings = _by_rule(result, "EXP007")
    assert findings and findings[0].confidence == "possible"
    why = _why(findings)
    assert "0.0.0.0/0" in why and "10.0.0.0/8" in why


def test_row03_lookup_unknown_key_default_both_cidrs(tmp_path: Path) -> None:
    expr = (
        '${lookup({a = "10.0.0.0/8"}, var.c ? "a" : "z", "0.0.0.0/0")}'
    )
    assert set(_resolve(expr).values) == {"10.0.0.0/8", "0.0.0.0/0"}
    result = _consumer(
        tmp_path,
        "row03",
        'variable "c" {}\n'
        + _ingress(
            'lookup({a = "10.0.0.0/8"}, var.c ? "a" : "z", "0.0.0.0/0")'
        ),
    )
    findings = _by_rule(result, "EXP007")
    assert findings and findings[0].confidence == "possible"
    why = _why(findings)
    assert "0.0.0.0/0" in why and "10.0.0.0/8" in why


def test_row04_format_width_overflow_possible_public(tmp_path: Path) -> None:
    expr = '${format("arn:aws:iam::%0200000000d:root", 42)}'
    assert _resolve(expr).unresolved
    result = _consumer(
        tmp_path, "row04", _role_trust('format("arn:aws:iam::%0200000000d:root", 42)')
    )
    findings = _by_rule(result, "EXP006")
    assert findings and findings[0].confidence == "possible"


def test_row05_format_concrete_owned_account_no_finding(tmp_path: Path) -> None:
    expr = '${format("arn:aws:iam::%012d:root", 42)}'
    assert _resolve(expr).values == ("arn:aws:iam::000000000042:root",)
    result = _consumer(
        tmp_path, "row05", _role_trust('format("arn:aws:iam::%012d:root", 42)')
    )
    assert not _by_rule(result, "EXP002")
    assert not _by_rule(result, "EXP003")
    assert not _by_rule(result, "EXP006")


def test_row06_partial_cidr_template_unresolved_possible_internet(
    tmp_path: Path,
) -> None:
    assert _resolve("10.${var.x}/1").unresolved
    result = _consumer(
        tmp_path, "row06", 'variable "x" {}\n' + _ingress('"10.${var.x}/1"')
    )
    findings = _by_rule(result, "EXP007")
    assert findings and findings[0].confidence == "possible"


def test_row07_partial_iam_action_possible_broad_iam(tmp_path: Path) -> None:
    assert _resolve("iam:${var.x}").unresolved
    result = _consumer(
        tmp_path,
        "row07",
        'variable "x" {}\n'
        + _role_policy(
            '{ Effect = "Allow", Action = "iam:${var.x}", Resource = "*" }'
        ),
    )
    findings = _by_rule(result, "EXP004")
    assert findings and findings[0].confidence == "possible"


def test_row08_notaction_unresolved_possible_broad_grant(tmp_path: Path) -> None:
    assert _resolve("${var.actions}").unresolved
    result = _consumer(
        tmp_path,
        "row08",
        'variable "actions" {}\n'
        + _role_policy(
            '{ Effect = "Allow", NotAction = [var.actions], Resource = "*" }'
        ),
    )
    findings = _by_rule(result, "EXP004")
    assert findings and findings[0].confidence == "possible"


def test_row09_notaction_star_empty_match(tmp_path: Path) -> None:
    assert _resolve('${"*"}').values == ("*",)
    result = _consumer(
        tmp_path,
        "row09",
        _role_policy('{ Effect = "Allow", NotAction = "*", Resource = "*" }'),
    )
    assert not _by_rule(result, "EXP004")


def test_row10_notresource_star_empty_match(tmp_path: Path) -> None:
    assert _resolve('${"*"}').values == ("*",)
    result = _consumer(
        tmp_path,
        "row10",
        _role_policy('{ Effect = "Allow", Action = "*", NotResource = "*" }'),
    )
    assert not _by_rule(result, "EXP004")


def test_row11_template_alternatives_complete_candidates(tmp_path: Path) -> None:
    expr = '${var.c ? "0" : "10"}.0.0.0/${var.c ? "0" : "8"}'
    result_values = set(_resolve(expr).values)
    assert "0.0.0.0/0" in result_values
    result = _consumer(
        tmp_path,
        "row11",
        'variable "c" {}\n'
        + _ingress('"${var.c ? "0" : "10"}.0.0.0/${var.c ? "0" : "8"}"'),
    )
    findings = _by_rule(result, "EXP007")
    assert findings and findings[0].confidence == "possible"
    assert "0.0.0.0/0" in _why(findings)


def test_row12_choice_budget_overflow_possible_internet(tmp_path: Path) -> None:
    fragments = '.'.join(
        '${var.c ? "0" : "1"}' for _ in range(7)
    ) + '.0.0.0/8'
    assert _resolve(fragments).unresolved
    ingress = '"' + fragments + '"'
    result = _consumer(tmp_path, "row12", 'variable "c" {}\n' + _ingress(ingress))
    findings = _by_rule(result, "EXP007")
    assert findings and findings[0].confidence == "possible"


def test_row13_try_unresolved_possible_internet(tmp_path: Path) -> None:
    assert _resolve('${try(var.cidr, "10.0.0.0/8")}').unresolved
    result = _consumer(
        tmp_path,
        "row13",
        'variable "cidr" {}\n'
        + _ingress('try(var.cidr, "10.0.0.0/8")'),
    )
    findings = _by_rule(result, "EXP007")
    assert findings and findings[0].confidence == "possible"


def test_row14_compact_unresolved_possible_internet(tmp_path: Path) -> None:
    assert _resolve('${compact([var.cidr, "10.0.0.0/8"])}').unresolved
    result = _consumer(
        tmp_path,
        "row14",
        'variable "cidr" {}\n'
        + _ingress('compact([var.cidr, "10.0.0.0/8"])[0]'),
    )
    findings = _by_rule(result, "EXP007")
    assert findings and findings[0].confidence == "possible"


def test_row15_cidrsubnet_unresolved_possible_internet(tmp_path: Path) -> None:
    assert _resolve('${cidrsubnet(var.vpc_cidr, 4, 2)}').unresolved
    result = _consumer(
        tmp_path,
        "row15",
        'variable "vpc_cidr" {}\n'
        + _ingress("cidrsubnet(var.vpc_cidr, 4, 2)"),
    )
    findings = _by_rule(result, "EXP007")
    assert findings and findings[0].confidence == "possible"


def test_row16_cidrsubnet_concrete_private_no_finding(tmp_path: Path) -> None:
    assert _resolve('${cidrsubnet("10.0.0.0/8", 4, 2)}').values == (
        "10.32.0.0/12",
    )
    assert netcheck.classify_cidr("10.32.0.0/12") == "private"
    result = _consumer(
        tmp_path,
        "row16",
        _ingress('cidrsubnet("10.0.0.0/8", 4, 2)'),
    )
    assert not _by_rule(result, "EXP007")


def test_row17_cidrsubnet_ipv6_internet(tmp_path: Path) -> None:
    assert _resolve('${cidrsubnet("::/0", 1, 0)}').values == ("::/1",)
    assert _resolve('${cidrsubnet("::/120", 1, 0)}').values == ("::/121",)
    assert netcheck.classify_cidr("::/1") == "internet"
    result = _consumer(
        tmp_path,
        "row17",
        _ingress('cidrsubnet("::/0", 1, 0)', attr="cidr_ipv6"),
    )
    findings = _by_rule(result, "EXP007")
    assert findings and "::/1" in _why(findings)


def test_row18_typed_account_arn_possibly_foreign_not_public(
    tmp_path: Path,
) -> None:
    expr = (
        "arn:aws:iam::${data.aws_caller_identity.current.account_id}:"
        "role/App"
    )
    resolved = _resolve(expr)
    assert len(resolved.values) == 1
    assert isinstance(resolved.values[0], values.AccountArn)
    result = _consumer(
        tmp_path,
        "row18",
        'data "aws_caller_identity" "current" {}\n'
        + _role_trust(
            '"arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/App"'
        ),
    )
    exp003 = _by_rule(result, "EXP003")
    assert exp003 and exp003[0].confidence == "possible"
    assert not _by_rule(result, "EXP006")
    assert not _by_rule(result, "EXP002")


def test_row19_deny_notaction_unknown_retains_exposure(
    tmp_path: Path,
) -> None:
    assert _resolve("${var.excluded}").unresolved
    result = _consumer(
        tmp_path,
        "row19",
        'variable "excluded" {}\n'
        + _role_policy(
            '{ Effect = "Allow", Action = "*", Resource = "*" },'
            ' { Effect = "Deny", NotAction = [var.excluded], Resource = "*" }'
        ),
    )
    assert _by_rule(result, "EXP004")


def test_row20_notipaddress_unknown_retains_possible_exposure(
    tmp_path: Path,
) -> None:
    assert _resolve("${var.cidr}").unresolved
    hcl = """
variable "cidr" {}
resource "aws_s3_bucket" "b" {
  bucket = "b"
}
resource "aws_s3_bucket_policy" "p" {
  bucket = aws_s3_bucket.b.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = "*"
      Action = "s3:GetObject"
      Resource = "${aws_s3_bucket.b.arn}/*"
      Condition = { NotIpAddress = { "aws:SourceIp" = var.cidr } }
    }]
  })
}
"""
    result = _consumer(tmp_path, "row20", hcl)
    findings = _by_rule(result, "EXP002")
    assert findings and findings[0].confidence == "possible"


def test_possible_finding_renderers_and_gate(tmp_path: Path) -> None:
    result = _consumer(
        tmp_path, "render", 'variable "x" {}\n' + _ingress('"10.${var.x}/1"')
    )
    finding = _by_rule(result, "EXP007")[0]
    assert finding.confidence == "possible"
    assert finding.severity == "high"
    assert "(possible: var.x has no value (no default; no caller or input passes it))" in exposure.render_markdown(result)
    payload = json.loads(exposure.render_json(result))
    assert any(
        item["confidence"] == "possible"
        for finding_item in payload["findings"]
        for item in [finding_item]
    )
    sarif = json.loads(exposure.render_sarif(result))
    properties = sarif["runs"][0]["results"][0]["properties"]
    assert properties["confidence"] == "possible"
    assert exposure.has_finding_at_or_above(result, "high")


def test_try_resolved_first_arg_wins_unresolved_first_arg_never_falls_back() -> None:
    ok = _resolve('${try("10.0.0.0/8", "0.0.0.0/0")}')
    assert not ok.unresolved and set(ok.values) == {"10.0.0.0/8"}
    unknown = _resolve('${try(var.nope.cidr, "0.0.0.0/0")}')
    assert unknown.unresolved
