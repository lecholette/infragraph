from __future__ import annotations

import re

from infragraph_slicer.exposure import (
    ExposureResult,
    Finding,
    Hop,
    render_markdown,
)

PREFIX = [
    Hop(node="aws_s3_bucket_policy.data", file="main.tf", line=1, why="policy"),
    Hop(node="aws_s3_bucket.data", file="main.tf", line=2, why="public acl"),
]


def _sample() -> list[Finding]:
    sink = Hop(node="aws_s3_bucket.data", file="main.tf", line=2, why="public acl")
    return [
        Finding(
            rule_id="EXP002",
            severity="high",
            title="Public bucket",
            anchor="aws_s3_bucket.data",
            path=PREFIX + [sink],
            remediation="Block public access.",
        ),
        Finding(
            rule_id="EXP002",
            severity="high",
            title="Public bucket",
            anchor="aws_s3_bucket.data",
            path=PREFIX + [sink],
            remediation="Block public access.",
        ),
        Finding(
            rule_id="EXP002",
            severity="high",
            title="Public bucket",
            anchor="aws_s3_bucket.data",
            path=PREFIX + [sink],
            remediation="Block public access.",
        ),
        Finding(
            rule_id="EXP002",
            severity="high",
            title="Public bucket",
            anchor="aws_iam_role.other",
            path=PREFIX + [sink],
            remediation="Block public access.",
        ),
    ]


def _parse(markdown: str) -> list[tuple[str, str, str, str, list[tuple[str, str, int, str]]]]:
    findings: list[tuple[str, str, str, str, list[tuple[str, str, int, str]]]] = []
    header = re.compile(
        r"^### (\S+) \[(\S+)\] x\d+"
        r"(?: \((\d+) causes\))?"
        r"( \(possible: .+\))?$"
    )
    hop = re.compile(r"^`([^`]+)` (\S+):(\d+) — (.*?)(?: \(anchor: `([^`]+)`\))?$")
    current: tuple[str, str, str] | None = None
    causes: list[tuple[str, str, int, str]] = []
    prefix: list[tuple[str, str, int, str]] = []
    members: list[tuple[str, tuple[str, str, int, str]]] = []

    def flush() -> None:
        if current is None:
            return
        if causes:
            for cause in causes:
                for anchor, sink in members:
                    findings.append((*current, anchor, [cause] + prefix + [sink]))
        else:
            for anchor, sink in members:
                findings.append((*current, anchor, prefix + [sink]))

    for line in markdown.splitlines():
        match = header.match(line)
        if match:
            flush()
            confidence = "possible" if match.group(4) else "confirmed"
            current = (match.group(1), match.group(2), confidence)
            causes = []
            prefix = []
            members = []
            continue
        if current is None:
            continue
        if line == "- via any of:":
            continue
        if line.startswith("  - `"):
            m = hop.match(line[4:])
            assert m is not None, line
            causes.append((m.group(1), m.group(2), int(m.group(3)), m.group(4)))
            continue
        if line.startswith("- via: "):
            m = hop.match(line[len("- via: "):])
            assert m is not None, line
            prefix.append((m.group(1), m.group(2), int(m.group(3)), m.group(4)))
            continue
        if line.startswith("- `"):
            m = hop.match(line[2:])
            assert m is not None, line
            anchor = m.group(5) or m.group(1)
            sink = (m.group(1), m.group(2), int(m.group(3)), m.group(4))
            members.append((anchor, sink))
    flush()
    return findings


def _expected_for(
    findings: list[Finding],
) -> list[tuple[str, str, str, str, list[tuple[str, str, int, str]]]]:
    return [
        (
            f.rule_id,
            f.severity,
            f.confidence,
            f.anchor,
            [(h.node, h.file, h.line, h.why) for h in f.path],
        )
        for f in findings
    ]


def _expected() -> list[tuple[str, str, str, str, list[tuple[str, str, int, str]]]]:
    return _expected_for(_sample())


def _ingress_fixture() -> list[Finding]:
    causes = [
        Hop(
            node="aws_vpc_security_group_ingress_rule.http",
            file="main.tf",
            line=10,
            why="security group ingress allows 0.0.0.0/0",
        ),
        Hop(
            node="aws_vpc_security_group_ingress_rule.https",
            file="main.tf",
            line=14,
            why="security group ingress allows 0.0.0.0/0",
        ),
    ]
    shared = Hop(
        node="aws_security_group.web",
        file="main.tf",
        line=1,
        why="security group web allows ingress",
    )
    sinks = [
        Hop(
            node=f"aws_instance.app[{index}]",
            file="main.tf",
            line=20 + index,
            why="aws_instance attaches security group sg-web",
        )
        for index in range(3)
    ]
    return [
        Finding(
            rule_id="EXP001",
            severity="high",
            title="Public ingress",
            anchor=sink.node,
            path=[cause, shared, sink],
            remediation="Restrict CIDR.",
        )
        for cause in causes
        for sink in sinks
    ]


def test_merged_causes_share_one_group_and_round_trip() -> None:
    findings = _ingress_fixture()
    markdown = render_markdown(ExposureResult(findings=findings))
    assert markdown.count("### EXP001 [high]") == 1
    assert "### EXP001 [high] x3 (2 causes)" in markdown
    assert markdown.count("- via any of:") == 1
    assert markdown.count("- via: ") == 1
    assert "`aws_vpc_security_group_ingress_rule.http`" in markdown
    assert "`aws_vpc_security_group_ingress_rule.https`" in markdown
    member_lines = [
        line for line in markdown.splitlines() if line.startswith("- `")
    ]
    assert len(member_lines) == 3
    assert _parse(markdown) == _expected_for(findings)


def test_markdown_round_trips_to_findings() -> None:
    markdown = render_markdown(ExposureResult(findings=_sample()))
    assert _parse(markdown) == _expected()


def test_shared_prefix_rendered_once() -> None:
    markdown = render_markdown(ExposureResult(findings=_sample()))
    assert markdown.count("- via: ") == len(PREFIX)
    for hop in PREFIX:
        assert markdown.count(f"- via: `{hop.node}`") == 1


def test_possible_group_marked_and_rules_legend_deduped() -> None:
    finding = Finding(
        rule_id="EXP007",
        severity="high",
        title="Public ingress",
        anchor="aws_security_group.db",
        path=[Hop(node="aws_security_group.db", file="main.tf", line=3, why="ingress")],
        remediation="Restrict CIDR.",
        confidence="possible",
        possible_reason="var.cidr has no value (no default; no caller or input passes it)",
    )
    markdown = render_markdown(ExposureResult(findings=[finding]))
    assert "### EXP007 [high] x1 (possible: var.cidr has no value (no default; no caller or input passes it))" in markdown
    assert markdown.count("## Rules") == 1
    assert markdown.count("- EXP007 [high] Public ingress — Restrict CIDR.") == 1
