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
        r"^### (\S+) \[(\S+)\] x\d+( \(possible: value unresolved\))?$"
    )
    hop = re.compile(r"^`([^`]+)` (\S+):(\d+) — (.*?)(?: \(anchor: `([^`]+)`\))?$")
    current: tuple[str, str, str] | None = None
    prefix: list[tuple[str, str, int, str]] = []
    for line in markdown.splitlines():
        match = header.match(line)
        if match:
            confidence = "possible" if match.group(3) else "confirmed"
            current = (match.group(1), match.group(2), confidence)
            prefix = []
            continue
        if current is None:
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
            path = prefix + [(m.group(1), m.group(2), int(m.group(3)), m.group(4))]
            findings.append((*current, anchor, path))
    return findings


def _expected() -> list[tuple[str, str, str, str, list[tuple[str, str, int, str]]]]:
    return [
        (
            f.rule_id,
            f.severity,
            f.confidence,
            f.anchor,
            [(h.node, h.file, h.line, h.why) for h in f.path],
        )
        for f in _sample()
    ]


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
    )
    markdown = render_markdown(ExposureResult(findings=[finding]))
    assert "### EXP007 [high] x1 (possible: value unresolved)" in markdown
    assert markdown.count("## Rules") == 1
    assert markdown.count("- EXP007 [high] Public ingress — Restrict CIDR.") == 1
