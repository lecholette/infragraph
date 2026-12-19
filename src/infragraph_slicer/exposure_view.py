"""Compact exposure views: identity rollup, one-line groups for possible and mitigated, jsonl.

Presentation only. Every finding is still in `--format json`; here a finding is either shown in full, listed under an
identity headline, counted in a one-line group (members listed with --expand), or all of those."""
from __future__ import annotations

import collections
from dataclasses import replace
from typing import Any

from infragraph_slicer.exposure import (
    ExposureResult, Finding, _finding_group_key, _merge_groups, _render_group, _render_member_line,
    _render_legends,
)
from infragraph_slicer.safe_text import safe_inline, safe_json_dumps

EXPAND_CHOICES = ("possible", "mitigated", "all")
_ESC_PREFIX = "can escalate privileges: "


def _entry_label(finding: Finding) -> str:
    why = finding.path[0].why if finding.path else finding.title
    head, sep, tail = why.partition(_ESC_PREFIX)
    return tail if sep else why


def _grant(finding: Finding) -> str:
    if not finding.path:
        return "no path"
    hop = finding.path[-1]
    return f"{hop.file}:{hop.line}"


def _gap_command(findings: list[Finding]) -> str:
    """The first read-only settle command any member carries (built by access.gap_cmds from fixed templates)."""
    for finding in findings:
        for gap in (finding.access or {}).get("gaps", ()):
            cmd = gap.get("settle_cmd")
            if cmd:
                return " ".join(str(a) for a in cmd)
    return ""


def _reason(finding: Finding) -> str:
    return finding.possible_reason or "value unresolved"


def _top_reason(findings: list[Finding]) -> str:
    counts = collections.Counter(_reason(f) for f in findings if f.confidence == "possible")
    return counts.most_common(1)[0][0] if counts else ""


def _counts(result: ExposureResult) -> list[str]:
    counts = collections.Counter((f.rule_id, f.confidence, f.status) for f in result.findings)
    lines = [f"{len(result.findings)} finding(s) in JSON; this view groups them. By rule, confidence, status:", ""]
    for (rule, conf, status), n in sorted(counts.items()):
        lines.append(f"- {safe_inline(rule)} {safe_inline(conf)} {safe_inline(status)}: {n}")
    lines.append("")
    return lines


def _rollup(findings: list[Finding], possible: list[Finding]) -> list[str]:
    first = findings[0]
    lines = [
        f"### {safe_inline(first.rule_id)} [{safe_inline(first.severity)}] `{safe_inline(first.anchor)}` — "
        f"{len(findings)} confirmed entr{'y' if len(findings) == 1 else 'ies'}"
        + (f", {len(possible)} possible folded in" if possible else ""),
        "",
    ]
    seen: set[tuple[str, str, int, str]] = set()
    for finding in findings:
        for hop in finding.path[1:]:
            key = (hop.node, hop.file, hop.line, hop.why)
            if key not in seen:
                seen.add(key)
                lines.append(f"- via: `{safe_inline(hop.node)}` {safe_inline(hop.file)}:{hop.line} — {safe_inline(hop.why)}")
    for finding in findings:
        lines.append(f"- entry: {safe_inline(_entry_label(finding))} (id {finding.finding_id()})")
    for finding in possible:
        lines.append(f"- possible entry: {safe_inline(_entry_label(finding))} (possible: {safe_inline(_reason(finding))}; id {finding.finding_id()})")
    cmd = _gap_command(possible)
    if cmd:
        lines.append(f"- to settle the possible entries: `{safe_inline(cmd, 400)}`")
    lines.append("")
    return lines


def _omitted_lines(result: ExposureResult) -> list[str]:
    if not result.omitted:
        return []
    parts = ", ".join(f"{safe_inline(k)} x{n}" for k, n in sorted(result.omitted.items()))
    note = f" ({result.omitted_possible} of them unresolved, not safe)" if result.omitted_possible else ""
    return [
        f"{sum(result.omitted.values())} finding(s) omitted by filters{note}: {parts}. "
        f"To see the rest: `{safe_inline(result.omitted_cmd, 600)}`",
        "",
    ]


def _gap_lines(result: ExposureResult) -> list[str]:
    """Each distinct unresolved question once (same ids as the JSON gaps table) with its read-only settle commands."""
    _rules, gaps, findings = result.interned()
    if not gaps:
        return []
    uses = collections.Counter(g for f in findings for g in (f.get("access") or {}).get("gaps", ()))
    lines = ["## Gaps", ""]
    for gid, gap in gaps.items():
        line = (f"- {gid}: {safe_inline(gap.get('question', ''))} `{safe_inline(gap.get('resource', ''))}` "
                f"{safe_inline(gap.get('file', ''))}:{gap.get('line', 0)} — {safe_inline(gap.get('why_unresolved', ''), 240)}"
                f" (x{uses.get(gid, 0)} finding(s))")
        for cmd in gap.get("settle_cmds") or ():
            line += f"\n  - settle: `{safe_inline(' '.join(str(a) for a in cmd), 400)}`"
        lines.append(line)
    lines.append("")
    return lines


def _group_lines(findings: list[Finding], expand: bool, mitigated: bool) -> list[str]:
    groups: dict[tuple[str, str, str, str], list[Finding]] = {}
    for finding in findings:
        groups.setdefault((finding.rule_id, finding.severity, _grant(finding), finding.module_src), []).append(finding)
    lines: list[str] = []
    for (rule, sev, grant, src), members in groups.items():
        parts = [f"- {safe_inline(rule)} [{safe_inline(sev)}] x{len(members)} at {safe_inline(grant)}"]
        if src:
            parts.append(f"module {safe_inline(src)}")
        if mitigated:
            mit = members[0].mitigation
            parts.append(f"mitigated: {safe_inline(mit.why if mit else 'proof not recorded')}")
        else:
            parts.append(f"possible: {safe_inline(_top_reason(members))}")
        cmd = _gap_command(members)
        if cmd:
            parts.append(f"settle with `{safe_inline(cmd, 400)}`")
        lines.append(" | ".join(parts))
        if expand:
            lines.extend(f"  {_render_member_line(m)} (id {m.finding_id()})" for m in members)
    return lines


def _scope_filter(result: ExposureResult, scope: str | None) -> tuple[ExposureResult, int]:
    """--prod hides findings tagged nonprod; --nonprod shows only nonprod. Unknown is never nonprod, so --prod keeps it."""
    if scope not in ("prod", "nonprod"):
        return result, 0
    keep = (lambda f: f.scope != "nonprod") if scope == "prod" else (lambda f: f.scope == "nonprod")
    kept = [f for f in result.findings if keep(f)]
    return replace(result, findings=kept), len(result.findings) - len(kept)


def render_compact(result: ExposureResult, expand: str | None = None, scope: str | None = None) -> str:
    result, hidden = _scope_filter(result, scope)
    show_possible = expand in ("possible", "all")
    show_mitigated = expand in ("mitigated", "all")
    lines = ["# Exposure", ""]
    if not result.findings:
        lines.extend(["No findings shown." if result.omitted else "No findings.", ""])
    else:
        lines.extend(_counts(result))
    lines.extend(_omitted_lines(result))
    if hidden:
        what = "tagged nonprod" if scope == "prod" else "not tagged nonprod (prod or unknown)"
        lines.extend([f"{hidden} finding(s) {what} hidden by --{scope}; --format json keeps all", ""])
    active = result.active_findings()
    confirmed = [f for f in active if f.confidence == "confirmed"]
    possible = [f for f in active if f.confidence != "confirmed"]
    roll: dict[str, list[Finding]] = {}
    for f in confirmed:
        if f.rule_id == "ACC001":
            roll.setdefault(f.anchor, []).append(f)
    folded = {id(f) for f in possible if f.rule_id == "ACC001" and f.anchor in roll}
    plain = [f for f in confirmed if not (f.rule_id == "ACC001")]
    if confirmed:
        lines.extend(["## Confirmed", ""])
        lines.extend(_render_legends(confirmed))
        lines.append("")
        for anchor, members in roll.items():
            lines.extend(_rollup(members, [f for f in possible if f.rule_id == "ACC001" and f.anchor == anchor]))
        groups: dict[tuple[Any, ...], list[Finding]] = {}
        for f in plain:
            groups.setdefault(_finding_group_key(f), []).append(f)
        for causes, members in _merge_groups(groups):
            lines.extend(_render_group(causes, members))
    rest = [f for f in possible if id(f) not in folded]
    if rest:
        lines.extend(["## Possible", ""])
        lines.extend(_group_lines(rest, show_possible, False))
        lines.append("")
    mitigated = result.mitigated_findings()
    if mitigated:
        lines.extend(["## Mitigated", ""])
        lines.extend(_group_lines(mitigated, show_mitigated, True))
        lines.append("")
    lines.extend(_gap_lines(result))
    if result.unknown_values:
        lines.extend(["## Coverage", ""])
        for unknown in result.unknown_values:
            lines.append(f"- unknown: `{safe_inline(unknown['node'])}` {safe_inline(unknown['file'])}:{unknown['line']} — "
                         f"{safe_inline(unknown['why'])}")
        lines.append("")
    if result.policy_diagnostics:
        lines.extend(["## Policy diagnostics", ""])
        for diag in result.policy_diagnostics:
            lines.append(f"- {safe_inline(diag.code)} {safe_inline(diag.file)}:{diag.line} — {safe_inline(diag.message)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


_SEV_ORDER = {"high": 0, "medium": 1, "low": 2}
_CONF_ORDER = {"confirmed": 0, "possible": 1}


def render_jsonl(result: ExposureResult) -> str:
    """Answer first, one compact JSON object per line: summary (counts by rule x confidence x status), rules, gaps,
    then findings by severity then confidence (interned: gap ids resolve to the gap lines above), coverage, diagnostics."""
    from infragraph_slicer.exposure import SCHEMA_VERSION

    def dump(obj: dict[str, Any]) -> str:
        return safe_json_dumps(obj, sort_keys=True, separators=(",", ":"))

    rules, gaps, findings = result.interned()
    tally = collections.Counter((f["rule_id"], f["confidence"], f["status"]) for f in findings)
    counts = [{"rule_id": r, "confidence": c, "status": s, "count": n} for (r, c, s), n in sorted(tally.items())]
    out = [dump({"record": "summary", "schema_version": SCHEMA_VERSION, "total": len(findings), "counts": counts,
                 "omitted": dict(result.omitted), "omitted_possible": result.omitted_possible,
                 "omitted_cmd": result.omitted_cmd})]
    out.extend(dump({"record": "rule", "rule_id": r, **meta}) for r, meta in rules.items())
    out.extend(dump({"record": "gap", "id": gid, **gap}) for gid, gap in gaps.items())
    ordered = sorted(findings, key=lambda f: (_SEV_ORDER.get(f["severity"], 9), _CONF_ORDER.get(f["confidence"], 9)))
    out.extend(dump({"record": "finding", **f}) for f in ordered)
    out.extend(dump({"record": "unknown_value", **u}) for u in result.unknown_values)
    out.extend(
        dump({"record": "policy_diagnostic", "code": d.code, "file": d.file, "line": d.line, "message": d.message})
        for d in result.policy_diagnostics
    )
    return "\n".join(out) + "\n"
