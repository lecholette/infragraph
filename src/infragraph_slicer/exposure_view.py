"""Compact exposure views: identity rollup, one-line groups for possible and mitigated, jsonl.

Presentation only. Every finding is still in `--format json`; here a finding is either shown in full, listed under an
identity headline, counted in a one-line group (members listed with --expand), or all of those."""
from __future__ import annotations

import collections
from dataclasses import dataclass, replace
from typing import Any

from infragraph_slicer.exposure import (
    ExposureResult, Finding, _account_note, _finding_group_key, _merge_groups, _render_group,
    _render_member_line, _render_legends,
)
from infragraph_slicer import settle as settle_mod
from infragraph_slicer import unresolved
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


def _reason(finding: Finding) -> str:
    return finding.possible_reason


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


def _entry_line(finding: Finding, possible: bool = False) -> str:
    note = _account_note(finding)
    suffix = f" {note}" if note else ""
    if possible:
        return (
            f"- possible entry: {safe_inline(_entry_label(finding))} "
            f"(possible: {safe_inline(_reason(finding))}; id {finding.finding_id()}){suffix}"
        )
    return f"- entry: {safe_inline(_entry_label(finding))} (id {finding.finding_id()}){suffix}"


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
    lines.extend(_entry_line(finding) for finding in findings)
    lines.extend(_entry_line(finding, True) for finding in possible)
    if possible:
        lines.append(f"- to settle the possible entries — {settle_mod.group_line(possible)}")
    lines.append("")
    return lines


def _live_lines(result: ExposureResult) -> list[str]:
    if not result.live_meta:
        return []
    possible = [f for f in result.active_findings() if f.confidence == "possible"]
    fails = sum(1 for f in possible if f.live and f.live.get("verdict") == "fails")
    holds = sum(1 for f in possible if f.live and f.live.get("verdict") == "holds")
    still = len(possible) - fails - holds
    meta = result.live_meta
    line = (
        f"{len(possible)} possible: {fails} fail live, {holds} hold live, {still} still open "
        f"(live snapshot {safe_inline(meta.get('account', ''))} fetched {safe_inline(meta.get('fetched_at', 'time unknown'))})"
    )
    return [line, ""]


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
        accounts = sorted({_account_note(m) for m in members if m.account})
        if accounts:
            parts.append(", ".join(accounts))
        settle_line = settle_mod.group_line(members)
        if settle_line:
            parts.append(settle_line)
        lines.append(" | ".join(parts))
        if expand:
            lines.extend(f"  {_render_member_line(m)} (id {m.finding_id()})" for m in members)
    return lines


def _accounts_lines(result: ExposureResult) -> list[str]:
    if not result.accounts:
        return []
    lines = ["## Accounts", "", "| account | stacks | evidence |", "|---|---|---|"]
    for row in result.accounts:
        account = safe_inline(str(row.get("account", "")))
        aliases = [safe_inline(str(alias)) for alias in row.get("aliases") or []]
        if aliases:
            account += " (" + ", ".join(aliases) + ")"
        evidence = safe_inline(str(row.get("evidence", "")))
        lines.append(f"| {account} | {row.get('stacks', 0)} | {evidence} |")
    lines.append("")
    return lines


def _scope_filter(result: ExposureResult, scope: str | None) -> tuple[ExposureResult, int]:
    """--prod hides findings tagged nonprod; --nonprod shows only nonprod. Unknown is never nonprod, so --prod keeps it."""
    if scope not in ("prod", "nonprod"):
        return result, 0
    keep = (lambda f: f.scope != "nonprod") if scope == "prod" else (lambda f: f.scope == "nonprod")
    kept = [f for f in result.findings if keep(f)]
    return replace(result, findings=kept), len(result.findings) - len(kept)


@dataclass(frozen=True)
class QuestionRow:
    qid: str
    kind: str
    blocks: int
    examples: tuple[str, ...]
    how_to_answer: str
    state: str


_LIVE_ANSWERED = frozenset({"fails", "holds"})
_DRIFT_QUESTIONS = frozenset({unresolved.TRUST, unresolved.ATTACHMENTS, unresolved.POLICY_DOCUMENT})


def _question_state(kind: str, account: str, findings: list[Finding]) -> str:
    if findings and all(f.live and f.live.get("verdict") in _LIVE_ANSWERED for f in findings):
        return "answered live"
    if kind == unresolved.CODE:
        return "unanswerable live (infragraph evaluation limit)"
    if kind in _DRIFT_QUESTIONS and account != "unknown":
        return "answer with drift"
    return "open"


def question_rows(result: ExposureResult) -> list[QuestionRow]:
    """One row per (kind, account, subject) question asked by active possible findings; blocks = findings asking it."""
    groups: dict[tuple[str, str, str], list[tuple[Finding, list[settle_mod.Step]]]] = {}
    for finding in result.active_findings():
        if finding.confidence == "confirmed":
            continue
        steps = list(finding.settle)
        account = result.question_accounts.get(finding.anchor, "unknown")
        for kind in settle_mod.questions_for_reason(finding.possible_reason or ""):
            step = next((s for s in steps if s.question == kind), None)
            # a step that names no specific subject ("... of the identity") would merge unrelated identities into one
            # question; key those by the finding's anchor instead
            named = step.on if step is not None and step.on and not step.on.endswith("the identity") else ""
            subject = named or finding.anchor
            groups.setdefault((kind, account, subject), []).append((finding, steps))
    rows: list[QuestionRow] = []
    for (kind, account, subject), entries in groups.items():
        findings = [finding for finding, _steps in entries]
        candidates = sorted(
            (s.kind == settle_mod.NONE, s.render())
            for _finding, steps in entries for s in steps if s.question == kind
        )
        how = candidates[0][1] if candidates else ""
        rows.append(QuestionRow(
            qid=f"{kind}:{account}:{subject}",
            kind=kind,
            blocks=len(findings),
            examples=tuple(sorted(f.finding_id() for f in findings)[:3]),
            how_to_answer=how,
            state=_question_state(kind, account, findings),
        ))
    rows.sort(key=lambda row: (-row.blocks, row.qid))
    return rows


def _cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def render_questions(result: ExposureResult, scope: str | None = None) -> str:
    result, _hidden = _scope_filter(result, scope)
    rows = question_rows(result)
    lines = ["# Questions", ""]
    if not rows:
        lines.extend(["No questions.", ""])
    else:
        lines.append("| qid | kind | blocks | examples | how to answer | state |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for row in rows:
            cells = [
                _cell(safe_inline(row.qid)),
                _cell(safe_inline(row.kind)),
                str(row.blocks),
                _cell(", ".join(row.examples)),
                _cell(safe_inline(row.how_to_answer, 400)),
                _cell(safe_inline(row.state)),
            ]
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _question_summary_lines(result: ExposureResult) -> list[str]:
    possible = [f for f in result.active_findings() if f.confidence != "confirmed"]
    if not possible:
        return []
    rows = question_rows(result)
    top = f"{safe_inline(rows[0].kind)} {rows[0].blocks}" if rows else "none 0"
    return [f"{len(possible)} possible findings ask {len(rows)} distinct questions; top: {top}", ""]


def render_compact(result: ExposureResult, expand: str | None = None, scope: str | None = None) -> str:
    result, hidden = _scope_filter(result, scope)
    show_possible = expand in ("possible", "all")
    show_mitigated = expand in ("mitigated", "all")
    lines = ["# Exposure", ""]
    if not result.findings:
        lines.extend(["No findings shown." if result.omitted else "No findings.", ""])
    else:
        lines.extend(_counts(result))
    lines.extend(_question_summary_lines(result))
    lines.extend(_live_lines(result))
    lines.extend(_omitted_lines(result))
    if hidden:
        what = "tagged nonprod" if scope == "prod" else "not tagged nonprod (prod or unknown)"
        lines.extend([f"{hidden} finding(s) {what} hidden by --{scope}; --format json keeps all", ""])
    lines.extend(_accounts_lines(result))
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
