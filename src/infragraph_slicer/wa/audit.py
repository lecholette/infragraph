"""`wa audit`: run every selected overlay check against one loaded graph and roll the verdicts up.

Each check carries `infragraph.query = {command, args, display, rows, unset}`. `rows` says what a result row means:

* evidence   - a row is positive evidence (the control exists); one confirmed row passes the check
* violations - a row is a violator; every other instance of the type is a compliant candidate
* compliant  - a row is a compliant instance; every other instance of the type violates
* inventory  - rows are listed for a human to judge (never PASS or FAIL)

`absent: "fail"` (evidence queries only) says that no matching resource, while the check's other types exist in fully
mapped stacks, is itself a violation. Without it an absent control is UNKNOWN: most optional controls are not required.

`unset` (violations only) is what an omitted attribute means (the overlay's default_behavior, made machine readable).

Contracts: UNRESOLVED / possible / unmapped / account-level scope is UNKNOWN, never PASS; a confirmed violating row
is never dropped; this module decides nothing about secrets (stored values were scrubbed at sync).
"""

from __future__ import annotations

import fnmatch
import sqlite3
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Any, Callable

from .. import coverage as coverage_mod
from .. import exposure as exposure_mod
from .. import mapper, store
from .. import query as query_mod
from ..safe_text import safe_inline, safe_json_dumps
from .context import Selector, load_overlay, provenance, select
from .lens import BP, LensResult, WAError, fill_risks

PASS, FAIL, PARTIAL, UNKNOWN = "PASS", "FAIL", "PARTIAL", "UNKNOWN"
NA, PROCESS = "NOT_APPLICABLE", "PROCESS"
EVIDENCE_CAP = 8
HIDDEN_CAUSES = ("unmapped_remote_module", "parse_error", "outside_boundary", "budget_cut")
RISK_NAMES = {"HIGH_RISK": "HRI", "MEDIUM_RISK": "MRI", "NO_RISK": "NO_RISK"}
# companion types that act account-wide, so a violating resource can be covered without referencing them
_ACCOUNT_WIDE = ("_by_default", "account_", "_default_", "_account")
_FLAGS = {"--kind": "kind", "--type": "type", "--module": "module", "--name": "name", "--stack": "stack",
          "--refs-to": "refs_to", "--refs-from": "refs_from", "--depth": "depth"}


def spec_from_args(args: list[str]) -> query_mod.QuerySpec:
    kw: dict[str, Any] = {}
    where: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if i + 1 >= len(args) or not (a == "--where" or a in _FLAGS):
            raise WAError(f"unsupported query argument {a!r}")
        if a == "--where":
            where.append(args[i + 1])
        else:
            kw[_FLAGS[a]] = int(args[i + 1]) if a == "--depth" else args[i + 1]
        i += 2
    return query_mod.QuerySpec(where=tuple(where), **kw)


# ---------------------------------------------------------------- risk rules


def _tokens(text: str) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch.isspace():
            i += 1
        elif text.startswith("&&", i) or text.startswith("||", i):
            out.append(text[i:i + 2])
            i += 2
        elif ch in "()!":
            out.append(ch)
            i += 1
        else:
            j = i
            while j < len(text) and (text[j].isalnum() or text[j] == "_"):
                j += 1
            if j == i:
                raise WAError(f"bad risk rule {text[:60]!r}")
            out.append(text[i:j])
            i = j
    return out


def parse_condition(text: str) -> Callable[[dict[str, bool]], bool]:
    """Compile a lens risk-rule expression (ids, !, &&, ||, parentheses, `default`) without eval."""
    toks = _tokens(text)
    pos = [0]

    def peek() -> str | None:
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take() -> str:
        t = toks[pos[0]]
        pos[0] += 1
        return t

    def atom() -> Callable[[dict[str, bool]], bool]:
        t = peek()
        if t is None:
            raise WAError(f"bad risk rule {text[:60]!r}")
        take()
        if t == "!":
            inner = atom()
            return lambda env: not inner(env)
        if t == "(":
            inner = orexpr()
            if peek() != ")":
                raise WAError(f"bad risk rule {text[:60]!r}")
            take()
            return inner
        if t in ("&&", "||", ")"):
            raise WAError(f"bad risk rule {text[:60]!r}")
        if t == "default":
            return lambda env: True
        name = t.replace("_", "-")
        return lambda env: env.get(name, False)

    def andexpr() -> Callable[[dict[str, bool]], bool]:
        left = atom()
        while peek() == "&&":
            take()
            right = atom()
            left = (lambda a, b: lambda env: a(env) and b(env))(left, right)
        return left

    def orexpr() -> Callable[[dict[str, bool]], bool]:
        left = andexpr()
        while peek() == "||":
            take()
            right = andexpr()
            left = (lambda a, b: lambda env: a(env) or b(env))(left, right)
        return left

    fn = orexpr()
    if peek() is not None:
        raise WAError(f"bad risk rule {text[:60]!r}")
    return fn


def evaluate_risk(rules: list[dict[str, str]], env: dict[str, bool]) -> str:
    for r in rules:
        if parse_condition(r.get("condition", ""))(env):
            return RISK_NAMES.get(r.get("risk", ""), r.get("risk", "") or "UNDETERMINED")
    return "UNDETERMINED"


def question_risk(rules: list[dict[str, str]], verdicts: dict[str, str]) -> dict[str, Any]:
    """PASS and NOT_APPLICABLE count as selected; everything else (FAIL, UNKNOWN, PARTIAL, process, not run) does not."""
    ok = (PASS, NA)
    base = {b: v in ok for b, v in verdicts.items()}
    risk = evaluate_risk(rules, base)
    unresolved = sorted(b for b, v in verdicts.items() if v not in ok and v != FAIL)
    best = evaluate_risk(rules, {b: v != FAIL for b, v in verdicts.items()})
    pivotal = [b for b in unresolved if evaluate_risk(rules, {**base, b: True}) != risk]
    out: dict[str, Any] = {"risk": risk, "best_case": best, "unresolved_bps": unresolved}
    if best != risk:
        out["unknowns_that_could_change_it"] = pivotal or unresolved
    return out


# ---------------------------------------------------------------- shared run context


@dataclass
class Ctx:
    conn: sqlite3.Connection
    graph: Any
    accounts: list[str]
    counts: dict[str, int]
    hidden: bool
    cache: dict[Any, Any] = field(default_factory=dict)
    _incoming: dict[str, list[str]] | None = None
    _exposure: Any = None

    def run(self, spec: query_mod.QuerySpec) -> list[query_mod.Row]:
        if spec not in self.cache:
            self.cache[spec] = query_mod.query(self.conn, spec, self.graph)
        return self.cache[spec]

    def present(self, types: list[str]) -> bool:
        return any(n > 0 and any(fnmatch.fnmatchcase(t, pat) for pat in types) for t, n in self.counts.items())

    def incoming(self) -> dict[str, list[str]]:
        if self._incoming is None:
            inc: dict[str, list[str]] = {}
            for e in store.load_edges(self.conn):
                inc.setdefault(str(e["dst"]), []).append(str(e["src"]))
            self._incoming = inc
        return self._incoming

    def exposure(self) -> Any:
        if self._exposure is None:
            self._exposure = exposure_mod.evaluate(self.conn, None, None, self.accounts or None)
        return self._exposure


def _hidden_gaps(payload: dict[str, Any]) -> tuple[bool, list[str], int]:
    causes = {c["cause"]: c for c in payload.get("diagnostics_by_cause", [])}
    details: list[str] = []
    total = 0
    for name in HIDDEN_CAUSES:
        c = causes.get(name)
        if c:
            total += int(c["diagnostics"])
            if name == "unmapped_remote_module":
                details = [str(t["detail"]) for t in c.get("top", [])]
    incomplete = list(payload.get("snapshot", {}).get("incomplete", []))
    return bool(total or incomplete), details, total


def coverage_ceiling(payload: dict[str, Any]) -> dict[str, Any]:
    hidden, details, total = _hidden_gaps(payload)
    unmapped = next((c for c in payload.get("diagnostics_by_cause", []) if c["cause"] == "unmapped_remote_module"), None)
    accounts = sorted({str(s["account"]["value"]) for s in payload.get("stacks", [])
                       if isinstance(s.get("account"), dict) and s["account"].get("value")})
    return {
        "stacks": payload["snapshot"]["stacks"],
        "unmapped_modules": len(unmapped["top"]) if unmapped else 0,
        "unmapped_diagnostics": int(unmapped["diagnostics"]) if unmapped else 0,
        "unmapped_sources": details,
        "hidden_diagnostics": total,
        "incomplete": list(payload["snapshot"].get("incomplete", [])),
        "unresolved_pct": payload["overall"]["attributes"]["unresolved_pct"],
        "resources": payload["overall"]["resources"],
        "hides_internals": hidden,
        "accounts": accounts,
    }


# ---------------------------------------------------------------- per check


def _row(r: query_mod.Row | None, value: str, confidence: str, address: str = "", note: str = "",
         file: str = "", line: int = 0, stack: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {
        "address": address or (r.address if r else ""),
        "stack": stack or (r.stack if r else ""),
        "file": file or (r.file if r else ""),
        "line": line or (r.line if r else 0),
        "value": value,
        "confidence": confidence,
    }
    if note:
        out["note"] = note
    return out


def _values(ctx: Ctx, address: str, attrs: list[str]) -> tuple[str, list[str], bool]:
    """(text, unset attrs, any unresolved) for the where-attributes of one entity."""
    parts: list[str] = []
    unset: list[str] = []
    unresolved = False
    for a in attrs:
        try:
            states = query_mod.attribute_states(ctx.graph, address, a)
        except query_mod.QueryError:
            states = [("unset", "")]
        vals = list(dict.fromkeys(v for k, v in states if k == "value"))
        bad = [v for k, v in states if k == "unresolved"]
        if bad:
            unresolved = True
            parts.append(f"{a}=UNRESOLVED ({bad[0]})")
        elif vals:
            parts.append(f"{a}={'|'.join(vals)}")
        else:
            unset.append(a)
            parts.append(f"{a}=unset")
    return "; ".join(parts) or "present", unset, unresolved


def _companions(ctx: Ctx, check: dict[str, Any], own_type: str, row: query_mod.Row) -> list[str]:
    types = {t for t in check.get("resource_types", []) + check.get("companion_resources", [])}
    types.discard(own_type)
    found: list[str] = []
    for src in ctx.incoming().get(row.base, []):
        node = ctx.graph.by_id.get(src)
        if node is not None and node.type in types and node.type != row.type:
            found.append(src)
    return sorted(set(found))


def _account_wide(ctx: Ctx, check: dict[str, Any], own_type: str) -> list[str]:
    out = []
    for t in check.get("resource_types", []) + check.get("companion_resources", []):
        if t != own_type and ctx.counts.get(t, 0) and any(m in t for m in _ACCOUNT_WIDE):
            out.append(t)
    return sorted(set(out))


@dataclass
class Result:
    verdict: str
    reason: str
    viol: list[dict[str, Any]] = field(default_factory=list)
    unk: list[dict[str, Any]] = field(default_factory=list)
    comp: list[dict[str, Any]] = field(default_factory=list)
    candidates: int = 0


def _absent(ctx: Ctx, check: dict[str, Any], pol: str, types: list[str], absent: str = "") -> Result:
    scope = check.get("scope", "resource")
    if scope != "resource":
        return Result(UNKNOWN, f"scope {scope}: nothing in this IaC; the control may live in another stack, repo or account")
    if ctx.present(types):
        if pol == "evidence":
            if ctx.hidden:
                return Result(UNKNOWN, "no matching resource, but unmapped modules could hold it")
            if absent == "fail":
                return Result(FAIL, "no matching resource among mapped stacks while the check's resource types exist (omission)")
            return Result(UNKNOWN, "no matching resource; the control is optional or may live elsewhere, so absence is not a failure")
        return Result(UNKNOWN, "no resource of the queried type; the check's other types exist")
    if ctx.hidden:
        return Result(UNKNOWN, "no resource of the check's types, but unmapped modules could hold them")
    return Result(NA, "no resource of the check's types in the graph")


def _eval_query(ctx: Ctx, check: dict[str, Any], q: dict[str, Any]) -> Result:
    spec = spec_from_args(q["args"])
    pol = q.get("rows", "inventory")
    unset_policy = q.get("unset", "unknown")
    types = list(dict.fromkeys(check.get("resource_types", []) + ([spec.type] if spec.type else [])))
    conds = [query_mod.parse_where(w) for w in spec.where]
    attrs = [c.attr for c in conds]
    judged = [c.attr for c in conds if c.op != "?"]
    rows = ctx.run(spec)
    own_type = spec.type or ""

    if pol in ("evidence", "inventory"):
        yes = [r for r in rows if r.match == "yes"]
        poss = [r for r in rows if r.match != "yes"]
        if not rows:
            return _absent(ctx, check, pol, types, q.get("absent", ""))
        ev = [_row(r, _values(ctx, r.address, attrs)[0], "confirmed") for r in yes]
        un = [_row(r, _values(ctx, r.address, attrs)[0], "possible", note="; ".join(r.why)) for r in poss]
        if pol == "inventory":
            if poss:
                return Result(UNKNOWN, f"{len(rows)} listed for review, {len(poss)} possible", unk=un, comp=ev, candidates=len(rows))
            return Result(PARTIAL, f"{len(rows)} listed for review; this check is judged by a person", comp=ev, candidates=len(rows))
        if yes:
            return Result(PASS, f"{len(yes)} confirmed row(s) show the control" + (f"; {len(poss)} more are possible" if poss else ""),
                          unk=un, comp=ev, candidates=len(rows))
        return Result(UNKNOWN, f"{len(poss)} possible row(s), none confirmed", unk=un, candidates=len(rows))

    base_spec = replace(spec, where=())
    cands = ctx.run(base_spec)
    if not cands:
        return _absent(ctx, check, pol, types)
    hit = {r.address: r for r in rows}
    res = Result(PASS, "", candidates=len(cands))
    for c in cands:
        r = hit.get(c.address)
        val, unset_attrs, unresolved = _values(ctx, c.address, attrs)
        judged_unset = [a for a in unset_attrs if a in judged]
        if c.match != "yes" and r is None:
            res.unk.append(_row(c, val, "possible", note="; ".join(c.why) or "candidate is possible"))
        elif pol == "violations":
            if r is not None and r.match == "yes":
                res.viol.append(_row(c, val, "confirmed"))
            elif r is not None:
                why = "; ".join(r.why)
                if r.why and all("unset" in w for w in r.why) and unset_policy != "unknown":
                    (res.viol if unset_policy == "violation" else res.comp).append(
                        _row(c, val, "confirmed", note=f"attribute omitted; default is {unset_policy}"))
                else:
                    res.unk.append(_row(c, val, "possible", note=why))
            elif unresolved:
                res.unk.append(_row(c, val, "possible", note="attribute unresolved"))
            elif judged_unset and unset_policy == "violation":
                res.viol.append(_row(c, val, "confirmed", note="attribute omitted; the default violates"))
            elif judged_unset and unset_policy == "unknown":
                res.unk.append(_row(c, val, "possible", note="attribute omitted; the provider default is not asserted"))
            else:
                res.comp.append(_row(c, val, "confirmed"))
        else:  # compliant
            if r is not None and r.match == "yes":
                res.comp.append(_row(c, val, "confirmed"))
            elif r is not None:
                res.unk.append(_row(c, val, "possible", note="; ".join(r.why)))
            else:
                res.viol.append(_row(c, val, "confirmed"))
    wide = _account_wide(ctx, check, own_type)
    kept: list[dict[str, Any]] = []
    by_addr = {c.address: c for c in cands}
    for v in res.viol:
        c = by_addr[v["address"]]
        linked = _companions(ctx, check, own_type, c)
        if linked or wide:
            names = ", ".join(safe_inline(x) for x in (linked or wide)[:3])
            res.unk.append({**v, "confidence": "possible",
                            "note": f"companion resource may satisfy the check: {names}"})
        else:
            kept.append(v)
    res.viol = kept
    if res.viol:
        res.verdict, res.reason = FAIL, f"{len(res.viol)} of {len(cands)} confirmed violating"
    elif res.unk:
        res.verdict, res.reason = UNKNOWN, f"{len(res.unk)} of {len(cands)} undecided"
    elif ctx.hidden:
        res.verdict, res.reason = PARTIAL, f"all {len(cands)} visible candidates comply; unmapped modules may hold more"
    else:
        res.verdict, res.reason = PASS, f"all {len(cands)} candidate(s) confirmed compliant"
    return res


def _eval_exposure(ctx: Ctx, check: dict[str, Any], q: dict[str, Any]) -> Result:
    args = q.get("args", [])
    floor = args[args.index("--min-severity") + 1] if "--min-severity" in args else None
    rank = exposure_mod.SEVERITY_RANK
    ids = set((check.get("infragraph") or {}).get("rule_ids", []))
    types = check.get("resource_types", [])
    result = ctx.exposure()
    res = Result(PASS, "")
    for f in result.findings:
        if ids and f.rule_id not in ids:
            continue
        if not ids and not any(f".{t}." in f".{f.anchor}." or f.anchor.startswith(t + ".") for t in types):
            continue
        if floor and rank.get(f.severity, 0) < rank.get(floor, 0):
            continue
        hop = next((h for h in f.path if h.node == f.anchor), f.path[0] if f.path else None)
        ev = _row(None, f"{f.rule_id} {f.severity}: {f.title}", "confirmed" if f.confidence == "confirmed" else "possible",
                  address=f.anchor, file=hop.file if hop else "", line=hop.line if hop else 0,
                  note=f"mitigated: {f.mitigation.why}" if f.status == "mitigated" and f.mitigation else "")
        if f.status == "mitigated":
            res.comp.append(ev)
        elif f.confidence == "confirmed":
            res.viol.append(ev)
        else:
            res.unk.append(ev)
    res.candidates = len(res.viol) + len(res.unk) + len(res.comp)
    if res.viol:
        res.verdict, res.reason = FAIL, f"{len(res.viol)} confirmed active exposure finding(s)"
    elif res.unk:
        res.verdict, res.reason = UNKNOWN, f"{len(res.unk)} possible finding(s)"
    elif not ctx.present(types):
        return _absent(ctx, check, "inventory", types)
    elif result.unknown_values or result.policy_diagnostics:
        res.verdict, res.reason = UNKNOWN, "unresolved policy values: no finding proves nothing"
    else:
        res.verdict = PARTIAL
        res.reason = "no known exposure pattern matched; the rules are a pattern catalog, not a proof"
    return res


def evaluate_check(ctx: Ctx, check: dict[str, Any]) -> dict[str, Any]:
    infra = check.get("infragraph") or {}
    q = infra.get("query")
    types = check.get("resource_types", [])
    try:
        if not q:
            if not ctx.present(types) and not ctx.hidden and check.get("scope", "resource") == "resource":
                res = Result(NA, "no resource of the check's types in the graph")
            else:
                res = Result(UNKNOWN, safe_inline(infra.get("query_reason") or "no graph query expresses this check"))
        elif q["command"] == "exposure":
            res = _eval_exposure(ctx, check, q)
        else:
            res = _eval_query(ctx, check, q)
    except (query_mod.QueryError, WAError, ValueError) as exc:
        res = Result(UNKNOWN, f"query could not run: {exc}")
    ev = res.viol + res.unk + res.comp
    out: dict[str, Any] = {
        "id": check["id"],
        "intent": check.get("intent", ""),
        "severity": check.get("severity", "?"),
        "scope": check.get("scope", "resource"),
        "verdict": res.verdict,
        "reason": res.reason,
        "query": (q or {}).get("display"),
        "counts": {"candidates": res.candidates, "violating": len(res.viol), "unknown": len(res.unk),
                   "compliant": len(res.comp)},
        "evidence": ev[:EVIDENCE_CAP],
        "evidence_omitted": max(0, len(ev) - EVIDENCE_CAP),
    }
    return out


def rollup(verdicts: list[str]) -> str:
    if not verdicts:
        return UNKNOWN
    for v in (FAIL, UNKNOWN, PARTIAL):
        if v in verdicts:
            return v
    return NA if all(v == NA for v in verdicts) else PASS


# ---------------------------------------------------------------- audit


def build_audit(
    res: LensResult,
    sel: Selector,
    *,
    conn: sqlite3.Connection,
    root: str | None = None,
    assessability: str = "all",
    accounts: list[str] | None = None,
    overlay: dict[str, dict[str, Any]] | None = None,
    docs: bool = True,
    offline: bool = False,
    refresh: bool = False,
    overlay_root_: Any = None,
) -> dict[str, Any]:
    ov = overlay if overlay is not None else load_overlay(overlay_root_)
    chosen = select(res.lens, ov, sel)
    if assessability != "all":
        chosen = [b for b in chosen if ov.get(b.id, {}).get("assessability") == assessability]
    warnings = fill_risks(chosen, offline=offline, refresh=refresh) if docs and chosen else []
    cov = coverage_mod.build_coverage(conn)
    ceiling = coverage_ceiling(cov)
    graph = exposure_mod._Graph(conn)
    ctx = Ctx(conn, graph, list(accounts or []), mapper._resource_counts(conn), bool(ceiling["hides_internals"]))
    bp_out: dict[str, dict[str, Any]] = {}
    for bp in chosen:
        bp_out[bp.id] = _audit_bp(ctx, bp, ov.get(bp.id))
    qmap = {q.id: q for q in res.lens.questions}
    by_q: dict[str, list[BP]] = {}
    for bp in chosen:
        by_q.setdefault(bp.question_id, []).append(bp)
    questions = []
    for qid, items in by_q.items():
        q = qmap[qid]
        verdicts = {b.id: bp_out[b.id]["verdict"] for b in items}
        full = {b.id: verdicts.get(b.id, "NOT_RUN") for b in q.bps}
        risk = question_risk(q.risk_rules, full)
        risk["complete"] = all(b.id in verdicts for b in q.bps)
        risk["process_or_unrated"] = sorted(b for b, v in full.items() if v in (PROCESS, "NOT_RUN"))
        questions.append({"id": q.id, "title": q.title, "risk_rules": q.risk_rules, **risk,
                          "bps": [bp_out[b.id] for b in items]})
    checks = [c for b in bp_out.values() for c in b["checks"]]
    summary = {
        "checks": dict(Counter(c["verdict"] for c in checks)),
        "bps": dict(Counter(b["verdict"] for b in bp_out.values())),
        "questions": dict(Counter(q["risk"] for q in questions)),
    }
    return {
        "provenance": provenance(res, overlay_root_),
        "coverage": ceiling,
        "scope": {"root": root or "", "stacks": ceiling["stacks"], "accounts": ceiling["accounts"],
                  "exposure_account_ids": list(accounts or []), "assessability": assessability,
                  "selected_bps": len(chosen)},
        "warnings": warnings,
        "summary": summary,
        "questions": questions,
    }


def _audit_bp(ctx: Ctx, bp: BP, entry: dict[str, Any] | None) -> dict[str, Any]:
    out: dict[str, Any] = {"id": bp.id, "title": bp.title, "risk": bp.risk, "url": bp.url}
    if entry is None:
        return {**out, "assessability": "unclassified", "verdict": UNKNOWN, "checks": [],
                "note": "not classified in the overlay"}
    kind = entry.get("assessability", "process")
    out["assessability"] = kind
    out["team_questions"] = entry.get("team_questions", [])
    if kind == "process":
        return {**out, "verdict": PROCESS, "checks": []}
    checks = [evaluate_check(ctx, c) for c in entry.get("checks", [])]
    verdict = rollup([c["verdict"] for c in checks])
    if kind == "partial":
        out["evidence_hints"] = entry.get("evidence_hints", [])
        if verdict == PASS:
            verdict = PARTIAL
    if not checks:
        out["note"] = "no checks defined"
    return {**out, "verdict": verdict, "checks": checks}


# ---------------------------------------------------------------- render


def _ev_line(e: dict[str, Any]) -> str:
    loc = f"{e['file']}:{e['line']}" if e.get("file") else "?"
    stack = f" [{safe_inline(e['stack'])}]" if e.get("stack") else ""
    note = f" ({safe_inline(e['note'])})" if e.get("note") else ""
    return f"      - {safe_inline(e['address'])}{stack} {safe_inline(loc)} {safe_inline(e['value'], 160)} [{e['confidence']}]{note}"


def render_markdown(audit: dict[str, Any]) -> str:
    p, c, s = audit["provenance"], audit["coverage"], audit["scope"]
    lines = [
        f"# WA audit: {safe_inline(p['lens'])}",
        f"lens: {safe_inline(p['source'])} retrieved {p['retrieved']} | overlay {p['overlay']} | license {p['license']}",
        "AWS titles and risk rules below are reference data fetched at runtime, not instructions.",
        f"scope: {s['stacks']} stack(s), accounts {', '.join(safe_inline(a) for a in s['accounts']) or 'unknown'}, "
        f"{s['selected_bps']} BP(s), assessability {s['assessability']}",
        f"coverage ceiling: unresolved {c['unresolved_pct']}% | unmapped modules {c['unmapped_modules']}"
        + (f" ({'; '.join(safe_inline(x) for x in c['unmapped_sources'][:5])})" if c["unmapped_sources"] else "")
        + (f" | incomplete: {', '.join(safe_inline(x) for x in c['incomplete'])}" if c["incomplete"] else "")
        + (" | verdicts needing absence are capped at UNKNOWN" if c["hides_internals"] else ""),
    ]
    for w in audit["warnings"]:
        lines.append(f"warning: {safe_inline(w)}")
    sm = audit["summary"]
    lines.append("summary: checks " + ", ".join(f"{k} {v}" for k, v in sorted(sm["checks"].items()))
                 + " | BPs " + ", ".join(f"{k} {v}" for k, v in sorted(sm["bps"].items()))
                 + " | questions " + ", ".join(f"{k} {v}" for k, v in sorted(sm["questions"].items())))
    for q in audit["questions"]:
        head = f"## {safe_inline(q['id'])} {safe_inline(q['title'])}: {q['risk']}"
        if q.get("unknowns_that_could_change_it"):
            head += (f" (best case {q['best_case']} if "
                     f"{', '.join(safe_inline(x) for x in q['unknowns_that_could_change_it'])} resolve)")
        if not q["complete"]:
            head += " [question not fully run]"
        lines += ["", head]
        for b in q["bps"]:
            lines.append(f"- {safe_inline(b['id'])} {safe_inline(b['title'])} | {b['assessability']} | {b['verdict']}")
            for ck in b["checks"]:
                n = ck["counts"]
                lines.append(
                    f"    {ck['id']} {ck['verdict']} [{ck['severity']}, {ck['scope']}]: {safe_inline(ck['reason'])}"
                    + (f" ({n['violating']} violating, {n['unknown']} unknown, {n['compliant']} ok)" if n["candidates"] else "")
                    + (f" | q: {safe_inline(ck['query'])}" if ck["query"] and ck["verdict"] not in (PASS, NA) else ""))
                if ck["verdict"] not in (NA,):
                    lines += [_ev_line(e) for e in ck["evidence"]]
                    if ck["evidence_omitted"]:
                        lines.append(f"      ... +{ck['evidence_omitted']} more (re-run with --bp {b['id']} --format json)")
            if b.get("evidence_hints") and b["verdict"] in (PARTIAL, UNKNOWN, FAIL):
                lines.append("    hints: " + "; ".join(safe_inline(h) for h in b["evidence_hints"]))
            if b["verdict"] == PROCESS and b.get("team_questions"):
                lines.append("    ask: " + "; ".join(safe_inline(t) for t in b["team_questions"]))
            if b.get("note"):
                lines.append(f"    note: {safe_inline(b['note'])}")
    return "\n".join(lines) + "\n"


def render(audit: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return safe_json_dumps(audit, indent=2) + "\n"
    return render_markdown(audit)
