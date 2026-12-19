"""Attach live verdicts to ACC001/ACC002 exposure findings from a drift IAM snapshot.

The live overlay is built exactly as drift builds it (source view, removed nodes, reused identity ids). A verdict is
attached only for findings whose stack account is decided or path-inferred to the snapshot's account. Confidence,
status and membership of findings are never changed, and nothing here calls AWS.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, replace
from typing import Any

from . import access, coverage, drift, drift_overlay, exposure
from .exposure import ExposureResult, Finding, _Graph
from .live_model import LiveIdentity, LiveSnapshot, parse_snapshot

COMPARED_RULES = ("ACC001", "ACC002")
PATH_EVIDENCE = "path convention"


def _identity_map(snapshot: LiveSnapshot) -> dict[tuple[str, str], LiveIdentity]:
    return {
        (kind, ident.name): ident
        for kind, items in (("role", snapshot.roles), ("user", snapshot.users), ("group", snapshot.groups))
        for ident in items
    }


def _label(pair: tuple[str, str]) -> str:
    return f"{pair[0]}:{pair[1]}"


def _live_names(overlay: sqlite3.Connection, view: drift.SourceView) -> dict[str, tuple[str, str]]:
    names = {sid.node_id: key for key, sid in view.identities.items()}
    rows = overlay.execute(
        "SELECT id, type, name FROM nodes WHERE module_path = ? AND type IN ('aws_iam_role','aws_iam_user','aws_iam_group')",
        (drift_overlay.LIVE_SCOPE,),
    )
    for row in rows:
        names.setdefault(row["id"], (row["type"].removeprefix("aws_iam_"), row["name"]))
    return names


def _workload_roles(ag: access.AccessGraph) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for role_id, workloads in ag.workloads.items():
        for node, _possible in workloads:
            out.setdefault(node.id, []).append(role_id)
    return out


@dataclass(frozen=True)
class _OverlayEval:
    """What the overlay run decided, and what it actually evaluated: a missing (rule, label) key reads as "holds"
    only for a subject in `evaluated` (ACC001: the identity carries its own grants there) or `linked` (ACC002: the
    workload runs as that live role there). Anything else was never looked at live."""
    state: dict[tuple[str, str], str]
    evaluated: frozenset[tuple[str, str]]
    linked: dict[str, frozenset[tuple[str, str]]]


def _evaluated_subjects(overlay: sqlite3.Connection, account: str, names: dict[str, tuple[str, str]]) -> tuple[
        frozenset[tuple[str, str]], dict[str, frozenset[tuple[str, str]]]]:
    graph = _Graph(overlay, {account})
    ag = access.cached_access_graph(graph)
    # a group with members gives its grants to them (access._owners), so ACC001 never anchors on the group itself
    evaluated = frozenset(
        names[nid] for nid, ident in ag.identities.items()
        if nid in names and [o.id for o in graph.owner_principals(ident.node)] == [nid]
    )
    linked: dict[str, set[tuple[str, str]]] = {}
    for role_id, workloads in ag.workloads.items():
        if role_id in names:
            for node, _possible in workloads:
                linked.setdefault(node.id, set()).add(names[role_id])
    return evaluated, {wid: frozenset(pairs) for wid, pairs in linked.items()}


def _evaluate_overlay(conn: sqlite3.Connection, snapshot: LiveSnapshot, view: drift.SourceView) -> _OverlayEval:
    reuse = {key: sid.node_id for key, sid in view.identities.items()}
    overlay = drift_overlay.build_overlay(conn, snapshot, view.removed, reuse)
    try:
        names = _live_names(overlay, view)
        labels = {nid: _label(key) for nid, key in names.items()}
        findings = exposure.evaluate(overlay, owned_accounts=[snapshot.account]).findings
        evaluated, linked = _evaluated_subjects(overlay, snapshot.account, names)
        return _OverlayEval(drift._control_states(findings, labels), evaluated, linked)
    finally:
        overlay.close()


class _Evaluator:
    def __init__(
        self, graph: _Graph, snapshot: LiveSnapshot, view: drift.SourceView,
        live: _OverlayEval, fetched_at: str, sha256: str,
    ) -> None:
        self.graph = graph
        self.snapshot = snapshot
        self.view = view
        self.live = live
        self.fetched_at = fetched_at
        self.sha256 = sha256
        self.identities = _identity_map(snapshot)
        self.policies = {drift.norm_arn(p.arn): p for p in snapshot.policies}
        self.workload_roles = _workload_roles(access.cached_access_graph(graph))

    def _stack_evidence(self, finding: Finding) -> str | None:
        node = self.graph.by_id.get(finding.anchor)
        if node is None:
            return None
        found = coverage.stack_account_of(self.graph, node.module_path)
        if found is None:
            return None
        fact = found[1]
        if fact.get("value") != self.snapshot.account:
            return None
        return PATH_EVIDENCE if fact.get("inferred") else ""

    def _policy_unreadable(self, arn: str) -> bool:
        policy = self.policies.get(drift.norm_arn(arn))
        if policy is None:
            return False
        return policy.document is None or not policy.document.parsed

    def _identity_unreadable(self, pair: tuple[str, str]) -> bool:
        ident = self.identities.get(pair)
        if ident is None:
            return False
        docs = [d for d in (ident.trust, *ident.inline) if d is not None]
        if any(not doc.parsed for doc in docs):
            return True
        if any(self._policy_unreadable(a.arn) for a in ident.attached):
            return True
        if ident.boundary and self._policy_unreadable(ident.boundary):
            return True
        # a group the user is in live but the snapshot does not carry: its grants were never seen, never "none"
        if ident.kind == "user" and any(("group", g) not in self.identities or self._identity_unreadable(("group", g))
                                        for g in ident.groups):
            return True
        return False

    def _with_groups(self, pairs: set[tuple[str, str]]) -> set[tuple[str, str]]:
        out = set(pairs)
        for pair in pairs:
            sid = self.view.identities.get(pair)
            if pair[0] == "user" and sid is not None:
                out.update(("group", group) for group in sid.groups)
        return out

    def _closure(self, finding: Finding, extra: list[tuple[str, str]]) -> set[tuple[str, str]]:
        node_ids = [finding.anchor, *(hop.node for hop in finding.path)]
        target = (finding.access or {}).get("target")
        if isinstance(target, str):
            node_ids.append(target)
        pairs = {self.view.names[nid] for nid in node_ids if nid in self.view.names}
        pairs.update(extra)
        return self._with_groups(pairs)

    def _acc001_subject(self, finding: Finding) -> tuple[list[tuple[str, str]], set[tuple[str, str]], tuple[str, str]] | None:
        pair = self.view.names.get(finding.anchor)
        if pair is None:
            return None
        return [pair], self._closure(finding, [pair]), (finding.rule_id, _label(pair))

    def _acc002_subject(self, finding: Finding) -> tuple[list[tuple[str, str]], set[tuple[str, str]], tuple[str, str]] | None:
        pairs: list[tuple[str, str]] = []
        for role_id in self.workload_roles.get(finding.anchor, []):
            pair = self.view.names.get(role_id)
            if pair is not None:
                pairs.append(pair)
        direct = self.view.names.get(finding.anchor)
        if direct is not None and direct not in pairs:
            pairs.append(direct)
        if not pairs:
            return None
        return pairs, self._closure(finding, pairs), (finding.rule_id, f"workload:{finding.anchor}")

    def _subject(self, finding: Finding) -> tuple[list[tuple[str, str]], set[tuple[str, str]], tuple[str, str]] | None:
        if finding.rule_id == "ACC001":
            return self._acc001_subject(finding)
        return self._acc002_subject(finding)

    def _overlay_evaluated(self, finding: Finding, primary: list[tuple[str, str]]) -> bool:
        live = [pair for pair in primary if pair in self.identities]
        if finding.rule_id == "ACC001":
            return all(pair in self.live.evaluated for pair in live)
        linked = self.live.linked.get(finding.anchor, frozenset())
        return all(pair in linked for pair in live)

    def _verdict(self, finding: Finding, key: tuple[str, str], primary: list[tuple[str, str]], closure: set[tuple[str, str]]) -> str:
        state = self.live.state.get(key)
        if state == "fails":
            return "fails"
        if state == "unresolved":
            return "unresolved"
        if not any(pair in self.identities for pair in primary):
            return "absent"
        if not self._overlay_evaluated(finding, primary):
            return "unresolved"
        if any(self._identity_unreadable(pair) for pair in closure):
            return "unresolved"
        return "holds"

    def attach(self, finding: Finding) -> Finding:
        if finding.rule_id not in COMPARED_RULES:
            return finding
        evidence = self._stack_evidence(finding)
        if evidence is None:
            return finding
        subject = self._subject(finding)
        if subject is None:
            return finding
        primary, closure, key = subject
        live: dict[str, Any] = {
            "verdict": self._verdict(finding, key, primary, closure),
            "account": self.snapshot.account,
            "fetched_at": self.fetched_at,
            "snapshot_sha256": self.sha256,
        }
        if evidence:
            live["account_evidence"] = evidence
        return replace(finding, live=live)


def attach_live(
    result: ExposureResult,
    conn: sqlite3.Connection,
    loaded: Any,
    spec_path: str | None = None,
    owned_accounts: list[str] | None = None,
) -> ExposureResult:
    snapshot = parse_snapshot(loaded.raw)
    accounts = exposure._spec_owned_accounts(exposure._read_spec_payload(spec_path))
    accounts |= {str(a).strip() for a in (owned_accounts or ()) if str(a).strip()}
    graph = _Graph(conn, accounts)
    view = drift.source_view(graph, snapshot.account, include_inferred=True)
    overlay_eval = _evaluate_overlay(conn, snapshot, view)
    evaluator = _Evaluator(graph, snapshot, view, overlay_eval, loaded.fetched_at, loaded.sha256)
    findings = [evaluator.attach(finding) for finding in result.findings]
    live_meta = {"account": snapshot.account, "fetched_at": loaded.fetched_at, "snapshot_sha256": loaded.sha256}
    return replace(result, findings=findings, live_meta=live_meta)
