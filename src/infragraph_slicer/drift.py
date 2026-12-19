"""Compare source (the synced Terraform graph) with a live IAM snapshot, offline, and re-run ACC001/ACC002 on the live data.

Statuses per item: match | drift | live-only | code-only | unresolved. A source value that is not resolved is never
`match`: the comparison says `unresolved`. Policy documents are compared semantically, so statement order,
single-versus-list values and action case are not drift. Nothing here calls AWS.
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from . import access, drift_overlay, exposure, iam
from .exposure import NodeRecord, _Graph
from .live_model import LiveIdentity, LivePolicyDoc, LiveSnapshot, is_aws_managed_arn

MATCH, DRIFT, LIVE_ONLY, CODE_ONLY, UNRESOLVED = "match", "drift", "live-only", "code-only", "unresolved"
KINDS = ("role", "user", "group", "policy")
# live-only identities, by what they are: AWS creates the first two, so they are listed apart and do not by themselves drive exit 1
AWS_RESERVED, SERVICE_LINKED, NOT_IN_CODE = "aws-reserved", "service-linked", "not-in-code"
LIVE_CLASSES = (AWS_RESERVED, SERVICE_LINKED, NOT_IN_CODE)
_SSO_SAML = re.compile(r"arn:aws[a-z-]*:iam::(\d{12}):saml-provider/AWSSSO_[0-9a-f]+_DO_NOT_DELETE")
SERVICE_ROLE_PATH, SSO_PATH = "/aws-service-role/", "/aws-reserved/sso.amazonaws.com/"
CONTROL_RULES = ("ACC001", "ACC002")
_ARN_TAIL = re.compile(r"^arn:[^:]*:iam::")
_UNRESOLVED_FLAGS = (
    "actions_unknown", "not_actions_unknown", "resources_unknown", "not_resources_unknown",
    "principals_unknown", "not_principals_unknown", "conditions_unknown", "effect_unknown",
)


# ---- normalization (pure) ----

_BARE_ACCOUNT = re.compile(r"^\d{12}$")


def _norm_principal(p: tuple[str, str]) -> tuple[str, str]:
    if p == ("*", "*"):
        return ("AWS", "*")
    if p[0] == "AWS" and _BARE_ACCOUNT.match(p[1]):  # IAM stores a bare account id as the account root ARN
        return ("AWS", f"arn:aws:iam::{p[1]}:root")
    return p


def _norm_condition(conditions: Any) -> str:
    out: dict[str, dict[str, list[str]]] = {}
    if isinstance(conditions, dict):
        for op, body in conditions.items():
            if not isinstance(body, dict):
                out[str(op).lower()] = {"": [json.dumps(body, sort_keys=True)]}
                continue
            keys = out.setdefault(str(op).lower(), {})
            for key, value in body.items():
                vals = value if isinstance(value, list) else [value]
                keys[str(key).lower()] = sorted({json.dumps(v, sort_keys=True) if not isinstance(v, str) else v for v in vals})
    return json.dumps(out, sort_keys=True)


def canon_statement(s: iam.Statement) -> str:
    return json.dumps([
        s.effect.lower(),
        sorted({a.lower() for a in s.actions}), sorted({a.lower() for a in s.not_actions}),
        sorted(set(s.resources)), sorted(set(s.not_resources)),
        sorted({_norm_principal(p) for p in s.principals}), sorted({_norm_principal(p) for p in s.not_principals}),
        _norm_condition(s.conditions),
    ], sort_keys=True)


def _stmt_unresolved(s: iam.Statement) -> bool:
    # an interpolated condition key is a hole as Statement.holes() says: which context key it tests is not known; an
    # account ARN waiting for the caller's account (account_arns) is a principal not yet written into the statement
    return bool(s.possible or s.unresolved_reason or any(getattr(s, f) for f in _UNRESOLVED_FLAGS)
                or s.interpolated_condition_keys() or s.account_arns)


def canon_policy(statements: list[iam.Statement] | tuple[iam.Statement, ...]) -> tuple[str, ...]:
    return tuple(sorted(canon_statement(s) for s in statements))


@dataclass(frozen=True)
class Doc:
    """A policy document for comparison: canonical statements, or why they cannot be compared."""
    canon: tuple[str, ...] = ()
    unresolved: str = ""


def _live_doc(doc: LivePolicyDoc | None) -> Doc:
    if doc is None:
        return Doc(unresolved="document not readable in the snapshot")
    if not doc.parsed:
        return Doc(unresolved="live document could not be parsed")
    return Doc(canon_policy(doc.statements))


def _src_doc(statements: list[iam.Statement], attr_present: bool) -> Doc:
    if not statements:
        return Doc(unresolved="source document not resolved") if attr_present else Doc()
    if any(_stmt_unresolved(s) for s in statements):
        return Doc(unresolved="source document has unresolved values")
    return Doc(canon_policy(statements))


def policy_statements(graph: _Graph, node: NodeRecord, value: Any, *, block: bool = False) -> tuple[list[iam.Statement], str]:
    """The resolved statements of one policy value of `node` (a policy attribute, or with `block` a role's
    inline_policy block), or ([], why) when the value is not one whole document (iam.not_one_document). Drift and the
    emulator seeding both read policies here: a choice between documents is never read as the union of its branches,
    a merged or expression-built document never as the part the reader sees."""
    why = iam.not_one_document(node, value, graph.by_id)
    if why:
        return [], why
    return (graph.inline_policy_statements(node, value) if block else graph.statements(node.id)), ""


def _policy_doc(graph: _Graph, node: NodeRecord, value: Any, *, block: bool = False) -> Doc:
    statements, why = policy_statements(graph, node, value, block=block)
    if why:
        return Doc(unresolved=f"source policy is not one document: {why}")
    return _src_doc(statements, True)


def doc_item(kind: str, name: str, facet: str, src: Doc, live: Doc) -> Item | None:
    status, why = compare_docs(src, live)
    if status == MATCH:
        return None
    return Item(kind, name, facet, status, why, live_unknown=status == UNRESOLVED and not src.unresolved and bool(live.unresolved))


def compare_docs(src: Doc, live: Doc) -> tuple[str, str]:
    if src.unresolved:  # never match on a value we could not read
        return UNRESOLVED, src.unresolved
    if live.unresolved:
        return UNRESOLVED, live.unresolved
    if src.canon == live.canon:
        return MATCH, ""
    return DRIFT, f"{len(src.canon)} statement(s) in code, {len(live.canon)} live"


def norm_arn(arn: str) -> str:
    return _ARN_TAIL.sub("", arn)


# ---- source extraction ----

@dataclass
class SrcIdentity:
    kind: str
    name: str
    node_id: str
    path: str | None
    trust: Doc | None = None
    inline: dict[str, Doc] = field(default_factory=dict)
    inline_unresolved: list[str] = field(default_factory=list)
    attached: set[str] = field(default_factory=set)
    attached_unresolved: list[str] = field(default_factory=list)
    boundary: str | None = None
    boundary_unresolved: str = ""
    groups: set[str] = field(default_factory=set)  # users only
    groups_unresolved: list[str] = field(default_factory=list)


@dataclass
class SrcPolicy:
    arn: str
    node_id: str
    doc: Doc


@dataclass
class SourceView:
    identities: dict[tuple[str, str], SrcIdentity] = field(default_factory=dict)
    policies: dict[str, SrcPolicy] = field(default_factory=dict)
    unplaced: list[tuple[str, str]] = field(default_factory=list)  # (node id, why)
    removed: set[str] = field(default_factory=set)  # node ids of the account's IAM, for the overlay
    names: dict[str, tuple[str, str]] = field(default_factory=dict)  # node id -> (kind, name) of placed identities
    unattributed: int = 0  # policy/attachment nodes whose principal could not be resolved


def _policy_arn(graph: _Graph, pol: NodeRecord, account: str, effective_account: str | None = None) -> tuple[str | None, str]:
    facts = access._provider_facts(graph, pol)
    name = access._literal(graph, pol, "name")
    path: str | None = "/"
    if "path" in pol.attrs:
        path = access._literal(graph, pol, "path")
    used = effective_account or facts.account
    if used is None or name is None or path is None:
        return None, "policy name, path or account not resolved"
    return f"{used}:policy/{'' if path == '/' else path.strip('/') + '/'}{name}", ""


def _attached_for(graph: _Graph, ag: access.AccessGraph, node: NodeRecord, account: str, out: SrcIdentity) -> None:
    by_att: dict[str, list[NodeRecord]] = {}
    for pid, atts in graph._policy_attachments().items():
        for a in atts:
            by_att.setdefault(a.id, []).append(graph.by_id[pid])
    for att in graph._attachments():
        if node.id not in {p.id for p in graph.direct_principals(att)}:
            continue
        policies = by_att.get(att.id, [])
        literals = graph._literal_candidates(att, ("policy_arn",))
        for pol in policies:
            arn, why = _policy_arn(graph, pol, account)
            if arn is None:
                out.attached_unresolved.append(why)
            else:
                out.attached.add(arn)
        for lit in literals:
            out.attached.add(norm_arn(lit))
        if not policies and not literals:
            out.attached_unresolved.append("attached policy not resolved")
    if node.type == "aws_iam_role" and "managed_policy_arns" in node.attrs:
        raw = node.attrs["managed_policy_arns"]
        for item in raw if isinstance(raw, list) else [raw]:
            res = graph.resolve_value(node, item)
            vals = [v for v in res.values if isinstance(v, str)]
            refs = [t for t in graph.resolved_refs(node, item) if t.type == "aws_iam_policy"]
            for pol in refs:
                arn, why = _policy_arn(graph, pol, account)
                if arn is None:
                    out.attached_unresolved.append(why)
                else:
                    out.attached.add(arn)
            if res.unresolved or (not vals and not refs):
                if not refs:
                    out.attached_unresolved.append("managed policy ARN not resolved")
            elif not refs:
                out.attached.update(norm_arn(v) for v in vals)


def _inline_for(graph: _Graph, node: NodeRecord, out: SrcIdentity) -> None:
    for pol in graph.nodes:
        if pol.kind != "resource" or pol.type not in access._INLINE_TYPES:
            continue
        if node.id not in {p.id for p in graph.direct_principals(pol)}:
            continue
        name = access._literal(graph, pol, "name")
        if name is None:
            out.inline_unresolved.append("inline policy name not resolved")
            continue
        out.inline[name] = _policy_doc(graph, pol, pol.attrs["policy"]) if "policy" in pol.attrs else _src_doc([], False)
    if node.type == "aws_iam_role" and "inline_policy" in node.attrs:
        raw = node.attrs["inline_policy"]
        for block in raw if isinstance(raw, list) else [raw]:
            if not isinstance(block, dict):
                out.inline_unresolved.append("inline_policy block not understood")
                continue
            name = block.get("name")
            if not isinstance(name, str) or "${" in name:
                out.inline_unresolved.append("inline_policy name not resolved")
                continue
            out.inline[name] = _policy_doc(graph, node, block["policy"], block=True) if "policy" in block else _src_doc([], True)


def _groups_for(graph: _Graph, node: NodeRecord, out: SrcIdentity) -> None:
    """Source group memberships of a user, from aws_iam_group_membership and aws_iam_user_group_membership."""
    for m in graph.nodes:
        if m.kind != "resource" or m.type not in ("aws_iam_group_membership", "aws_iam_user_group_membership"):
            continue
        by_group = m.type == "aws_iam_group_membership"
        users = graph._principal_nodes(m, "users" if by_group else "user", "aws_iam_user")
        if node.id not in {u.id for u in users}:
            continue
        groups = graph._principal_nodes(m, "group" if by_group else "groups", "aws_iam_group")
        raw = m.attrs.get("group" if by_group else "groups")
        expected = len(raw) if isinstance(raw, list) else 1
        names = [access._literal(graph, g, "name") for g in groups]
        if len(groups) < expected or any(n is None for n in names):
            out.groups_unresolved.append("group membership not resolved")
        out.groups.update(n for n in names if n is not None)


def _boundary_for(graph: _Graph, node: NodeRecord, account: str, out: SrcIdentity) -> None:
    if "permissions_boundary" not in node.attrs:
        return
    lit = access._literal(graph, node, "permissions_boundary")
    if lit is not None:
        out.boundary = norm_arn(lit)
        return
    pols = [t for t in graph.resolved_refs(node, node.attrs["permissions_boundary"]) if t.type == "aws_iam_policy"]
    if len(pols) == 1:
        arn, why = _policy_arn(graph, pols[0], account)
        if arn:
            out.boundary = arn
            return
        out.boundary_unresolved = why
        return
    out.boundary_unresolved = "permissions boundary not resolved"


def _source_account(graph: _Graph, node: NodeRecord, known: str | None, account: str, include_inferred: bool) -> str | None:
    if known is not None or not include_inferred:
        return known
    from . import coverage

    found = coverage.stack_account_of(graph, node.module_path)
    fact = found[1] if found else None
    if fact and fact.get("inferred") and fact.get("value") == account:
        return account
    return None


def _add_identity(graph: _Graph, ag: access.AccessGraph, view: SourceView, ident: Any, account: str, include_inferred: bool) -> None:
    effective = _source_account(graph, ident.node, ident.account, account, include_inferred)
    if effective is None:
        view.unplaced.append((ident.id, "account not resolved"))
        return
    if effective == account and ident.name is None:
        view.unplaced.append((ident.id, "name not resolved"))
        return
    if effective != account:
        return
    node = ident.node
    sid = SrcIdentity(ident.kind, ident.name or "", node.id, ident.path)
    if ident.kind == "role":
        sid.trust = _policy_doc(graph, node, node.attrs["assume_role_policy"]) if "assume_role_policy" in node.attrs else None
    _inline_for(graph, node, sid)
    _attached_for(graph, ag, node, account, sid)
    _boundary_for(graph, node, account, sid)
    if ident.kind == "user":
        _groups_for(graph, node, sid)
    key = (ident.kind, sid.name)
    if key in view.identities:  # two source resources claim one live name: not decidable
        view.identities[key].attached_unresolved.append("several source resources name this identity")
        return
    view.identities[key] = sid
    view.names[node.id] = key
    view.removed.add(node.id)


def _add_policy(graph: _Graph, view: SourceView, pol: NodeRecord, account: str, include_inferred: bool) -> None:
    facts = access._provider_facts(graph, pol)
    effective = _source_account(graph, pol, facts.account, account, include_inferred)
    if effective is None:
        view.unplaced.append((pol.id, "account not resolved"))
        return
    if effective != account:
        return
    arn, why = _policy_arn(graph, pol, account, effective)
    view.removed.add(pol.id)
    if arn is None:
        view.unplaced.append((pol.id, why))
        return
    view.policies[arn] = SrcPolicy(arn, pol.id, _policy_doc(graph, pol, pol.attrs["policy"]) if "policy" in pol.attrs else _src_doc([], False))


def source_view(graph: _Graph, account: str, include_inferred: bool = False) -> SourceView:
    ag = access.cached_access_graph(graph)
    view = SourceView()
    for ident in ag.identities.values():
        _add_identity(graph, ag, view, ident, account, include_inferred)
    for pol in graph.resources("aws_iam_policy"):
        _add_policy(graph, view, pol, account, include_inferred)
    for node in graph.nodes:
        if node.kind != "resource":
            continue
        if node.type in access._INLINE_TYPES or node.type in exposure.ATTACHMENT_PRINCIPAL_TYPES:
            owners = {p.id for p in graph.direct_principals(node)}
            if not owners:
                view.unattributed += 1
            elif owners <= view.removed:
                view.removed.add(node.id)
        elif node.type in ("aws_iam_group_membership", "aws_iam_user_group_membership"):
            users = graph._principal_nodes(node, "users" if node.type == "aws_iam_group_membership" else "user", "aws_iam_user")
            if users and {u.id for u in users} <= view.removed:
                view.removed.add(node.id)
    return view


# ---- comparison ----

def _allow_principals(trust: LivePolicyDoc | None) -> list[tuple[str, str]] | None:
    """Every (kind, value) principal the trust's Allow statements name. None when the trust was not read, when any
    statement is not read exactly (NotPrincipal, unknown principals, an effect other than Allow or Deny), when an Allow
    names no principal or a non-string one, or when nothing is allowed. Deny statements only narrow, so they never decide."""
    if trust is None or not trust.parsed or not trust.statements:
        return None
    found: list[tuple[str, str]] = []
    for st in trust.statements:
        if (st.not_principals or st.not_principals_unknown or st.principals_unknown or st.effect_unknown
                or st.effect not in ("Allow", "Deny")):
            return None
        if st.effect != "Allow":
            continue
        if not st.principals or not all(isinstance(kind, str) and isinstance(value, str) for kind, value in st.principals):  # pyright: ignore[reportUnnecessaryIsInstance]
            return None
        found.extend(st.principals)
    return found or None


def _own_sso_provider(value: str, account: str) -> bool:
    match = _SSO_SAML.fullmatch(value)
    return match is not None and match.group(1) == account


def live_class(kind: str, path: str, trust: LivePolicyDoc | None, account: str) -> str:
    """What a live-only identity is. A path or a name is free for anyone to pick, so neither moves an identity out of
    the exit code alone. Only a role can be AWS-made: service-linked needs the service-role path and only service
    principals; aws-reserved needs the Identity Center path and only the Identity Center SAML provider of `account`
    (the snapshot's). Anything else (a user, group or policy, a foreign account, a mix, an unread or inexact trust)
    is not-in-code."""
    if kind != "role":
        return NOT_IN_CODE
    principals = _allow_principals(trust)
    if principals is None:
        return NOT_IN_CODE
    if path.startswith(SERVICE_ROLE_PATH) and all(pk == "Service" for pk, _ in principals):
        return SERVICE_LINKED
    if path.startswith(SSO_PATH) and all(pk == "Federated" and _own_sso_provider(value, account) for pk, value in principals):
        return AWS_RESERVED
    return NOT_IN_CODE


@dataclass(frozen=True)
class Item:
    kind: str
    name: str
    facet: str  # identity | path | trust | boundary | inline:<name> | attached:<arn> | document
    status: str
    detail: str = ""
    live_unknown: bool = False  # the live side could not be read: the state of the account is unknown
    live_class: str = ""  # live-only identities only: aws-reserved | service-linked | not-in-code

    @property
    def managed_live_only(self) -> bool:
        return self.facet == "identity" and self.status == LIVE_ONLY and self.live_class in (AWS_RESERVED, SERVICE_LINKED)


@dataclass(frozen=True)
class ControlRow:
    rule: str
    identity: str
    live: str  # holds | fails | unresolved
    source: str  # holds | fails | unresolved | absent
    relation: str  # same | differs | unresolved


@dataclass
class DriftReport:
    account: str
    items: list[Item] = field(default_factory=list)
    controls: list[ControlRow] = field(default_factory=list)
    rules: dict[str, dict[str, str]] = field(default_factory=dict)
    unplaced: list[tuple[str, str]] = field(default_factory=list)
    unattributed: int = 0

    def summary(self) -> dict[str, dict[str, int]]:
        out = {k: {s: 0 for s in (MATCH, DRIFT, LIVE_ONLY, CODE_ONLY, UNRESOLVED)} for k in KINDS}
        for it in self.items:
            if it.facet == "identity":
                out[it.kind][it.status] += 1
        return out

    def unresolved_by_reason(self) -> dict[str, int]:
        """Unresolved identities counted by reason; facets of an unresolved identity are not counted twice."""
        counts: Counter[str] = Counter()
        idents = {(it.kind, it.name) for it in self.items if it.facet == "identity" and it.status == UNRESOLVED}
        for it in self.items:
            if it.status != UNRESOLVED:
                continue
            if it.facet != "identity" and (it.kind, it.name) in idents:
                continue
            counts[it.detail or "unspecified"] += 1
        return dict(sorted(counts.items()))

    @property
    def incomplete(self) -> bool:
        return bool(self.unplaced) or any(it.status in (UNRESOLVED, CODE_ONLY) for it in self.items) or any(
            c.relation == "unresolved" for c in self.controls)

    def live_only_classes(self) -> dict[str, int]:
        out = {c: 0 for c in LIVE_CLASSES}
        for it in self.items:
            if it.facet == "identity" and it.status == LIVE_ONLY:
                out[it.live_class or NOT_IN_CODE] += 1
        return out

    @property
    def needs_a_look(self) -> list[tuple[str, str, str]]:
        """(kind, name, why): drifted identities, not-in-code live-only identities that can escalate, and anything whose
        live ACC001/ACC002 control fails. AWS-reserved and service-linked identities appear only through a failing control."""
        why: dict[tuple[str, str], list[str]] = {}
        facets: dict[tuple[str, str], list[str]] = {}
        for it in self.items:
            if it.facet != "identity" and it.status in (DRIFT, LIVE_ONLY, CODE_ONLY, UNRESOLVED):
                facets.setdefault((it.kind, it.name), []).append(it.facet)
        failing = {c.identity: c for c in self.controls if c.live == "fails"}
        for it in self.items:
            key = (it.kind, it.name)
            if it.facet != "identity":
                continue
            if it.status == DRIFT:
                why.setdefault(key, []).append("drifted: " + ", ".join(facets.get(key, ["see items"])[:6]))
            elif it.status == LIVE_ONLY and it.live_class == NOT_IN_CODE and f"{it.kind}:{it.name}" in failing:
                why.setdefault(key, []).append("live-only, not in this code, and can escalate privileges (ACC001 fails live)")
        for label, c in failing.items():
            kind, _, name = label.partition(":")
            if (kind, name) in why and c.rule == "ACC001" and any("escalate" in w for w in why[(kind, name)]):
                continue
            why.setdefault((kind, name), []).append(f"{c.rule} fails live ({'can escalate privileges' if c.rule == 'ACC001' else 'workload reaches broader credentials'})")
        return sorted((k, n, "; ".join(w)) for (k, n), w in why.items())

    @property
    def exit_code(self) -> int:
        if any(it.facet == "identity" and (it.status == DRIFT or (it.status == LIVE_ONLY and not it.managed_live_only)) for it in self.items):
            return 1
        if any(c.live == "fails" and c.source != "fails" for c in self.controls) or any(c.relation == "differs" for c in self.controls):
            return 1
        if self.live_unknown or any(it.status == UNRESOLVED for it in self.items):
            return 3  # unresolved never reads as clean: a value we could not compare may hide a live-only grant
        return 0

    @property
    def live_unknown(self) -> bool:
        """The live side of something could not be read, so a clean result says nothing about it."""
        return any(it.live_unknown for it in self.items) or any(c.live == "unresolved" for c in self.controls)


def _set_compare(kind: str, name: str, prefix: str, src: set[str], live: set[str], unresolved: list[str]) -> list[Item]:
    items: list[Item] = []
    for key in sorted(src | live):
        if key in src and key in live:
            continue
        if key in live:  # present live only: a source value we could not read might be it
            if unresolved:
                items.append(Item(kind, name, f"{prefix}:{key}", UNRESOLVED, f"not in code, but code has unresolved entries ({unresolved[0]})"))
            else:
                items.append(Item(kind, name, f"{prefix}:{key}", LIVE_ONLY, "present live, absent in code"))
        else:
            items.append(Item(kind, name, f"{prefix}:{key}", CODE_ONLY, "in code, absent live"))
    if unresolved and not live - src:
        items.append(Item(kind, name, f"{prefix}:*", UNRESOLVED, unresolved[0]))
    return items


def _compare_identity(src: SrcIdentity, live: LiveIdentity) -> list[Item]:
    kind, name = live.kind, live.name
    items: list[Item] = []
    live_path = "" if live.path == "/" else live.path.strip("/") + "/"
    if src.path is None:
        items.append(Item(kind, name, "path", UNRESOLVED, "path not resolved in code"))
    elif src.path != live_path:
        items.append(Item(kind, name, "path", DRIFT, "path differs"))
    if kind == "role":
        if src.trust is None:
            items.append(Item(kind, name, "trust", UNRESOLVED, "no trust policy in code"))
        else:
            if (it := doc_item(kind, name, "trust", src.trust, _live_doc(live.trust))) is not None:
                items.append(it)
    live_inline = {d.name: d for d in live.inline}
    items += _set_compare(kind, name, "inline", set(src.inline), set(live_inline), src.inline_unresolved)
    for pname in sorted(set(src.inline) & set(live_inline)):
        if (it := doc_item(kind, name, f"inline:{pname}", src.inline[pname], _live_doc(live_inline[pname]))) is not None:
            items.append(it)
    live_att = {norm_arn(a.arn) for a in live.attached}
    items += _set_compare(kind, name, "attached", src.attached, live_att, src.attached_unresolved)
    if kind == "user":
        items += _set_compare(kind, name, "group", src.groups, set(live.groups), src.groups_unresolved)
    live_boundary = norm_arn(live.boundary) if live.boundary else None
    if src.boundary_unresolved:
        items.append(Item(kind, name, "boundary", UNRESOLVED, src.boundary_unresolved))
    elif src.boundary != live_boundary:
        items.append(Item(kind, name, "boundary", DRIFT, "permissions boundary differs"))
    return items


def _rollup(items: list[Item]) -> str:
    if any(i.status in (DRIFT, LIVE_ONLY, CODE_ONLY) for i in items):
        return DRIFT
    if any(i.status == UNRESOLVED for i in items):
        return UNRESOLVED
    return MATCH


def _rollup_detail(status: str, facets: list[Item]) -> str:
    if status != UNRESOLVED:
        return ""
    reasons = sorted({i.detail for i in facets if i.status == UNRESOLVED and i.detail})
    return "; ".join(reasons)


def _compare_one_identity(kind: str, name: str, live: Any, src: SrcIdentity | None, view: SourceView,
                          snapshot: LiveSnapshot) -> list[Item]:
    if live is None:
        return [Item(kind, name, "identity", CODE_ONLY, "in code, absent live")]
    if src is None:
        note = f" ({len(view.unplaced)} source identity(ies) could not be placed in an account)" if view.unplaced else ""
        return [Item(kind, name, "identity", LIVE_ONLY, "present live, absent in code" + note,
                     live_class=live_class(kind, live.path, live.trust, snapshot.account))]
    facets = _compare_identity(src, live)
    status = _rollup(facets)
    return [Item(kind, name, "identity", status, _rollup_detail(status, facets)), *facets]


def _compare_one_policy(arn: str, live_p: Any, src_p: SrcPolicy | None, snapshot: LiveSnapshot) -> list[Item]:
    if live_p is None:
        return [Item("policy", arn, "identity", CODE_ONLY, "in code, absent live")]
    if src_p is None:
        return [Item("policy", arn, "identity", LIVE_ONLY, "present live, absent in code",
                     live_class=live_class("policy", live_p.path, None, snapshot.account))]
    status, why = compare_docs(src_p.doc, _live_doc(live_p.document))
    unknown = status == UNRESOLVED and not src_p.doc.unresolved
    item = Item("policy", arn, "identity", status, why, live_unknown=unknown)
    return [item] if status == MATCH else [item, Item("policy", arn, "document", status, why, live_unknown=unknown)]


def compare(view: SourceView, snapshot: LiveSnapshot) -> list[Item]:
    out: list[Item] = []
    live_idents = {(i.kind, i.name): i for i in snapshot.roles + snapshot.users + snapshot.groups}
    for kind, name in sorted(set(live_idents) | set(view.identities)):
        out.extend(_compare_one_identity(kind, name, live_idents.get((kind, name)), view.identities.get((kind, name)), view, snapshot))
    live_pols = {norm_arn(p.arn): p for p in snapshot.policies if not is_aws_managed_arn(p.arn)}
    for arn in sorted(set(live_pols) | set(view.policies)):
        out.extend(_compare_one_policy(arn, live_pols.get(arn), view.policies.get(arn), snapshot))
    return out


# ---- controls ----

def _control_states(findings: list[Any], names: dict[str, str]) -> dict[tuple[str, str], str]:
    """(rule, label) -> fails | unresolved. ACC001 anchors are identities of the account (others are out of scope);
    ACC002 anchors are workloads, labelled by node id. A finding is never dropped here, mitigated or not."""
    out: dict[tuple[str, str], str] = {}
    for f in findings:
        if f.rule_id not in CONTROL_RULES:
            continue
        if f.rule_id == "ACC001":
            label = names.get(f.anchor)
            if label is None:
                continue
        else:
            label = f"workload:{f.anchor}"
        key = (f.rule_id, label)
        if out.get(key) != "fails":
            out[key] = "unresolved" if f.confidence == "possible" else "fails"
    return out


def controls(source_conn: sqlite3.Connection, overlay_conn: sqlite3.Connection, account: str, view: SourceView,
             live_names: dict[str, tuple[str, str]]) -> tuple[list[ControlRow], dict[str, dict[str, str]]]:
    src_labels = {nid: f"{k}:{n}" for nid, (k, n) in view.names.items()}
    live_labels = {nid: f"{k}:{n}" for nid, (k, n) in live_names.items()}
    src_state = _control_states(exposure.evaluate(source_conn, owned_accounts=[account]).findings, src_labels)
    live_state = _control_states(exposure.evaluate(overlay_conn, owned_accounts=[account]).findings, live_labels)
    placed = set(src_labels.values())
    rows: list[ControlRow] = []
    for rule, label in sorted(set(live_state) | set(src_state)):
        live_s = live_state.get((rule, label), "holds")
        in_source = label in placed or label.startswith("workload:")
        src_s = src_state.get((rule, label), "holds" if in_source else "absent")
        if "unresolved" in (live_s, src_s):
            relation = "unresolved"
        elif live_s == src_s or (live_s == "holds" and src_s == "absent"):
            relation = "same"
        else:
            relation = "differs"
        rows.append(ControlRow(rule, label, live_s, src_s, relation))
    rules: dict[str, dict[str, str]] = {}
    for rule in CONTROL_RULES:
        mine = [r for r in rows if r.rule == rule]
        live_all = "fails" if any(r.live == "fails" for r in mine) else "unresolved" if any(r.live == "unresolved" for r in mine) else "holds"
        rel = "differs" if any(r.relation == "differs" for r in mine) else "unresolved" if any(r.relation == "unresolved" for r in mine) else "same"
        rules[rule] = {"live": live_all, "relation": rel}
    return rows, rules


def run(source_conn: sqlite3.Connection, snapshot: LiveSnapshot, account: str | None = None) -> DriftReport:
    """Compare source with a parsed live snapshot, offline. `account` defaults to the snapshot's."""
    account = account or snapshot.account
    graph = _Graph(source_conn, {account})
    view = source_view(graph, account)
    report = DriftReport(account, compare(view, snapshot), unplaced=sorted(view.unplaced), unattributed=view.unattributed)
    reuse = {key: sid.node_id for key, sid in view.identities.items()}
    overlay = drift_overlay.build_overlay(source_conn, snapshot, view.removed, reuse)
    try:
        ids = {nid: key for key, nid in reuse.items()}
        for row in overlay.execute("SELECT id, type, name FROM nodes WHERE module_path = ? AND type IN ('aws_iam_role','aws_iam_user','aws_iam_group')", (drift_overlay.LIVE_SCOPE,)):
            ids.setdefault(row["id"], (row["type"].removeprefix("aws_iam_"), row["name"]))
        report.controls, report.rules = controls(source_conn, overlay, account, view, ids)
    finally:
        overlay.close()
    return report
