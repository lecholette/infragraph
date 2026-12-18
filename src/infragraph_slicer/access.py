"""Privilege-escalation analysis: entry table, statement matcher, the built-in
AWS managed policy table, and the identity access graph behind ACC001.

The graph is built from the existing exposure._Graph (no parser of its own).
Unresolved never becomes safe: any unknown flag on a statement, any unresolved
half of an assume-role edge, yields POSSIBLE, never an absent edge or finding.
"""
from __future__ import annotations

import enum
import heapq
import json
import re
from dataclasses import dataclass, field, replace
from functools import cached_property, lru_cache
from importlib import resources
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import arnmatch, iam
from .arnmatch import Level
from .safe_text import safe_inline
from .verdict import _unresolved

if TYPE_CHECKING:
    from .exposure import _Graph
    from .store import NodeRecord

AWS_MANAGED_PREFIX = "arn:aws:iam::aws:policy/"
_RULES_PKG = "infragraph_slicer.rules"
AWS_MANAGED_PATH = Path(str(resources.files(_RULES_PKG).joinpath("aws_managed.json")))
ESCALATION_PATH = Path(str(resources.files(_RULES_PKG).joinpath("escalation.json")))


class SchemaError(ValueError):
    pass


@dataclass(frozen=True)
class EscalationEntry:
    id: str
    title: str
    actions: tuple[str, ...]
    requires: tuple[str, ...] = ()


@dataclass(frozen=True)
class Match:
    level: Level
    matched_actions: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    condition: str = ""


@dataclass(frozen=True)
class PolicyResolution:
    statements: tuple[iam.Statement, ...]
    gap: str = ""
    approx: bool = False  # statements over-approximate the real policy: what they grant is possible, never confirmed


# ---- loader ----

def _str_list(value: Any, where: str, *, required: bool) -> tuple[str, ...]:
    if value is None:
        if required:
            raise SchemaError(f"{where}: missing")
        return ()
    if (not isinstance(value, list) or (required and not value)
            or not all(isinstance(v, str) and v.strip() for v in value)):
        raise SchemaError(f"{where}: must be a non-empty list of non-empty strings")
    return tuple(v.strip() for v in value)


def _check_keys(obj: Any, allowed: set[str], where: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise SchemaError(f"{where}: must be an object")
    extra = set(obj) - allowed
    if extra:
        raise SchemaError(f"{where}: unknown keys {sorted(extra)}")
    return obj


def load_escalation(path: Path | None = None) -> tuple[EscalationEntry, ...]:
    text = (path or ESCALATION_PATH).read_text(encoding="utf-8")
    doc = _check_keys(json.loads(text), {"entries"}, "escalation")
    raw_entries = doc.get("entries")
    if not isinstance(raw_entries, list):
        raise SchemaError("escalation: entries must be a list")
    out: list[EscalationEntry] = []
    seen: set[str] = set()
    for i, raw in enumerate(raw_entries):
        where = f"entries[{i}]"
        e = _check_keys(raw, {"id", "title", "actions", "requires"}, where)
        eid, title = e.get("id"), e.get("title")
        if not isinstance(eid, str) or not eid.strip():
            raise SchemaError(f"{where}: id missing")
        if not isinstance(title, str) or not title.strip():
            raise SchemaError(f"{where}: title missing")
        if eid in seen:
            raise SchemaError(f"{where}: duplicate id {eid}")
        seen.add(eid)
        out.append(EscalationEntry(
            eid, title, _str_list(e.get("actions"), f"{where}.actions", required=True),
            _str_list(e.get("requires"), f"{where}.requires", required=False),
        ))
    return tuple(out)


# ---- matcher ----

def _action_cover(statement: iam.Statement, action: str) -> Level:
    """Does this statement's action scope cover `action`? Uses the same IAM
    wildcard matcher as exposure._trust_allows_assume (lazy import: exposure
    will hook this module)."""
    from .exposure import _action_pattern_matches

    if statement.actions_unknown:
        return Level.POSSIBLE
    if any(_action_pattern_matches(p, action) for p in statement.actions):
        return Level.CERTAIN
    if statement.not_actions or statement.not_actions_unknown:
        if any(_action_pattern_matches(p, action) for p in statement.not_actions):
            return Level.NONE
        return Level.POSSIBLE if statement.not_actions_unknown else Level.CERTAIN
    return Level.NONE


def statement_covers_action(statement: iam.Statement, action: str) -> Level:
    """Action coverage of an Allow statement (for cross-statement composition)."""
    if _effect_level(statement) is Level.NONE:
        return Level.NONE
    return _action_cover(statement, action)


def _effect_level(statement: iam.Statement) -> Level:
    if statement.effect_unknown:
        return Level.POSSIBLE
    return Level.CERTAIN if statement.effect.strip().lower() == "allow" else Level.NONE


def _resource_level(statement: iam.Statement) -> tuple[Level, str]:
    if statement.resources_unknown or statement.not_resources_unknown:
        return Level.POSSIBLE, "resource unresolved"
    if statement.not_resources:
        return Level.POSSIBLE, "NotResource present"
    if any(arnmatch.universal(arnmatch.selector(r)) for r in statement.resources):
        return Level.CERTAIN, ""
    return Level.POSSIBLE, "resource scoped or empty"


def explain(entry: EscalationEntry, statement: iam.Statement) -> Match:
    eff = _effect_level(statement)
    if eff is Level.NONE:
        return Match(Level.NONE)
    reasons: list[str] = []
    level = Level.CERTAIN
    for req in entry.requires:
        c = _action_cover(statement, req)
        if c is Level.NONE:
            level = Level.NONE
            break
        level = min(level, c)
    matched: list[str] = []
    best = Level.NONE
    if level is not Level.NONE:
        for action in entry.actions:
            c = _action_cover(statement, action)
            if c is not Level.NONE:
                matched.append(action)
                best = max(best, c)
        level = min(level, best) if best is not Level.NONE else Level.NONE
    if level is not Level.NONE:
        res, why = _resource_level(statement)
        level = min(level, res)
        if why:
            reasons.append(why)
    if _unresolved(statement):
        level = Level.POSSIBLE
        reasons.append("statement has unresolved parts")
    elif eff is Level.POSSIBLE and level is not Level.NONE:
        level = Level.POSSIBLE
    condition = ""
    if statement.conditions and level is not Level.NONE:
        level = min(level, Level.POSSIBLE)
        condition = safe_inline(json.dumps(statement.conditions, sort_keys=True, default=str), 300)
        reasons.append("conditioned")
    if level is Level.NONE:
        return Match(Level.NONE)
    return Match(level, tuple(matched), tuple(reasons), condition)


def matches(entry: EscalationEntry, statement: iam.Statement) -> Level:
    return explain(entry, statement).level


# ---- AWS managed policies ----

def _managed_statement(arn: str, raw: dict[str, Any]) -> iam.Statement:
    return iam.Statement(
        effect=raw.get("effect", "Allow"), actions=list(raw.get("actions", [])),
        not_actions=list(raw.get("not_actions", [])), resources=list(raw.get("resources", [])),
        principals=[], conditions={}, file=f"aws-managed:{arn}", line=0,
    )


def _managed_table() -> dict[str, Any]:
    doc = _check_keys(json.loads(AWS_MANAGED_PATH.read_text(encoding="utf-8")),
                      {"_comment", "policies"}, "aws_managed")
    policies = doc.get("policies")
    if not isinstance(policies, dict):
        raise SchemaError("aws_managed: policies must be an object")
    return policies


def _unresolved_policy(arn: str, gap: str) -> PolicyResolution:
    stmt = iam.Statement(
        effect="Allow", actions=[], not_actions=[], resources=[], principals=[],
        conditions={}, file=f"managed-policy:{arn}", line=0,
        actions_unknown=True, possible=True, unresolved_reason=gap,
    )
    return PolicyResolution((stmt,), gap)


def _aws_managed_arn(arn: str) -> str | None:
    """The table key of an AWS managed policy ARN (`arn:aws:iam::aws:policy/<path>`), None for anything else."""
    parts = arnmatch.parse_arn(arn)
    if (parts is None or "${" in arn or parts.partition != "aws" or parts.service != "iam" or parts.region
            or parts.account != "aws" or not parts.resource.startswith("policy/") or "*" in arn or "?" in arn):
        return None
    return AWS_MANAGED_PREFIX + parts.resource[len("policy/"):]


def policy_statements_for_arn(arn: str) -> PolicyResolution:
    key = _aws_managed_arn(arn)
    if key is None:
        return _unresolved_policy(arn, "policy ARN is not an AWS managed policy; contents not resolved")
    entry = _managed_table().get(key)
    if entry is None:
        return _unresolved_policy(arn, "AWS managed policy not in the built-in table")
    entry = _check_keys(entry, {"statements", "approx", "comment"}, arn)
    stmts = tuple(
        _managed_statement(arn, _check_keys(s, {"effect", "actions", "not_actions", "resources"}, arn))
        for s in entry.get("statements", [])
    )
    return PolicyResolution(stmts, "", entry.get("approx") is True)


# ---- identity access graph ----

MAX_DEPTH = 6
MAX_CANDIDATES = 20
IDENTITY_TYPES = {"aws_iam_role": "role", "aws_iam_user": "user", "aws_iam_group": "group"}
_ACCOUNT_RE = re.compile(r"^\d{12}$")
_PURE_REF_RE = re.compile(r"^\$\{\s*([^}]+?)\.(?:arn|unique_id)\s*\}$")
_INLINE_TYPES = ("aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy")

Evidence = tuple[str, int, str]


@dataclass(frozen=True, eq=False)
class Identity:
    id: str
    kind: str  # role | user | group
    node: "NodeRecord"
    name: str | None  # literal name, None when unresolved
    path: str | None  # "" or "a/b/"; None when the path is set but unresolved
    account: str | None  # 12-digit account when known
    partition: str | None = "aws"  # None when the provider's region is set but not known
    partition_assumed: bool = True  # `aws` only because no region says otherwise

    @property
    def full_name(self) -> str | None:
        return None if self.name is None or self.path is None else self.path + self.name

    @cached_property
    def target(self) -> arnmatch.Target:
        return arnmatch.identity_target(self.kind, self.account, self.path, self.name, self.id,
                                        self.partition, self.partition_assumed)


@dataclass(frozen=True)
class Grant:
    """One effective statement of an identity and where to cite it."""
    statement: iam.Statement
    node_id: str
    file: str
    line: int
    via: str
    approx: bool = False
    scope: str = ""  # a resource policy's protected resource: the grant reaches only that node
    scope_possible: bool = False  # the statement's Resource may or may not name that node


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    possible: bool
    evidence: tuple[Evidence, ...]


class GapQuestion(enum.Enum):
    """Closed set of questions static analysis could not answer; each maps to at most one read-only settle command."""
    TRUST_UNRESOLVED = "trust_unresolved"  # who can assume R
    PERMISSION_UNRESOLVED = "permission_unresolved"  # what can R do
    MANAGED_POLICY_UNKNOWN = "managed_policy_unknown"  # contents of an attached managed/customer policy
    ARN_UNRESOLVED = "arn_unresolved"  # which identity is this
    CHAIN_TRUNCATED = "chain_truncated"  # assume-role chain longer than MAX_DEPTH
    RESOURCE_POLICY_UNRESOLVED = "resource_policy_unresolved"  # bucket / key policy not readable


@dataclass(frozen=True)
class Gap:
    identity: str
    why: str
    file: str = ""
    line: int = 0
    question: GapQuestion | None = None
    value: str = ""  # literal the settle command would name (role name, ARN, bucket); "" when not known
    kind: str = ""  # role | user | bucket | key
    quiet: bool = False  # derived from statements that already read POSSIBLE; not a new unknown-value note
    account: str = ""  # account the stack deploys to, when known (a bucket's owner for the settle command)


@dataclass(frozen=True)
class ArnMatch:
    identity: Identity
    possible: bool


@dataclass
class ArnResolution:
    matches: list[ArnMatch] = field(default_factory=list)
    overflow: bool = False


@dataclass
class AccessGraph:
    identities: dict[str, Identity] = field(default_factory=dict)
    grants: dict[str, list[Grant]] = field(default_factory=dict)
    edges: dict[str, list[Edge]] = field(default_factory=dict)
    gaps: list[Gap] = field(default_factory=list)

    _edge_at: dict[tuple[str, str], int] = field(default_factory=dict, repr=False)
    _reach: dict[str, "Reach"] = field(default_factory=dict, repr=False)

    def add_edge(self, edge: Edge) -> None:
        if edge.src == edge.dst:
            return
        self._reach.clear()
        bucket = self.edges.setdefault(edge.src, [])
        key = (edge.src, edge.dst)
        i = self._edge_at.get(key)
        if i is None:
            self._edge_at[key] = len(bucket)
            bucket.append(edge)
        elif bucket[i].possible and not edge.possible:
            bucket[i] = edge


def _literal(graph: "_Graph", node: "NodeRecord", attr: str) -> str | None:
    if attr not in node.attrs:
        return None
    res = graph.resolve_value(node, node.attrs[attr])
    if res.unresolved or len(res.values) != 1 or not isinstance(res.values[0], str):
        return None
    return res.values[0]


@dataclass(frozen=True)
class ProviderFacts:
    """What the aws provider a resource runs under says about its account and partition."""
    account: str | None = None  # 12-digit account when known
    region: str | None = None  # literal region when known
    region_set: bool = False  # a region is configured (literal or not)

    @property
    def partition(self) -> tuple[str | None, bool]:
        """(partition, assumed): assumed means no region is configured, so `aws` is only the default."""
        if self.region is not None:
            for prefix, part in (("us-gov-", "aws-us-gov"), ("cn-", "aws-cn"), ("us-isob-", "aws-iso-b"), ("us-iso-", "aws-iso")):
                if self.region.startswith(prefix):
                    return part, False
            return "aws", False
        return (None, False) if self.region_set else ("aws", True)


def _provider_alias(raw: Any) -> tuple[bool, str | None]:
    """(understood, alias) of a `provider = aws.<alias>` meta-argument."""
    if raw is None:
        return True, None
    parts = str(raw).strip().removeprefix("${").removesuffix("}").strip().split(".")
    if len(parts) != 2 or parts[0] != "aws" or not parts[1]:
        return False, None
    return True, parts[1]


def _provider_of(graph: "_Graph", scope: str, alias: str | None) -> ProviderFacts:
    """The aws provider (default, or the named alias) in force in module `scope`: the provider blocks written there,
    else the one its module call passes down (`providers = { aws = aws.b }`), else the parent's default."""
    from . import deploy

    blocks = [p for p in graph.nodes if p.kind == "provider" and p.type == "aws" and p.module_path == scope]
    if blocks:
        entries = [
            {**{k: v for k, v in p.attrs.items() if k != "alias"}, "name": "aws", "file": p.file, "line": p.start_line,
             **({"alias": p.attrs["alias"]} if p.attrs.get("alias") else {})}
            for p in blocks
        ]
        eff = deploy.effective_provider(entries)
        if alias is not None:
            found = [a for a in eff.get("aliases", []) if a["alias"] == alias]
            if len(found) != 1:
                return ProviderFacts()
            eff = found[0]
        account, region = eff["account"].get("value"), eff["region"]
        return ProviderFacts(
            account if isinstance(account, str) and _ACCOUNT_RE.match(account) else None,
            region.get("value") if isinstance(region.get("value"), str) else None,
            "via" in region,
        )
    if scope == "":
        if alias is not None:
            return ProviderFacts()
        return ProviderFacts(next(iter(graph.accounts)) if len(graph.accounts) == 1 else None)
    parent = scope.rsplit(".module.", 1)[0] if ".module." in scope else ""
    call = graph.by_id.get(scope)
    if call is None or call.kind != "module":
        return ProviderFacts()
    mapping = call.attrs.get("providers")
    if mapping is None:
        return _provider_of(graph, parent, None) if alias is None else ProviderFacts()
    key = "aws" if alias is None else f"aws.{alias}"
    if not isinstance(mapping, dict) or key not in mapping:
        return ProviderFacts()
    parts = str(mapping[key]).strip().removeprefix("${").removesuffix("}").strip().split(".")
    if parts == ["aws"]:
        return _provider_of(graph, parent, None)
    if len(parts) == 2 and parts[0] == "aws" and parts[1]:
        return _provider_of(graph, parent, parts[1])
    return ProviderFacts()


def _provider_facts(graph: "_Graph", node: "NodeRecord") -> ProviderFacts:
    """Per resource: its `provider` meta-argument, the module mapping and the provider blocks. Anything not
    determinable has no account (so matches against it are POSSIBLE)."""
    memo: dict[str, ProviderFacts] = graph.__dict__.setdefault("_provider_memo", {})
    hit = memo.get(node.id)
    if hit is None:
        ok, alias = _provider_alias(node.attrs.get("provider"))
        hit = memo[node.id] = _provider_of(graph, node.module_path, alias) if ok else ProviderFacts()
    return hit


def _identity(graph: "_Graph", node: "NodeRecord") -> Identity:
    path: str | None = "/"
    if "path" in node.attrs:
        path = _literal(graph, node, "path")
    facts = _provider_facts(graph, node)
    partition, assumed = facts.partition
    return Identity(
        id=node.id, kind=IDENTITY_TYPES[node.type], node=node, name=_literal(graph, node, "name"),
        path=None if path is None else ("" if path == "/" else path.strip("/") + "/"),
        account=facts.account, partition=partition, partition_assumed=assumed,
    )


def _iam_principal_kind(text: str) -> str | None:
    """`role` / `user` when the text is an IAM ARN of one (possibly with wildcards or interpolation), else None."""
    parts = arnmatch.parse_arn(text)
    if parts is None or parts.service != "iam":
        return None
    for kind in ("role", "user"):
        if parts.resource.startswith(kind + "/"):
            return kind
    return None


def arn_to_identity(ag: AccessGraph, arn: str) -> ArnResolution:
    """Role/user ARN -> identities in the graph, through the one matcher, across ALL stacks. A selector that is not
    proven to name exactly one identity (interpolation, an identity with unknown account/path/name, several
    candidates) gives POSSIBLE matches; more than MAX_CANDIDATES possible matches is an overflow (the caller records
    a gap instead of edges)."""
    sel = arnmatch.selector(arn)
    kind = _iam_principal_kind(sel.text)
    if kind is None:
        return ArnResolution()
    found: list[tuple[Identity, Level]] = []
    for ident in ag.identities.values():
        if ident.kind != kind:
            continue
        level = arnmatch.match(sel, ident.target).level
        if level is not Level.NONE:
            found.append((ident, level))
    matches = [ArnMatch(i, lv is not Level.CERTAIN) for i, lv in found]
    return ArnResolution(matches, sum(1 for x in matches if x.possible) > MAX_CANDIDATES)


# ---- effective statements ----

def _unresolved_grant(node: "NodeRecord", why: str) -> Grant:
    stmt = iam.Statement(
        effect="Allow", actions=[], not_actions=[], resources=[], principals=[], conditions={},
        file=node.file, line=node.start_line, source_node=node.id,
        actions_unknown=True, possible=True, unresolved_reason=why,
    )
    return Grant(stmt, node.id, node.file, node.start_line, why)


def _statement_grants(graph: "_Graph", policy: "NodeRecord", anchor: "NodeRecord | None" = None, via: str = "") -> list[Grant]:
    stmts = graph.statements(policy.id)
    if not stmts and "policy" in policy.attrs:
        return [_unresolved_grant(policy, "policy document not resolved")]
    return [Grant(s, s.source_node or policy.id, s.file, s.line, via or policy.id) for s in stmts]


def _managed_grants(att: "NodeRecord", arn: str) -> list[Grant]:
    res = policy_statements_for_arn(arn)
    return [Grant(s, att.id, att.file, att.start_line, f"{arn}", res.approx) for s in res.statements]


def _customer_policies(graph: "_Graph", arn: str) -> list[tuple["NodeRecord", Level]]:
    """aws_iam_policy resources the ARN may name, through the one matcher."""
    sel = arnmatch.selector(arn)
    out: list[tuple["NodeRecord", Level]] = []
    for pol in graph.resources("aws_iam_policy"):
        facts = _provider_facts(graph, pol)
        path = _literal(graph, pol, "path") if "path" in pol.attrs else "/"
        partition, assumed = facts.partition
        target = arnmatch.policy_target(
            facts.account, None if path is None else ("" if path == "/" else path.strip("/") + "/"),
            _literal(graph, pol, "name"), pol.id, partition, assumed)
        level = arnmatch.match(sel, target).level
        if level is not Level.NONE:
            out.append((pol, level))
    return out


def _possible_grants(grants: list[Grant], why: str) -> list[Grant]:
    return [replace(g, statement=replace(g.statement, possible=True, unresolved_reason=g.statement.unresolved_reason or why))
            for g in grants]


def _managed_entry_grants(graph: "_Graph", role: "NodeRecord", item: Any) -> list[Grant]:
    """One managed_policy_arns entry: a reference to an aws_iam_policy, an AWS managed policy ARN, a customer policy
    ARN found in the inventory (through the matcher), or an unresolved grant. Nothing is dropped."""
    refs = [t for t in graph.resolved_refs(role, item) if t.type == "aws_iam_policy"]
    if refs:
        return [g for pol in refs for g in _statement_grants(graph, pol, role, pol.id)]
    res = graph.resolve_value(role, item)
    if res.unresolved or not res.values or not all(isinstance(v, str) for v in res.values):
        return [_unresolved_grant(role, "managed policy ARN not resolved")]
    out: list[Grant] = []
    for arn in (str(v) for v in res.values):
        if _aws_managed_arn(arn) is not None:
            out.extend(_managed_grants(role, arn))
            continue
        hits = _customer_policies(graph, arn)
        if not hits:
            out.extend(_managed_grants(role, arn))  # not in the inventory: an unresolved managed-policy grant
        for pol, level in hits:
            grants = _statement_grants(graph, pol, role, pol.id)
            out.extend(grants if level is Level.CERTAIN else _possible_grants(grants, "managed policy ARN may name this policy"))
    if len(res.values) > 1:
        out = _possible_grants(out, "managed policy ARN has several candidates")
    return out


def _role_embedded_grants(graph: "_Graph", role: "NodeRecord") -> list[Grant]:
    """What a role carries in its own block: managed_policy_arns entries and inline_policy blocks."""
    out: list[Grant] = []
    if "managed_policy_arns" in role.attrs:
        raw = role.attrs["managed_policy_arns"]
        for item in raw if isinstance(raw, list) else [raw]:
            out.extend(_managed_entry_grants(graph, role, item))
    if "inline_policy" in role.attrs:
        raw = role.attrs["inline_policy"]
        for block in raw if isinstance(raw, list) else [raw]:
            stmts = graph.inline_policy_statements(role, block["policy"]) if isinstance(block, dict) and "policy" in block else []
            if not stmts:
                out.append(_unresolved_grant(role, "inline policy document not resolved"))
            out.extend(Grant(st, st.source_node or role.id, st.file, st.line, role.id) for st in stmts)
    return out


def _owners(graph: "_Graph", principals: list["NodeRecord"], ag: AccessGraph) -> list[str]:
    out: list[str] = []
    for p in principals:
        for o in graph.owner_principals(p):
            if o.id in ag.identities and o.id not in out:
                out.append(o.id)
    return out


def _build_grants(graph: "_Graph", ag: AccessGraph) -> None:
    def give(ids: list[str], grants: list[Grant]) -> None:
        for i in ids:
            ag.grants.setdefault(i, []).extend(grants)

    for node in graph.nodes:
        if node.kind != "resource":
            continue
        if node.type in _INLINE_TYPES:
            owners = _owners(graph, graph.direct_principals(node), ag)
            if owners:
                give(owners, _statement_grants(graph, node))
            else:
                ag.gaps.append(Gap(node.id, "policy principal not resolved", node.file, node.start_line, GapQuestion.ARN_UNRESOLVED))
        elif node.type == "aws_iam_role":
            give([node.id], _role_embedded_grants(graph, node))
    by_att: dict[str, list["NodeRecord"]] = {}
    for policy_id, atts in graph._policy_attachments().items():
        for att in atts:
            by_att.setdefault(att.id, []).append(graph.by_id[policy_id])
    for att in graph._attachments():
        owners = _owners(graph, graph.direct_principals(att), ag)
        if not owners:
            ag.gaps.append(Gap(att.id, "attachment principal not resolved", att.file, att.start_line, GapQuestion.ARN_UNRESOLVED))
            continue
        policies = by_att.get(att.id, [])
        grants: list[Grant] = []
        for policy in policies:
            grants.extend(_statement_grants(graph, policy, att, policy.id))
        literals = graph._literal_candidates(att, ("policy_arn",))
        for arn in literals:
            if _aws_managed_arn(arn) is not None:
                grants.extend(_managed_grants(att, arn))
            elif not policies:
                grants.append(_unresolved_grant(att, "policy ARN is not an AWS managed policy; contents not resolved"))
        if not policies and not literals:
            grants.append(_unresolved_grant(att, "attached policy not resolved"))
        give(owners, grants)


# ---- assume-role edges ----

def _operands(stmt: iam.Statement) -> tuple[list[arnmatch.Selector], bool]:
    """The Resource operands of a statement as typed selectors: proven references first, then every resolved
    string, never one instead of the other. The flag says an unresolved remainder exists."""
    sels = [arnmatch.ref_selector(n) for n in dict.fromkeys(stmt.resolved_nodes)]
    sels.extend(arnmatch.selector(r) for r in dict.fromkeys(stmt.resources) if r.strip())
    return sels, stmt.resources_unknown or stmt.not_resources_unknown


def _resource_level_for(stmt: iam.Statement, target: Identity) -> Level:
    sels, unknown = _operands(stmt)
    best = Level.POSSIBLE if unknown or stmt.not_resources else Level.NONE
    for sel in sels:
        best = max(best, arnmatch.match(sel, target.target).level)
    return best


@lru_cache(maxsize=8192)
def _short_id(node_id: str) -> str:
    return safe_inline(node_id, 120)


def _assume_half(grants: list[Grant], target: Identity) -> tuple[Level, Evidence | None]:
    """Does this identity's own policy allow sts:AssumeRole on the target? Best level + evidence."""
    best, ev = Level.NONE, None
    for g in grants:
        if g.scope:  # a resource policy's statement is about its own resource, not about assuming roles
            continue
        cover = statement_covers_action(g.statement, "sts:AssumeRole")
        if cover is Level.NONE:
            continue
        lvl = min(cover, _resource_level_for(g.statement, target))
        if lvl is Level.NONE:
            continue
        if _unresolved(g.statement) or g.statement.conditions:
            lvl = Level.POSSIBLE
        if lvl > best:
            best = lvl
            ev = (g.file, g.line, f"identity policy allows sts:AssumeRole on {_short_id(target.id)}")
    return best, ev


def _trust_pairs(graph: "_Graph", role: "NodeRecord") -> list[tuple[iam.Statement, iam.Statement]]:
    resolved = graph.statements(role.id)
    ctx = iam.make_context(set(graph.by_id), [])
    raw = iam.statements_for_node(role, ctx, graph.by_id)
    if len(raw) != len(resolved):
        raw = [replace(r, principals=[], principals_unknown=True) for r in resolved]
    return list(zip(raw, resolved))


@dataclass(frozen=True)
class _Source:
    kind: str  # any | node | arn | account | unresolved
    possible: bool = False
    identities: tuple[ArnMatch, ...] = ()
    account: str | None = None
    text: str = ""
    overflow: bool = False


def _classify_principal(graph: "_Graph", ag: AccessGraph, role: "NodeRecord", pid: str) -> list[_Source]:
    pid = pid.strip()
    if pid == "*":
        return [_Source("any")]
    ref = _PURE_REF_RE.match(pid)
    if ref:
        targets = [t for t in graph.resolved_refs(role, pid) if t.id in ag.identities and ag.identities[t.id].kind != "group"]
        if targets:
            return [_Source("node", identities=tuple(ArnMatch(ag.identities[t.id], False) for t in targets), text=pid)]
    res = graph.resolve_value(role, pid)
    texts: list[str] | None = None
    multi = False
    if not res.unresolved and res.values and all(isinstance(v, str) for v in res.values):
        texts = [str(v) for v in res.values]
        multi = len(texts) > 1
    elif "${" in pid and pid.startswith("arn:"):
        texts = [pid]
    elif "${" in pid or res.unresolved:
        return [_Source("unresolved", True, text=pid)]
    out: list[_Source] = []
    for text in texts or []:
        text = text.strip()
        parts = arnmatch.parse_arn(text)
        if text == "*":
            out.append(_Source("any", multi))
        elif (parts is not None and parts.service == "iam" and not parts.region and parts.resource == "root") or _ACCOUNT_RE.match(text):
            acct = parts.account if parts is not None else text
            known = bool(_ACCOUNT_RE.match(acct))
            out.append(_Source("account", multi or not known, account=acct if known else None, text=text))
        elif _iam_principal_kind(text) is not None:
            r = arn_to_identity(ag, text)
            if not r.matches and "${" in text:  # an interpolated ARN that names nothing we hold: still some principal
                out.append(_Source("unresolved", True, text=text))
            else:
                out.append(_Source("arn", multi, identities=tuple(r.matches), text=text, overflow=r.overflow))
        else:  # assumed-role / federated-user ARN, unique id, anything else: who it is is not known
            out.append(_Source("unresolved", True, text=text))
    return out


def _trust_level_possible(raw: iam.Statement, res: iam.Statement) -> bool:
    from .exposure import _trust_allows_assume

    clean = replace(res, possible=res.possible and not res.principals_unknown, principals_unknown=False)
    allows, possible = _trust_allows_assume(clean)
    return bool(allows) and bool(
        possible or res.conditions_unknown or res.not_principals_unknown
        or res.not_principals or res.not_principal_arns
    )


def _trust_allows(res: iam.Statement) -> bool:
    from .exposure import _trust_allows_assume

    clean = replace(res, possible=False, principals_unknown=False)
    return _trust_allows_assume(clean)[0]


def _build_edges(graph: "_Graph", ag: AccessGraph) -> None:
    assumers: dict[str, list[Grant]] = {
        i: gs for i, gs in ag.grants.items()
        if ag.identities[i].kind != "group"
        and any(statement_covers_action(g.statement, "sts:AssumeRole") is not Level.NONE for g in gs)
    }
    for role in graph.resources("aws_iam_role"):
        B = ag.identities.get(role.id)
        if B is None:
            continue
        pairs = _trust_pairs(graph, role)
        if not pairs and "assume_role_policy" in role.attrs:
            ag.gaps.append(Gap(B.id, "trust policy not resolved", role.file, role.start_line, GapQuestion.TRUST_UNRESOLVED, B.name or "", B.kind))
            pairs = [(
                iam.Statement("Allow", ["sts:AssumeRole"], [], [], [("AWS", "${unresolved}")], {}, role.file, role.start_line,
                              source_node=role.id, principals_unknown=True, possible=True),
            ) * 2]
        for raw, res in pairs:
            if not _trust_allows(res):
                continue
            tpos = _trust_level_possible(raw, res)
            trust_ev: Evidence = (res.file, res.line, f"trust policy of {_short_id(B.id)} allows sts:AssumeRole")
            sources: list[_Source] = []
            if res.not_principals or res.not_principal_arns or res.not_principals_unknown:
                sources.append(_Source("any", True))
            pairs_raw = [(t, p) for t, p in raw.principals if str(t) in ("AWS", "*")]
            for ptype, pid in pairs_raw:
                sources.extend(_classify_principal(graph, ag, role, pid))
            if raw.principals_unknown and not pairs_raw:
                sources.append(_Source("unresolved", True, text="principal not resolved"))
            for src in sources:
                _apply_source(ag, B, src, tpos, trust_ev, assumers, res)


def _apply_source(ag: AccessGraph, B: Identity, src: _Source, tpos: bool, trust_ev: Evidence,
                  assumers: dict[str, list[Grant]], res: iam.Statement) -> None:
    if src.overflow:
        ag.gaps.append(Gap(B.id, f"trust principal {safe_inline(src.text, 160)} matches more than {MAX_CANDIDATES} identities; all are possible sources", res.file, res.line, GapQuestion.ARN_UNRESOLVED))
    if src.kind in ("node", "arn"):
        for m in src.identities:
            ev = (trust_ev, (res.file, res.line, f"trust names {safe_inline(src.text, 160)}"))
            ag.add_edge(Edge(m.identity.id, B.id, tpos or src.possible or m.possible, ev))
        return
    if src.kind == "unresolved":
        ag.gaps.append(Gap(B.id, f"trust principal unresolved ({safe_inline(src.text, 160)}); any identity that may assume the role is a possible source", res.file, res.line, GapQuestion.TRUST_UNRESOLVED, B.name or "", B.kind))
    for aid, grants in assumers.items():
        A = ag.identities[aid]
        if A.id == B.id:
            continue
        acct_level = Level.CERTAIN
        if src.kind == "account":
            if src.account is None or A.account is None:
                acct_level = Level.POSSIBLE
            elif A.account != src.account:
                continue
        half, half_ev = _assume_half(grants, B)
        if half is Level.NONE or half_ev is None:
            continue
        poss = tpos or src.possible or src.kind == "unresolved" or min(half, acct_level) is Level.POSSIBLE
        ag.add_edge(Edge(A.id, B.id, poss, (trust_ev, half_ev)))


def _is_deny(stmt: iam.Statement) -> bool:
    return not stmt.effect_unknown and stmt.effect.strip().lower() == "deny"


def _decision_actions() -> tuple[str, ...]:
    """Every action the access findings decide on: the escalation catalog, sts:AssumeRole, credential reads."""
    out = {"sts:AssumeRole", DECRYPT_ACTION}
    for e in load_escalation():
        out.update(e.actions)
        out.update(e.requires)
    for reads, _key in CREDENTIAL_SOURCES.values():
        out.update(reads)
    return tuple(sorted(out))


def _actions_may_overlap(allow: iam.Statement, deny: iam.Statement) -> bool:
    return any(
        _action_cover(allow, a) is not Level.NONE and _action_cover(deny, a) is not Level.NONE
        for a in _decision_actions()
    )


def _apply_denies(ag: AccessGraph) -> None:
    """Deny statements are not evaluated, so an Allow whose actions overlap a Deny of the same identity can no
    longer be called confirmed: it becomes possible (never dropped)."""
    for ident, grants in list(ag.grants.items()):
        denies = [g.statement for g in grants if _is_deny(g.statement)]
        if not denies:
            continue
        out: list[Grant] = []
        for g in grants:
            if not _is_deny(g.statement) and any(_actions_may_overlap(g.statement, d) for d in denies):
                reason = g.statement.unresolved_reason or "an overlapping Deny statement is not evaluated"
                g = replace(g, statement=replace(g.statement, possible=True, unresolved_reason=reason))
            out.append(g)
        ag.grants[ident] = out


def build_access_graph(graph: "_Graph") -> AccessGraph:
    ag = AccessGraph()
    for node in graph.nodes:
        if node.kind == "resource" and node.type in IDENTITY_TYPES:
            ag.identities[node.id] = _identity(graph, node)
    _build_grants(graph, ag)
    _build_resource_policy_grants(graph, ag)
    _apply_denies(ag)
    _build_edges(graph, ag)
    _permission_gaps(graph, ag)
    return ag


def cached_access_graph(graph: "_Graph") -> AccessGraph:
    """One access graph per exposure run, shared by ACC001 and ACC002."""
    ag = getattr(graph, "_access_graph", None)
    if ag is None:
        ag = build_access_graph(graph)
        setattr(graph, "_access_graph", ag)
    return ag


# ---- resource policies: grants that name a principal ----

# policy-bearing resource type -> attribute naming the resource it protects (None: the policy's own node)
RESOURCE_POLICIES: dict[str, str | None] = {"aws_s3_bucket_policy": "bucket", "aws_kms_key": None}


def _policy_owner(graph: "_Graph", node: "NodeRecord") -> "NodeRecord | None":
    attr = RESOURCE_POLICIES[node.type]
    if attr is None:
        return node
    targets = graph.resolved_targets(node, (attr,))
    return targets[0] if len(targets) == 1 else None


def _protected_targets(graph: "_Graph", node: "NodeRecord", owner: "NodeRecord") -> list[arnmatch.Target]:
    facts = _provider_facts(graph, owner)
    partition, assumed = facts.partition
    if node.type == "aws_s3_bucket_policy":
        return arnmatch.bucket_targets(_literal(graph, owner, "bucket"), owner.id, partition, assumed)
    return [arnmatch.kms_key_target(facts.account, facts.region, owner.id, None, partition, assumed)]


def _identities_of(ag: AccessGraph, src: _Source) -> list[ArnMatch]:
    """Who a Deny's principal reaches: named identities, or every identity when it is `*` / an account / unresolved."""
    if src.kind in ("node", "arn"):
        return list(src.identities)
    return [ArnMatch(i, True) for i in ag.identities.values()
            if i.kind != "group" and (src.kind != "account" or src.account is None or i.account in (None, src.account))]


def _build_resource_policy_grants(graph: "_Graph", ag: AccessGraph) -> None:
    """Statements of bucket/key policies that name a principal become extra grants of that identity, scoped to the
    protected resource: the statement stays whole (effect, actions, Resource, NotResource, conditions), so a Deny
    still reads as a Deny. Account-root and wildcard principals add nothing to an Allow (they still need the identity
    half, which is already counted); an ARN that cannot be pinned to one identity grants its candidates as POSSIBLE."""
    for node in graph.nodes:
        if node.kind != "resource" or node.type not in RESOURCE_POLICIES:
            continue
        owner = _policy_owner(graph, node)
        pairs = _trust_pairs(graph, node)
        if owner is None or (not pairs and "policy" in node.attrs):
            is_bucket = node.type == "aws_s3_bucket_policy"
            bucket = (_literal(graph, owner, "bucket") if owner is not None else None) or _literal(graph, node, "bucket") if is_bucket else None
            ag.gaps.append(Gap(node.id, "resource policy not resolved", node.file, node.start_line,
                               GapQuestion.RESOURCE_POLICY_UNRESOLVED, bucket or "", "bucket" if is_bucket else "key", True,
                               _provider_facts(graph, node).account or ""))
        targets = _protected_targets(graph, node, owner) if owner is not None else []
        for raw, stmt in pairs:
            is_deny = _is_deny(stmt)
            if _effect_level(stmt) is Level.NONE and not is_deny:
                continue
            scope = _scope_level(stmt, targets) if owner is not None else Level.POSSIBLE
            if scope is Level.NONE:
                continue  # its Resource names something else: proven not to apply to the protected resource
            pids = [pid for t, pid in raw.principals if str(t) in ("AWS", "*")]
            if raw.principals_unknown and not pids:
                ag.gaps.append(Gap(node.id, "resource policy principal not resolved", stmt.file, stmt.line, GapQuestion.ARN_UNRESOLVED))
            for pid in pids:
                for src in _classify_principal(graph, ag, node, pid):
                    if src.kind == "unresolved":
                        ag.gaps.append(Gap(node.id, f"resource policy principal unresolved ({safe_inline(src.text, 160)})", stmt.file, stmt.line, GapQuestion.ARN_UNRESOLVED))
                    if src.overflow:
                        ag.gaps.append(Gap(node.id, f"resource policy principal {safe_inline(src.text, 160)} matches more than {MAX_CANDIDATES} identities", stmt.file, stmt.line, GapQuestion.ARN_UNRESOLVED))
                    for m in (_identities_of(ag, src) if is_deny else src.identities):
                        poss = src.possible or m.possible or stmt.principals_unknown or raw.principals_unknown or owner is None
                        g = Grant(replace(stmt, possible=stmt.possible or poss), node.id, stmt.file, stmt.line, node.id,
                                  scope=owner.id if owner else "", scope_possible=scope is Level.POSSIBLE)
                        ag.grants.setdefault(m.identity.id, []).append(g)


# ---- reach ----

@dataclass
class Reach:
    paths: dict[str, tuple[Edge, ...]]
    truncated: bool = False


def reach(ag: AccessGraph, start: str) -> Reach:
    """Memoised per start (the edge set is fixed once the graph is built; add_edge clears the memo)."""
    hit = ag._reach.get(start)
    if hit is None:
        hit = ag._reach[start] = _reach(ag, start)
    return hit


def _reach(ag: AccessGraph, start: str) -> Reach:
    """Dijkstra over assume edges keyed by (possible hops, depth). Edges past MAX_DEPTH are followed but forced
    possible, and the start is flagged truncated (a gap)."""
    best: dict[str, tuple[int, int]] = {start: (0, 0)}
    paths: dict[str, tuple[Edge, ...]] = {start: ()}
    heap: list[tuple[int, int, str]] = [(0, 0, start)]
    truncated = False
    while heap:
        poss, depth, node = heapq.heappop(heap)
        if best.get(node) != (poss, depth):
            continue
        for edge in ag.edges.get(node, ()):
            over = depth + 1 > MAX_DEPTH
            truncated = truncated or over
            key = (poss + (1 if edge.possible or over else 0), depth + 1)
            if edge.dst not in best or key < best[edge.dst]:
                best[edge.dst] = key
                e = replace(edge, possible=True) if over and not edge.possible else edge
                paths[edge.dst] = paths[node] + (e,)
                heapq.heappush(heap, (key[0], key[1], edge.dst))
    return Reach(paths, truncated)


# ---- ACC001 ----

@dataclass(frozen=True)
class HopSpec:
    node: str
    file: str
    line: int
    why: str


@dataclass(frozen=True)
class EscalationResult:
    identity: Identity
    entry: EscalationEntry
    path: tuple[HopSpec, ...]
    possible: bool
    gaps: tuple[dict[str, Any], ...] = ()


def _identity_matches(ag: AccessGraph, ident_id: str, catalog: tuple[EscalationEntry, ...]
                      ) -> dict[str, tuple[Level, tuple[Grant, ...], tuple[str, ...]]]:
    grants = ag.grants.get(ident_id, [])
    out: dict[str, tuple[Level, tuple[Grant, ...], tuple[str, ...]]] = {}
    for entry in catalog:
        best: tuple[Level, tuple[Grant, ...], tuple[str, ...]] | None = None
        for g in grants:
            m = explain(entry, g.statement)
            level = min(m.level, Level.POSSIBLE) if g.scope else m.level  # `Resource: *` there means that one resource
            if level is not Level.NONE and (best is None or level > best[0]):
                best = (level, (g,), m.matched_actions)
        if best is None and entry.requires:
            composed = _compose(entry, grants)
            if composed is not None:
                best = composed
        if best is not None:
            out[entry.id] = best
    return out


def _compose(entry: EscalationEntry, grants: list[Grant]) -> tuple[Level, tuple[Grant, ...], tuple[str, ...]] | None:
    """requires/actions satisfied by different statements of one identity: POSSIBLE (resource scoping unchecked)."""
    chosen: list[Grant] = []
    for req in entry.requires:
        hit = next((g for g in grants if statement_covers_action(g.statement, req) is not Level.NONE), None)
        if hit is None:
            return None
        chosen.append(hit)
    for action in entry.actions:
        hit = next((g for g in grants if statement_covers_action(g.statement, action) is not Level.NONE), None)
        if hit is not None:
            return Level.POSSIBLE, tuple(chosen + [hit]), (action,)
    return None


def escalation_results(graph: "_Graph") -> list[EscalationResult]:
    ag = cached_access_graph(graph)
    catalog = load_escalation()
    for gap in ag.gaps:
        node = graph.by_id.get(gap.identity)
        if node is not None and not gap.quiet:
            graph.note_unknown(node, f"access graph: {gap.why}", gap.line or None)
    matches = {i: _identity_matches(ag, i, catalog) for i in ag.identities}
    results: list[EscalationResult] = []
    for aid, ident in ag.identities.items():
        rc = reach(ag, aid)
        if rc.truncated:
            graph.note_unknown(ident.node, f"access graph: assume-role reach exceeds depth {MAX_DEPTH}; results beyond it are possible")
        for entry in catalog:
            cands: list[tuple[tuple[bool, int], str, tuple[Edge, ...], tuple[Level, tuple[Grant, ...], tuple[str, ...]]]] = []
            for rid, path in rc.paths.items():
                hit = matches[rid].get(entry.id)
                if hit is None:
                    continue
                poss = hit[0] is Level.POSSIBLE or any(e.possible for e in path)
                cands.append(((poss, len(path)), rid, path, hit))
            if not cands:
                continue
            key, rid, path, hit = min(cands, key=lambda c: c[0])
            hops = _hops(ag, ident, entry, rid, path, hit)
            touched = {ident.id, rid} | {h.node for h in hops}
            results.append(EscalationResult(ident, entry, hops, key[0], gaps_touching(graph, touched)))
    return results


def _hops(ag: AccessGraph, ident: Identity, entry: EscalationEntry, rid: str, path: tuple[Edge, ...],
          hit: tuple[Level, tuple[Grant, ...], tuple[str, ...]]) -> tuple[HopSpec, ...]:
    node = ident.node
    hops = [HopSpec(ident.id, node.file, node.start_line,
                    f"{ident.kind} {safe_inline(ident.id, 120)} can escalate privileges: {safe_inline(entry.title, 120)} ({entry.id})")]
    for edge in path:
        for file, line, why in edge.evidence:
            hops.append(HopSpec(edge.dst, file, line, why + (" (possible)" if edge.possible else "")))
    for g in hit[1]:
        acts = ",".join(safe_inline(a, 60) for a in (g.statement.actions or hit[2]))
        why = f"{safe_inline(rid, 120)} policy allows {acts}"
        if g.statement.resources:
            why += f" on {safe_inline(','.join(g.statement.resources), 160)}"
        if g.via and g.via != g.node_id:
            why += f" (via {safe_inline(g.via, 160)})"
        if g.statement.unresolved_reason:
            why += f" (worst case: {safe_inline(g.statement.unresolved_reason, 160)})"
        hops.append(HopSpec(g.node_id, g.file, g.line, why))
    return tuple(hops)


# ---- ACC002: workload -> role -> credentials with broader access ----

# workload type -> attributes that link it to its role (directly, or through an instance profile).
# One row per workload type; ECS/EKS/OIDC are later rows.
WORKLOAD_LINKS: dict[str, tuple[str, ...]] = {
    "aws_instance": ("iam_instance_profile", "role"),
    "aws_launch_template": ("iam_instance_profile", "role"),
    "aws_launch_configuration": ("iam_instance_profile", "role"),
    "aws_lambda_function": ("iam_instance_profile", "role"),
}

# stored-credential source type -> (read actions, attribute naming its customer key)
CREDENTIAL_SOURCES: dict[str, tuple[tuple[str, ...], str]] = {
    "aws_secretsmanager_secret": (("secretsmanager:GetSecretValue",), "kms_key_id"),
    "aws_ssm_parameter": (("ssm:GetParameter", "ssm:GetParameters"), "key_id"),
}
DECRYPT_ACTION = "kms:Decrypt"
_AWS_KEY_RE = re.compile(r"^(alias/)?aws/", re.I)

TIERS = {"escalation": 0, "sensitive": 1, "account": 2, "other": 3}
MAX_ADD_HOPS = 5


def rank_tier(tier: str) -> int:
    return TIERS[tier]


@dataclass(frozen=True)
class Entry:
    """One (resource, action) an identity is granted. possible: the statement behind it is unresolved."""
    resource: str
    action: str
    possible: bool
    grant: Grant | None = field(default=None, compare=False)
    is_ref: bool = False  # `resource` is a graph node id, not ARN text


@dataclass(frozen=True)
class Add:
    tier: str
    what: str
    resource: str
    possible: bool = False
    grant: Grant | None = field(default=None, compare=False)


@dataclass(frozen=True)
class CredHop:
    node: "NodeRecord"
    possible: bool
    grant: Grant | None = field(default=None, compare=False)


@dataclass
class IdentityReach:
    resources: list[Entry]
    escalations: dict[str, Level]
    credential_hops: dict[str, CredHop]

    @property
    def has_possible(self) -> bool:
        return (any(e.possible for e in self.resources) or Level.POSSIBLE in self.escalations.values()
                or any(h.possible for h in self.credential_hops.values()))


def rank_adds(adds: list[Add]) -> list[Add]:
    return sorted(adds, key=lambda a: (TIERS[a.tier], a.resource, a.what))


def _entries(ag: AccessGraph, ident_id: str) -> list[Entry]:
    out: list[Entry] = []
    for g in ag.grants.get(ident_id, []):
        s = g.statement
        if _effect_level(s) is Level.NONE:
            continue
        if _unresolved(s) and (s.actions_unknown or s.effect_unknown or not s.actions and not s.not_actions):
            out.append(Entry("?", "?", True, g))
            continue
        res_poss = _unresolved(s) or g.approx or bool(s.not_resources)
        if g.scope:  # a resource policy's statement reaches the resource it is attached to, and nothing else
            keys: list[tuple[str, bool]] = [(g.scope, True)]
            res_poss = res_poss or g.scope_possible
        else:
            sels, unknown = _operands(s)
            keys = [(x.ref, True) if x.kind is arnmatch.SelKind.REF else (x.text, False) for x in sels]
            if unknown or not keys:
                keys.append(("?", False))
                res_poss = True
        for key, is_ref in dict.fromkeys(keys):
            for action in s.actions or ["notaction:" + ",".join(s.not_actions)]:
                out.append(Entry(key, action, res_poss or not s.actions or key == "?", g, is_ref))
    return out


def entry_status(entry: Entry, against: list[Entry]) -> str:
    """How `entry` stands against the entries of another identity: `covered` (proven inside one of them), `lacks`
    (proven: a concrete (action, resource) it allows that no entry of the other identity can match) or `unknown`.
    Only proven facts subtract anything; a spelling comparison of two wildcards never does."""
    if entry.possible or entry.resource == "?" or entry.action == "?" or entry.action.startswith("notaction:"):
        return "unknown"
    ref = entry.is_ref
    for a in against:
        if a.possible or a.action.startswith("notaction:") or a.resource == "?":
            continue
        res_ok = (a.is_ref and ref and a.resource == entry.resource) or (
            not a.is_ref and not ref and arnmatch.contains(a.resource, entry.resource))
        if not a.is_ref and ref and a.resource.strip() == "*":
            res_ok = True
        if res_ok and arnmatch.contains(a.action, entry.action, fold=True):
            return "covered"
    w_act = arnmatch.witness(entry.action, fold=True)
    w_res = ("\ue013" + entry.resource) if ref else arnmatch.witness(entry.resource)
    for a in against:
        if a.possible or a.resource == "?" or a.action in ("?",) or a.action.startswith("notaction:"):
            return "unknown"
        res_hit = (a.is_ref and ref and a.resource == entry.resource) or (
            not a.is_ref and arnmatch.wild_match(a.resource, w_res))
        if res_hit and arnmatch.wild_match(a.action, w_act, fold=True):
            return "unknown"
    return "lacks"


def _targets_of(graph: "_Graph", node: "NodeRecord") -> list[arnmatch.Target]:
    """Facts about a credential source or key as ARN targets, built once from the node and its provider."""
    facts = _provider_facts(graph, node)
    partition, assumed = facts.partition
    name = _literal(graph, node, "name")
    if node.type == "aws_secretsmanager_secret":
        return arnmatch.secret_targets(name, facts.account, facts.region, node.id, partition, assumed)
    if node.type == "aws_ssm_parameter":
        return [arnmatch.ssm_target(name, facts.account, facts.region, node.id, partition, assumed)]
    return [arnmatch.kms_key_target(facts.account, facts.region, node.id, None, partition, assumed)]


def _scope_level(stmt: iam.Statement, targets: list[arnmatch.Target]) -> Level:
    """How well the statement's Resource names the target: every operand through the one matcher."""
    sels, unknown = _operands(stmt)
    best = Level.POSSIBLE if unknown or stmt.not_resources else Level.NONE
    if not sels and not unknown and stmt.actions_unknown:
        best = Level.POSSIBLE
    for sel in sels:
        best = max(best, arnmatch.match(sel, targets).level)
    return best


def _covering(graph: "_Graph", ag: AccessGraph, ident_id: str, node: "NodeRecord", actions: tuple[str, ...]
              ) -> tuple[Level, Grant | None]:
    targets = _targets_of(graph, node)
    best: tuple[Level, Grant | None] = (Level.NONE, None)
    for g in ag.grants.get(ident_id, []):
        s = g.statement
        act = max((statement_covers_action(s, a) for a in actions), default=Level.NONE)
        if act is Level.NONE:
            continue
        if g.scope:
            res = Level.NONE if g.scope != node.id else (Level.POSSIBLE if g.scope_possible else Level.CERTAIN)
        else:
            res = _scope_level(s, targets)
        lvl = min(act, res)
        if lvl is not Level.NONE and (_unresolved(s) or g.approx):
            lvl = Level.POSSIBLE
        if lvl > best[0]:
            best = (lvl, g)
    return best


def _credential_hops(graph: "_Graph", ag: AccessGraph, ident_id: str) -> dict[str, CredHop]:
    out: dict[str, CredHop] = {}
    for node in graph.nodes:
        spec = CREDENTIAL_SOURCES.get(node.type) if node.kind == "resource" else None
        if spec is None:
            continue
        actions, key_attr = spec
        lvl, grant = _covering(graph, ag, ident_id, node, actions)
        if lvl is Level.NONE:
            continue
        if key_attr in node.attrs:
            key = _literal(graph, node, key_attr)
            keys = graph.resolved_targets(node, (key_attr,))
            if keys:
                dec = max((_covering(graph, ag, ident_id, k, (DECRYPT_ACTION,))[0] for k in keys), default=Level.NONE)
                if dec is Level.NONE:
                    continue
                lvl = min(lvl, dec)
            elif key is None:
                lvl = Level.POSSIBLE  # customer key not resolved: decrypt rights unknown
            elif not _AWS_KEY_RE.match(key):
                lvl = min(lvl, Level.POSSIBLE)
        out[node.id] = CredHop(node, lvl is Level.POSSIBLE, grant)
    return out


def identity_reach(graph: "_Graph", ag: AccessGraph, ident_id: str) -> IdentityReach:
    """What an identity can touch by its own statements (inline, attached, managed, resource policies): resource
    entries, escalation catalog ids hit, and stored credentials it can read (a hop, never followed further)."""
    catalog = load_escalation()
    esc = {eid: lvl for eid, (lvl, _g, _a) in _identity_matches(ag, ident_id, catalog).items()}
    return IdentityReach(_entries(ag, ident_id), esc, _credential_hops(graph, ag, ident_id))


def workloads_for_role(graph: "_Graph", role: "NodeRecord") -> list["NodeRecord"]:
    carriers = {role.id} | {p.id for p in graph.profiles_for_role(role)}
    out: list["NodeRecord"] = []
    for node in graph.nodes:
        attrs = WORKLOAD_LINKS.get(node.type) if node.kind == "resource" else None
        if attrs is None:
            continue
        if any(t.id in carriers for t in graph.resolved_targets(node, attrs)):
            out.append(node)
    return out


def _sensitive_ids(graph: "_Graph") -> frozenset[str]:
    """Resources the sensitivity closure found secret attributes on; sensitivity.compute alone decides."""
    cached = getattr(graph, "_sensitive_ids", None)
    if cached is None:
        from . import sensitivity

        closure = sensitivity.compute(list(graph.nodes))
        cached = frozenset(i for i, attrs in closure.secret_attrs.items() if attrs)
        setattr(graph, "_sensitive_ids", cached)
    return cached


def _compute_adds(graph: "_Graph", A: Identity, B: Identity, rA: IdentityReach, rB: IdentityReach
                  ) -> list[Add]:
    """What B reaches that A is shown not to. A capability (an escalation id, a credential source) counts when A
    does not have it; an (action, resource) entry counts unless it is proven inside one of A's, and reads possible
    when that cannot be decided. A source whose capability is only possible does not prove a lack either."""
    cross = A.account is not None and B.account is not None and A.account != B.account
    sensitive = _sensitive_ids(graph)
    adds: list[Add] = []
    for eid, lvl in rB.escalations.items():
        have = rA.escalations.get(eid)
        if have is None:
            adds.append(Add("escalation", eid, B.id, lvl is Level.POSSIBLE))
        elif have is Level.POSSIBLE and lvl is Level.CERTAIN:
            adds.append(Add("escalation", eid, B.id, True))
    for nid, hop in rB.credential_hops.items():
        have_hop = rA.credential_hops.get(nid)
        if have_hop is None or (have_hop.possible and not hop.possible):
            adds.append(Add("sensitive", f"can obtain stored credentials in {safe_inline(nid, 120)}", nid,
                            hop.possible or have_hop is not None, hop.grant))
    seen: set[tuple[str, str]] = set()
    for e in rB.resources:
        if (e.resource, e.action) in seen:
            continue
        status = entry_status(e, rA.resources)
        if status == "covered":
            continue
        seen.add((e.resource, e.action))
        tier = "sensitive" if e.resource in sensitive else "account" if cross else "other"
        adds.append(Add(tier, f"{safe_inline(e.action, 80)} on {safe_inline(e.resource, 160)}", e.resource,
                        e.possible or status == "unknown", e.grant))
    return rank_adds(adds)


@dataclass(frozen=True)
class Acc002Result:
    workload: "NodeRecord"
    path: tuple[HopSpec, ...]
    possible: bool
    payload: dict[str, Any]


def _add_hop(add: Add, who: str, fallback: "NodeRecord") -> HopSpec:
    g = add.grant
    node, file, line = (g.node_id, g.file, g.line) if g else (fallback.id, fallback.file, fallback.start_line)
    return HopSpec(node, file, line, f"{safe_inline(who, 120)} adds [{add.tier}] {add.what}" + (" (possible)" if add.possible else ""))


def acc002_results(graph: "_Graph") -> list[Acc002Result]:
    ag = cached_access_graph(graph)
    out: list[Acc002Result] = []
    reaches: dict[str, IdentityReach] = {}

    def get(i: str) -> IdentityReach:
        if i not in reaches:
            reaches[i] = identity_reach(graph, ag, i)
        return reaches[i]

    for aid, A in ag.identities.items():
        if A.kind != "role":
            continue
        workloads = workloads_for_role(graph, A.node)
        if not workloads:
            continue
        rA = get(aid)
        rc = reach(ag, aid)
        for W in workloads:
            w_hop = HopSpec(W.id, W.file, W.start_line, f"{safe_inline(W.type, 60)} {safe_inline(W.id, 120)} runs as {safe_inline(aid, 120)}")
            if rA.credential_hops:
                hops = sorted(rA.credential_hops.values(), key=lambda h: h.node.id)
                path = [w_hop] + [HopSpec(h.node.id, h.node.file, h.node.start_line,
                                          f"{safe_inline(aid, 120)} can obtain stored credentials in {safe_inline(h.node.id, 120)}"
                                          + (" (possible)" if h.possible else ""))
                                  for h in hops]
                out.append(Acc002Result(W, tuple(path), True, {
                    "rank_key": f"{TIERS['sensitive']}|{W.id}|{aid}", "target": aid, "target_account": A.account,
                    "adds": [], "credential_hops": [h.node.id for h in hops],
                    "gaps": list(gaps_touching(graph, {aid, W.id} | {h.node.id for h in hops}))}))
            for bid, edges in rc.paths.items():
                B = ag.identities.get(bid)
                if B is None or bid == aid:
                    continue
                rB = get(bid)
                adds = _compute_adds(graph, A, B, rA, rB)
                path_poss = any(e.possible for e in edges)
                unsure = rA.has_possible or rB.has_possible or path_poss or rc.truncated
                if not adds and not unsure:
                    continue
                path = [w_hop]
                for edge in edges:
                    for file, line, why in edge.evidence:
                        path.append(HopSpec(edge.dst, file, line, why + (" (possible)" if edge.possible else "")))
                path.extend(_add_hop(a, bid, B.node) for a in adds[:MAX_ADD_HOPS])
                if not adds:
                    path.append(HopSpec(bid, B.node.file, B.node.start_line, f"{safe_inline(bid, 120)} may add access; policies not fully resolved"))
                best = TIERS[adds[0].tier] if adds else TIERS["other"]
                out.append(Acc002Result(W, tuple(path), unsure or any(a.possible for a in adds), {
                    "rank_key": f"{best}|{W.id}|{bid}", "target": bid, "target_account": B.account,
                    "adds": [{"tier": a.tier, "what": a.what, "resource": a.resource, "possible": a.possible} for a in adds],
                    "credential_hops": sorted(rB.credential_hops),
                    "gaps": list(gaps_touching(graph, {aid, bid, W.id} | {h.node for h in path}))}))
    return out


def narrow_acc002(findings: list[Any], prod_accounts: set[str]) -> list[Any]:
    """--prod: keep ACC002 findings whose target identity is in a named account (or whose account is unknown);
    every other rule is untouched."""
    return [
        f for f in findings
        if f.rule_id != "ACC002" or f.access is None
        or f.access.get("target_account") is None or f.access["target_account"] in prod_accounts
    ]


# ---- gap records: what could not be resolved, the one read-only command that would settle it, and how much it matters ----

_NAME_RE = re.compile(r"[\w+=,.@-]{1,64}", re.ASCII)
_ARN_VALUE_RE = re.compile(r"arn:aws[a-z-]*:(?:iam|kms|s3)::?\d{0,12}:[\w+=,./@:-]+", re.ASCII)
_BUCKET_RE = re.compile(r"[a-z0-9.-]{3,63}", re.ASCII)
_KEY_ID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|alias/[\w/+=,.@-]{1,250}", re.ASCII)

# question -> kind -> (fixed argv prefix, value regex); the value is always the last argv element
_TEMPLATES: dict[GapQuestion, dict[str, tuple[tuple[str, ...], re.Pattern[str], tuple[str, ...]]]] = {
    GapQuestion.TRUST_UNRESOLVED: {
        "role": (("aws", "iam", "get-role", "--role-name"), _NAME_RE, ()),
    },
    GapQuestion.PERMISSION_UNRESOLVED: {
        "role": (("aws", "iam", "list-attached-role-policies", "--role-name"), _NAME_RE, ()),
        "user": (("aws", "iam", "list-attached-user-policies", "--user-name"), _NAME_RE, ()),
    },
    GapQuestion.MANAGED_POLICY_UNKNOWN: {
        "": (("aws", "iam", "get-policy", "--policy-arn"), _ARN_VALUE_RE, ()),
    },
    GapQuestion.RESOURCE_POLICY_UNRESOLVED: {
        "bucket": (("aws", "s3api", "get-bucket-policy", "--bucket"), _BUCKET_RE, ()),
        "key": (("aws", "kms", "get-key-policy", "--key-id"), _KEY_ID_RE, ("--policy-name", "default")),
    },
}

_NO_COMMAND = {
    GapQuestion.ARN_UNRESOLVED: "which identity an ARN names cannot be asked of AWS; pin the ARN or the reference in the code",
    GapQuestion.CHAIN_TRUNCATED: "a longer assume-role chain has no single question; review the roles along the chain",
}


def gap_cmd(question: GapQuestion, value: str, kind: str = "", account: str = "") -> tuple[str, ...] | None:
    """The only place a settle command is built: fixed argv template, one substituted value that must full-match an
    anchored pattern. Anything else (empty, leading '-', URL, space, shell syntax, endpoint override) is None.
    A bucket is named by the code's author, who may own it: the command is only built when the account that should
    own it is known, and it pins that owner so a bucket owned by someone else is refused, not queried."""
    template = _TEMPLATES.get(question, {}).get(kind if kind in _TEMPLATES.get(question, {}) else "")
    if template is None:
        return None
    prefix, pattern, suffix = template
    if not isinstance(value, str) or value.startswith("-") or pattern.fullmatch(value) is None:  # pyright: ignore[reportUnnecessaryIsInstance]
        return None
    if question is GapQuestion.RESOURCE_POLICY_UNRESOLVED and kind == "bucket":
        if not isinstance(account, str) or not _ACCOUNT_RE.fullmatch(account):  # pyright: ignore[reportUnnecessaryIsInstance]
            return None
        suffix = ("--expected-bucket-owner", account)
    return prefix + (value,) + suffix


def _no_cmd_reason(question: GapQuestion, value: str, kind: str, account: str = "") -> str:
    if question in _NO_COMMAND:
        return _NO_COMMAND[question]
    if kind not in _TEMPLATES.get(question, {}) and "" not in _TEMPLATES.get(question, {}):
        return f"no read-only command applies to a {safe_inline(kind or 'unknown', 20)} here"
    if not value:
        return "the name is not a literal in the code (known only after apply); read it from the plan or state first"
    if question is GapQuestion.RESOURCE_POLICY_UNRESOLVED and kind == "bucket" and not account:
        return "the bucket owner is unknown (no account in the code), so a read could reach a bucket someone else owns; find the owning account first"
    return f"the value {safe_inline(value, 80)} is not a plain AWS name, so no command is built from it"


_NEEDED = {
    GapQuestion.TRUST_UNRESOLVED: "the role's trust policy (who may assume it)",
    GapQuestion.PERMISSION_UNRESOLVED: "the policies attached to the identity (what it may do)",
    GapQuestion.MANAGED_POLICY_UNKNOWN: "the managed policy's current document",
    GapQuestion.ARN_UNRESOLVED: "which identity the ARN or reference names",
    GapQuestion.CHAIN_TRUNCATED: "the roles beyond the depth limit",
    GapQuestion.RESOURCE_POLICY_UNRESOLVED: "the resource policy of the bucket or key",
}
QUESTION_ORDER = {q: i for i, q in enumerate(GapQuestion)}


@dataclass(frozen=True)
class GapRecord:
    resource: str
    question: GapQuestion
    why_unresolved: str
    evidence_needed: str
    settle_cmd: tuple[str, ...] | None
    file: str
    line: int
    on_path: bool
    rank_key: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource": safe_inline(self.resource, 160), "question": self.question.value,
            "why_unresolved": safe_inline(self.why_unresolved, 240), "evidence_needed": safe_inline(self.evidence_needed, 400),
            "settle_cmd": [safe_inline(a, 300) for a in self.settle_cmd] if self.settle_cmd else None,
            "file": safe_inline(self.file, 300), "line": self.line, "on_path": self.on_path, "rank_key": safe_inline(self.rank_key, 400),
        }


def _permission_gaps(graph: "_Graph", ag: AccessGraph) -> None:
    """Identities whose effective statements are unresolved or reference a policy the built-in table cannot read."""
    seen: set[tuple[str, GapQuestion, str]] = set()

    def add(ident: Identity, q: GapQuestion, why: str, g: Grant, value: str, kind: str) -> None:
        key = (ident.id, q, value)
        if key not in seen:
            seen.add(key)
            ag.gaps.append(Gap(ident.id, why, g.file, g.line, q, value, kind, True))

    for iid, grants in ag.grants.items():
        ident = ag.identities.get(iid)
        if ident is None:
            continue
        for g in grants:
            s = g.statement
            if s.file.startswith("managed-policy:"):
                add(ident, GapQuestion.MANAGED_POLICY_UNKNOWN, s.unresolved_reason or "managed policy not resolved", g, s.file[len("managed-policy:"):], "")
            elif s.unresolved_reason.startswith("policy ARN is not an AWS managed"):
                node = graph.by_id.get(g.node_id)
                arns = [a for a in graph._literal_candidates(node, ("policy_arn",)) if _aws_managed_arn(a) is None] if node else []  # pyright: ignore[reportPrivateUsage]
                for arn in arns or [""]:
                    add(ident, GapQuestion.MANAGED_POLICY_UNKNOWN, s.unresolved_reason, g, arn, "")
            elif _unresolved(s) and not s.file.startswith("aws-managed:"):
                add(ident, GapQuestion.PERMISSION_UNRESOLVED, s.unresolved_reason or "policy statement not fully resolved", g, ident.name or "", ident.kind)


def _on_path_ids(graph: "_Graph", ag: AccessGraph) -> tuple[set[str], dict[str, "Reach"]]:
    """Identities on a reach path that ends at an escalation, a sensitive resource or credentials, or an account crossing."""
    sensitive = _sensitive_ids(graph)
    interesting: set[str] = set()
    for i in ag.identities:
        r = identity_reach(graph, ag, i)
        if r.escalations or r.credential_hops or any(e.resource in sensitive for e in r.resources):
            interesting.add(i)
    out = set(interesting)
    reaches: dict[str, Reach] = {}
    for aid, A in ag.identities.items():
        rc = reaches[aid] = reach(ag, aid)
        for bid, edges in rc.paths.items():
            B = ag.identities.get(bid)
            if B is None or bid == aid:
                continue
            crossing = A.account is not None and B.account is not None and A.account != B.account
            if bid in interesting or crossing:
                out.add(aid)
                out.update(e.dst for e in edges)
    return out, reaches


def _record(graph: "_Graph", gap: Gap, on_path: bool) -> GapRecord:
    q = gap.question or GapQuestion.ARN_UNRESOLVED
    cmd = gap_cmd(q, gap.value, gap.kind, gap.account)
    needed = _NEEDED[q]
    if cmd is not None:
        evidence = f"{needed}: run {' '.join(cmd)} and compare it with the code"
    else:
        evidence = f"{needed}: {_no_cmd_reason(q, gap.value, gap.kind, gap.account)}"
    return GapRecord(
        gap.identity, q, gap.why, evidence, cmd, gap.file, gap.line, on_path,
        f"{0 if on_path else 1}|{QUESTION_ORDER[q]:02d}|{gap.identity}|{gap.line}",
    )


def gap_records(graph: "_Graph") -> list[GapRecord]:
    """Every unresolved question of the access graph as a typed record, on-path gaps first. Cached per run."""
    cached = getattr(graph, "_gap_records", None)
    if cached is not None:
        return cached
    ag = cached_access_graph(graph)
    gaps = list(ag.gaps)
    if not gaps and not ag.identities:
        setattr(graph, "_gap_records", [])
        return []
    on_path, reaches = _on_path_ids(graph, ag)
    for aid, rc in reaches.items():
        if rc.truncated:
            ident = ag.identities[aid]
            gaps.append(Gap(aid, f"assume-role chain exceeds depth {MAX_DEPTH}", ident.node.file, ident.node.start_line,
                            GapQuestion.CHAIN_TRUNCATED, "", ident.kind, True))
    sensitive = _sensitive_ids(graph)
    records: dict[tuple[str, GapQuestion, str], GapRecord] = {}
    for gap in gaps:
        rec = _record(graph, gap, gap.identity in on_path or gap.identity in sensitive)
        records.setdefault((rec.resource, rec.question, gap.value), rec)  # one question per resource and value
    out = sorted(records.values(), key=lambda r: (r.rank_key, r.file, r.why_unresolved))
    setattr(graph, "_gap_records", out)
    return out


def gaps_touching(graph: "_Graph", node_ids: set[str]) -> tuple[dict[str, Any], ...]:
    """Gap records whose resource is one of the nodes a finding's path runs through."""
    return tuple(r.to_dict() for r in gap_records(graph) if r.resource in node_ids)


# ---- PR reach growth (delta) ----

@dataclass(frozen=True)
class GrowthItem:
    """One thing an identity (or workload) can reach in head that it could not in base."""
    identity: str
    kind: str  # escalation | credential | resource | can_assume | identity
    tier: str  # escalation | sensitive | account | other; anything but "other" widens
    what: str
    resource: str = ""
    possible: bool = False
    is_ref: bool = False  # `resource` is a graph node id

    @property
    def widens(self) -> bool:
        return self.tier != "other"

    def to_dict(self) -> dict[str, Any]:
        return {"identity": self.identity, "kind": self.kind, "tier": self.tier, "what": self.what,
                "resource": self.resource, "possible": self.possible}


def _cross_account(a: Identity, b: Identity) -> bool:
    return a.account is not None and b.account is not None and a.account != b.account


def _growth_items(graph: "_Graph") -> tuple[dict[tuple[str, ...], GrowthItem], dict[str, list[Entry]]]:
    ag = cached_access_graph(graph)
    sensitive = _sensitive_ids(graph)
    reaches: dict[str, IdentityReach] = {}

    def own(i: str) -> IdentityReach:
        if i not in reaches:
            reaches[i] = identity_reach(graph, ag, i)
        return reaches[i]

    items: dict[tuple[str, ...], GrowthItem] = {}
    entries: dict[str, list[Entry]] = {}

    def put(key: tuple[str, ...], item: GrowthItem) -> None:
        old = items.get(key)
        if old is None or (old.possible and not item.possible):
            items[key] = item

    for aid, A in ag.identities.items():
        rc = reach(ag, aid)
        ents = entries.setdefault(aid, [])
        for bid, edges in rc.paths.items():
            B = ag.identities.get(bid)
            if B is None:
                continue
            cross = _cross_account(A, B)
            if bid != aid:
                put((aid, "can_assume", bid), GrowthItem(
                    aid, "can_assume", "account" if cross else "other",
                    f"can assume {safe_inline(bid, 120)}", bid, any(e.possible for e in edges)))
            rB = own(bid)
            for eid, lvl in rB.escalations.items():
                put((aid, "escalation", eid), GrowthItem(
                    aid, "escalation", "escalation", f"{eid} via {safe_inline(bid, 120)}", bid, lvl is Level.POSSIBLE))
            for nid, hop in rB.credential_hops.items():
                put((aid, "credential", nid), GrowthItem(
                    aid, "credential", "sensitive", f"can obtain stored credentials in {safe_inline(nid, 120)}", nid, hop.possible))
            for e in rB.resources:
                ents.append(e)
                tier = "sensitive" if e.resource in sensitive else "account" if cross else "other"
                put((aid, "resource", e.resource, e.action), GrowthItem(
                    aid, "resource", tier, f"{safe_inline(e.action, 80)} on {safe_inline(e.resource, 160)}", e.resource, e.possible, e.is_ref))
        if A.kind == "role":
            for W in workloads_for_role(graph, A.node):
                for bid in rc.paths:
                    B = ag.identities.get(bid)
                    if B is None:
                        continue
                    poss = any(e.possible for e in rc.paths[bid])
                    put((W.id, "identity", bid), GrowthItem(
                        W.id, "identity", "account" if _cross_account(A, B) else "other",
                        f"can reach identity {safe_inline(bid, 120)}", bid, poss))
    return items, entries


def reach_growth(base: "_Graph", head: "_Graph") -> list[GrowthItem]:
    """Items in reach(head) that are not in reach(base), ranked most serious first. A base item that was only
    possible and is now certain is not growth; a head item that is possible still counts."""
    base_items, base_entries = _growth_items(base)
    head_items, _ = _growth_items(head)
    out: list[GrowthItem] = []
    for key, item in head_items.items():
        if key in base_items:
            continue
        if item.kind == "resource":
            status = entry_status(Entry(item.resource, key[3], item.possible, None, item.is_ref), base_entries.get(item.identity, []))
            if status == "covered":
                continue
            if status == "unknown" and not item.possible:
                item = replace(item, possible=True)
        out.append(item)
    return sorted(out, key=lambda i: (TIERS[i.tier], i.identity, i.kind, i.what))
