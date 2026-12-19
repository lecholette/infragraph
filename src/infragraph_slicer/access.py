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
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property, lru_cache
from importlib import resources
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from . import arnmatch, iam, reachindex, settle, unresolved, values
from .refs import extract_refs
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
    possible_only: bool = False  # holding the action proves nothing alone (it depends on what the target holds): never CERTAIN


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


def _flag(value: Any, where: str) -> bool:
    if value is None:
        return False
    if not isinstance(value, bool):
        raise SchemaError(f"{where}: must be true or false")
    return value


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
        e = _check_keys(raw, {"id", "title", "actions", "requires", "possible_only"}, where)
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
            _flag(e.get("possible_only"), f"{where}.possible_only"),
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
    if _uncertain(statement):  # a Resource made only of references is proven operands, not an unknown action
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
    if entry.possible_only and level is Level.CERTAIN:
        level = Level.POSSIBLE
        reasons.append("depends on what the target holds")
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

MAX_CANDIDATES = 20
MAX_PATH_HOPS = 24  # rendering only: the hops of one path shown before the middle is summarised
IDENTITY_TYPES = {"aws_iam_role": "role", "aws_iam_user": "user", "aws_iam_group": "group"}
_ACCOUNT_RE = re.compile(r"^\d{12}$")
_REGION_RE = re.compile(r"^[a-z]+(-[a-z]+)+-\d+$")
_SINGLE_REF_RE = re.compile(r"^\$\{\s*([\w.\-\[\]*\"']+)\s*\}$")  # the whole string is one bare ref: `${var.x}`, `${module.m.out}`; no `?:`, call or operator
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
    provider_instance: tuple[str, str] | None = None  # the provider block it runs under: two identities of one instance share an account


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
    trust_possible: bool = True
    caller_possible: bool = False
    caller_question: str = ""


class GapQuestion(enum.Enum):
    """Closed set of questions static analysis could not answer; each maps to at most one read-only settle command."""
    TRUST_UNRESOLVED = "trust_unresolved"  # who can assume R
    PERMISSION_UNRESOLVED = "permission_unresolved"  # what can R do
    MANAGED_POLICY_UNKNOWN = "managed_policy_unknown"  # contents of an attached managed/customer policy
    ARN_UNRESOLVED = "arn_unresolved"  # which identity is this
    RESOURCE_POLICY_UNRESOLVED = "resource_policy_unresolved"  # bucket / key policy not readable
    WORKLOAD_ROLE_UNRESOLVED = "workload_role_unresolved"  # which role does this workload run as
    ACCOUNT_UNRESOLVED = "account_unresolved"  # which account does this identity's stack deploy to
    SERVICE_ACCOUNT_UNRESOLVED = "service_account_unresolved"  # which Kubernetes service account assumes this IRSA role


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
    inline: bool = False  # the unresolved statement is an inline policy (aws_iam_role_policy / aws_iam_user_policy)
    policy_name: str = ""  # that inline policy's literal name, when it has one


@dataclass(frozen=True)
class ArnMatch:
    identity: Identity
    possible: bool


@dataclass
class ArnResolution:
    matches: list[ArnMatch] = field(default_factory=list)
    overflow: bool = False


@dataclass(frozen=True)
class Hub:
    """Interned middle node of root/account trust: every caller in `account` that may assume a target matching
    `selector` points at it, and it points at every role that trusts that account and matches the selector."""
    id: str
    account: str | None
    selector: arnmatch.Selector


@dataclass
class AccessGraph:
    identities: dict[str, Identity] = field(default_factory=dict)
    grants: dict[str, list[Grant]] = field(default_factory=dict)
    edges: dict[str, list[Edge]] = field(default_factory=dict)
    gaps: list[Gap] = field(default_factory=list)
    hubs: dict[str, Hub] = field(default_factory=dict)
    attached: dict[str, list[str]] = field(default_factory=dict)  # identity -> customer-managed policies it carries
    policy_targets: dict[str, arnmatch.Target] = field(default_factory=dict)  # those policies as ARN targets
    workloads: dict[str, list[tuple["NodeRecord", bool]]] = field(default_factory=dict)  # role id -> (workload, link possible)
    federated: dict[str, list["FederatedTrust"]] = field(default_factory=dict)  # role id -> its OIDC / SAML trust sources

    _edge_at: dict[tuple[str, str], int] = field(default_factory=dict, repr=False)
    _reach: dict[str, "Reach"] = field(default_factory=dict, repr=False)
    _index: "ReachIndex | None" = field(default=None, repr=False)
    _names: dict[tuple[str, str], list[Identity]] | None = field(default=None, repr=False)
    _unnamed: dict[str, list[Identity]] = field(default_factory=dict, repr=False)
    _identity_reach: dict[str, "IdentityReach"] = field(default_factory=dict, repr=False)
    _matches: dict[str, dict[str, tuple[Level, tuple[Grant, ...], tuple[str, ...]]]] = field(default_factory=dict, repr=False)

    def edge(self, src: str, dst: str) -> Edge | None:
        i = self._edge_at.get((src, dst))
        return None if i is None else self.edges[src][i]

    def add_edge(self, edge: Edge) -> None:
        if edge.src == edge.dst:
            return
        self._reach.clear()
        self._index = None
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
    instance: tuple[str, str] | None = None  # (module path, alias) of the provider block in force; None when not determinable
    inferred_account: str | None = None  # account the stack's path convention names; never fills `account`, never clears a finding
    inferred_path: str = ""  # the path prefix that names it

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
    """`_scope_provider`, with the account of a Terragrunt stack's own default provider taken from the one place that
    decides it (coverage's deployment view, which also reads generate "provider" blocks and assume_role). Decided
    value wins; a conflicting or unreadable one leaves the account unknown instead of guessing."""
    facts = _scope_provider(graph, scope, alias)
    if alias is not None:
        return facts
    from . import coverage

    found = coverage.stack_account_of(graph, scope)
    if found is None or found[0] != scope:
        return facts
    fact = found[1]
    value = fact.get("value")
    if fact.get("inferred"):  # path convention only: shown and used for settle, but the account stays undecided here
        return replace(facts, inferred_account=value, inferred_path=str(fact.get("path", "")))
    if isinstance(value, str) and _ACCOUNT_RE.match(value):
        return replace(facts, account=value, instance=facts.instance or (scope, ""))
    if "via" in fact:  # configured but conflicting / unresolved: not the parent's or --account-id's to fill in
        return replace(facts, account=None)
    return facts


def _scope_provider(graph: "_Graph", scope: str, alias: str | None) -> ProviderFacts:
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
        rv = region.get("value")
        return ProviderFacts(
            account if isinstance(account, str) and _ACCOUNT_RE.match(account) else None,
            rv if isinstance(rv, str) and _REGION_RE.match(rv) else None,  # "${var.r}" and the like are not a region
            "via" in region,
            (scope, alias or ""),
        )
    if scope == "":
        if alias is not None:
            return ProviderFacts()
        return ProviderFacts(next(iter(graph.accounts)) if len(graph.accounts) == 1 else None, instance=("", ""))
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
        account=facts.account, partition=partition, partition_assumed=assumed, provider_instance=facts.instance,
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


def _candidates(ag: AccessGraph, sel: arnmatch.Selector, kind: str) -> list[Identity]:
    """Identities the selector could name. A wildcard-free selector can only name an identity whose full name is
    its tail or one whose name or path is not known; everything else is proven disjoint, so it is never offered to
    the matcher (the matcher still decides every candidate)."""
    if sel.kind is not arnmatch.SelKind.LITERAL:
        return [i for i in ag.identities.values() if i.kind == kind]
    if ag._names is None:
        names: dict[tuple[str, str], list[Identity]] = {}
        for ident in ag.identities.values():
            if ident.full_name is None:
                ag._unnamed.setdefault(ident.kind, []).append(ident)
            else:
                names.setdefault((ident.kind, ident.full_name), []).append(ident)
        ag._names = names
    parts = arnmatch.parse_arn(sel.text)
    tail = parts.resource[len(kind) + 1:] if parts is not None else ""
    return ag._names.get((kind, tail), []) + ag._unnamed.get(kind, [])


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
    for ident in _candidates(ag, sel, kind):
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


def _doc_why(graph: "_Graph", node: "NodeRecord", raw: Any, label: str) -> str:
    """Why a policy document produced no statements: name the unresolved expression behind it."""
    res = graph.resolve_value(node, raw)
    return f"{label} not resolved: {res.describe(raw)}" if res.unresolved else f"{label} not resolved: it has no readable statements"


def _statement_grants(graph: "_Graph", policy: "NodeRecord", anchor: "NodeRecord | None" = None, via: str = "") -> list[Grant]:
    stmts = graph.statements(policy.id)
    if not stmts and "policy" in policy.attrs:
        return [_unresolved_grant(policy, _doc_why(graph, policy, policy.attrs["policy"], "policy document"))]
    return [Grant(s, s.source_node or policy.id, s.file, s.line, via or policy.id) for s in stmts]


def _managed_grants(att: "NodeRecord", arn: str) -> list[Grant]:
    res = policy_statements_for_arn(arn)
    return [Grant(s, att.id, att.file, att.start_line, f"{arn}", res.approx) for s in res.statements]


# the drift overlay writes file = "live:<account>"; the extractor only stores real .tf/.hcl/.json paths, never this form
_LIVE_FILE_RE = re.compile(r"live:\d{12}", re.ASCII)


def _live_managed_node(graph: "_Graph", arn: str) -> "NodeRecord | None":
    """The policy node the live drift overlay wrote for an AWS managed ARN, if any. Only overlay nodes (module path
    LIVE_SCOPE, file "live:<account>") count: a code resource, even in a module named live_drift, claiming an AWS managed ARN never replaces the built-in table."""
    from .drift_overlay import LIVE_SCOPE
    key = _aws_managed_arn(arn)
    for pol in graph.resources("aws_iam_policy"):
        if (pol.module_path == LIVE_SCOPE and _LIVE_FILE_RE.fullmatch(pol.file or "") is not None
                and isinstance(pol.attrs.get("arn"), str) and _aws_managed_arn(pol.attrs["arn"]) == key):
            return pol
    return None


def _managed_arn_grants(graph: "_Graph", anchor: "NodeRecord", arn: str, seen: set[str] | None = None) -> list[Grant]:
    """A live snapshot's document for an AWS managed ARN wins over the built-in table; otherwise use the table."""
    live = _live_managed_node(graph, arn)
    if live is None:
        return _managed_grants(anchor, arn)
    if seen is not None and live.id in seen:
        return []  # already granted through the attachment's policy reference
    return _statement_grants(graph, live, anchor, live.id)


def _policy_arn_target(graph: "_Graph", pol: "NodeRecord") -> arnmatch.Target:
    facts = _provider_facts(graph, pol)
    path = _literal(graph, pol, "path") if "path" in pol.attrs else "/"
    partition, assumed = facts.partition
    return arnmatch.policy_target(
        facts.account, None if path is None else ("" if path == "/" else path.strip("/") + "/"),
        _literal(graph, pol, "name"), pol.id, partition, assumed)


def _customer_policies(graph: "_Graph", arn: str) -> list[tuple["NodeRecord", Level]]:
    """aws_iam_policy resources the ARN may name, through the one matcher."""
    sel = arnmatch.selector(arn)
    out: list[tuple["NodeRecord", Level]] = []
    for pol in graph.resources("aws_iam_policy"):
        level = arnmatch.match(sel, _policy_arn_target(graph, pol)).level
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
            out.extend(_managed_arn_grants(graph, role, arn))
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
                raw_doc = block.get("policy") if isinstance(block, dict) else None
                out.append(_unresolved_grant(role, _doc_why(graph, role, raw_doc, "inline policy document")))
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
                grants.extend(_managed_arn_grants(graph, att, arn, {p.id for p in policies}))
            elif not policies:
                grants.append(_unresolved_grant(att, "policy ARN is not an AWS managed policy; contents not resolved"))
        if not policies and not literals:
            grants.append(_unresolved_grant(att, "attached policy not resolved"))
        give(owners, grants)


# ---- assume-role edges ----

def _uncertain(stmt: iam.Statement) -> bool:
    """Unresolved in any way that matters to a proof. A Resource that is only `<identity>.arn` references is not
    uncertain: the operands are proven (they are in `_operands`), only their text is not known."""
    return stmt.uncertain_beyond_refs if stmt.ref_only_resources else _unresolved(stmt)


def _operands(stmt: iam.Statement) -> tuple[list[arnmatch.Selector], bool]:
    """The Resource operands of a statement as typed selectors: proven references first, then every resolved
    string, never one instead of the other. The flag says an unresolved remainder exists."""
    sels = [arnmatch.ref_selector(n) for n in dict.fromkeys([*stmt.resolved_nodes, *stmt.ref_resources])]
    sels.extend(arnmatch.selector(r) for r in dict.fromkeys(stmt.resources) if r.strip())
    return sels, (stmt.resources_unknown and not stmt.ref_only_resources) or stmt.not_resources_unknown


def _assume_operands(g: Grant) -> list[tuple[arnmatch.Selector, bool]]:
    """The Resource operands of one grant that covers sts:AssumeRole, each with whether the statement behind it is
    uncertain (conditions, unresolved parts, an over-approximated managed policy, an action only possibly covered).
    An operand the policy leaves unresolved, a NotResource, or an unscoped unresolved grant is one extra operand
    that may name anything: it is never an absent operand."""
    if g.scope:  # a resource policy's statement is about its own resource, not about assuming roles
        return []
    s = g.statement
    cover = statement_covers_action(s, "sts:AssumeRole")
    if cover is Level.NONE:
        return []
    uncertain = cover is Level.POSSIBLE or _uncertain(s) or bool(s.conditions) or g.approx
    sels, unknown = _operands(s)
    out = [(sel, uncertain) for sel in sels]
    if unknown or s.not_resources or (not sels and s.actions_unknown):
        out.append((arnmatch.unresolved_selector("${unresolved}", "Resource not resolved"), True))
    return out


@lru_cache(maxsize=8192)
def _short_id(node_id: str) -> str:
    return safe_inline(node_id, 120)


def _selector_text(sel: arnmatch.Selector) -> str:
    return safe_inline(sel.ref if sel.kind is arnmatch.SelKind.REF else sel.text, 120)


def _caller_evidence(g: Grant, sel: arnmatch.Selector) -> Evidence:
    if sel.kind is arnmatch.SelKind.UNRESOLVED:
        # `${unresolved}` is this module's placeholder, not source text: name what the statement says does not resolve
        why = g.statement.unresolved_reason
        named = f": {safe_inline(why, 150)}" if why and not unresolved.is_generic(why) else ""
        return (g.file, g.line, f"identity policy allows sts:AssumeRole on a Resource that does not resolve{named}")
    return (g.file, g.line, f"identity policy allows sts:AssumeRole on {_selector_text(sel)}")


def _caller_question(g: Grant) -> str:
    s = g.statement
    low = (s.unresolved_reason or "").lower()
    if s.file.startswith("managed-policy:") or "managed policy" in low or "policy arn" in low:
        return unresolved.POLICY_DOCUMENT
    if s.actions_unknown or "policy" in low or _uncertain(s):
        return unresolved.ATTACHMENTS
    if s.conditions or g.approx:
        return unresolved.CONTEXT
    return unresolved.ATTACHMENTS


def _assume_half_cause(grants: list[Grant], target: Identity) -> tuple[Level, Evidence | None, str]:
    """The caller half: does this identity's own policy allow sts:AssumeRole on the target? Best level + evidence
    + the question type that settles why the best grant is not certain."""
    best, ev, question = Level.NONE, None, ""
    for g in grants:
        for sel, uncertain in _assume_operands(g):
            lvl = arnmatch.match(sel, target.target).level
            if lvl is Level.NONE:
                continue
            if uncertain:
                lvl = Level.POSSIBLE
            if lvl > best:
                best, ev, question = lvl, _caller_evidence(g, sel), _caller_question(g)
    return best, ev, question


def _assume_half(grants: list[Grant], target: Identity) -> tuple[Level, Evidence | None]:
    best, ev, _question = _assume_half_cause(grants, target)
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


# ---- federated (OIDC / SAML) trust: a typed source, not a named identity ----

SUB_SCOPED, SUB_MISSING, SUB_WILDCARD, SUB_UNRESOLVED = "scoped", "missing", "wildcard", "unresolved"
_WEB_IDENTITY_ACTIONS = ("sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML")
# Only a positive string match pins a subject: negations and Null pin nothing, `...IfExists` and `ForAllValues:`
# pass when the key is absent.
_SUB_PINNING_OPERATOR_RE = re.compile(r"^(?:foranyvalue:)?string(?:equals|equalsignorecase|like)$", re.I)
_GITHUB_OIDC_HOST = "token.actions.githubusercontent.com"
_OIDC_PROVIDER_ARN_RE = re.compile(r"oidc-provider/(.+)$")


@dataclass(frozen=True)
class FederatedTrust:
    """One Federated principal of a role's trust policy. `kind`: github_oidc | eks_irsa | oidc | saml. `provider` is
    the OIDC host (or SAML provider name) the trust names. `sub_state` says what the `sub` condition pins:
    scoped, missing, wildcard (`*`, `repo:*`) or unresolved. A source of the role, never a named identity."""
    role: str
    kind: str
    provider: str
    subs: tuple[str, ...]
    sub_state: str
    auds: tuple[str, ...]
    file: str
    line: int
    possible: bool = False  # the principal itself could not be resolved


def _condition_entries(conditions: Any) -> list[tuple[str, str, list[str]]]:
    """(operator, condition key, values) from a trust-policy Condition block, IAM's {operator: {key: values}}."""
    out: list[tuple[str, str, list[str]]] = []
    if not isinstance(conditions, dict):
        return out

    def values_of(v: Any) -> list[str]:
        return [str(x) for x in (v if isinstance(v, list) else [v])]

    for operator, inner in cast("dict[Any, Any]", conditions).items():
        if not isinstance(inner, dict):
            continue
        for key, value in cast("dict[Any, Any]", inner).items():
            out.append((str(operator), str(key), values_of(value)))
    return out


def _sub_is_wildcard(value: str) -> bool:
    v = value.strip()
    if v.startswith("*") or v.startswith("repo:*") or v.startswith("system:serviceaccount:*"):
        return True
    # `repo:acme*` also matches `acme-evil/...`: a wildcard before the org/repo separator is not org-scoped.
    return v.startswith("repo:") and any(c in v.split("/", 1)[0] for c in "*?")


def _strict_ref_target(graph: "_Graph", node: "NodeRecord", expr: Any) -> "NodeRecord | None":
    """The one node a bare ref names, followed through var / local / output hops. Each hop's expression must itself be
    a bare ref: a conditional, a call or a second ref makes the target uncertain, so it reads as None."""
    seen: set[str] = set()
    while True:
        m = _SINGLE_REF_RE.match(expr.strip()) if isinstance(expr, str) else None
        if m is None:
            return None
        found = extract_refs(expr)
        if len(found) != 1:
            return None
        target = graph.by_id.get(values.qualified_ref(found[0], node.module_path))
        if target is None or target.id in seen:
            return None
        seen.add(target.id)
        if target.kind in ("local", "output"):
            node, expr = target, target.attrs.get("value")
        elif target.kind == "variable":
            module = graph.by_id.get(target.module_path) if target.module_path else None
            if module is None or target.name not in module.attrs:
                return None
            node, expr = module, module.attrs[target.name]
        else:
            return target


def _federated_provider(graph: "_Graph", role: "NodeRecord", principal: str) -> str | None:
    """The OIDC host / SAML provider a Federated principal names, or None when it cannot be read."""
    if _SINGLE_REF_RE.match(principal.strip()):
        # One ref (a resource attribute, a var, a module output, a Terragrunt dependency): follow it through the
        # graph, and accept it only when exactly one provider node is reachable. Two candidates or none stay unread.
        t = _strict_ref_target(graph, role, principal.strip())
        if t is None or t.type not in ("aws_iam_openid_connect_provider", "aws_iam_saml_provider"):
            return None
        if t.type == "aws_iam_openid_connect_provider":
            url = _literal(graph, t, "url")
            return re.sub(r"^https?://", "", url).rstrip("/") if url else None
        return f"saml-provider/{_literal(graph, t, 'name') or t.name}"
    text = principal.strip()
    if "${" in text:
        return None
    m = _OIDC_PROVIDER_ARN_RE.search(text)
    if m:
        return m.group(1)
    if "saml-provider/" in text:
        return text.split("saml-provider/", 1)[1]
    return re.sub(r"^https?://", "", text).rstrip("/") or None


def _host(text: str) -> str:
    return re.sub(r"^https?://", "", text.strip(), flags=re.I).rstrip("/").lower()


def _federated_trusts(graph: "_Graph", role: "NodeRecord", raw: iam.Statement, res: iam.Statement) -> list[FederatedTrust]:
    # A resolved Deny is no trust; an unresolved Effect may be Allow, so the source stays, as possible.
    if not res.effect_unknown and res.effect.strip().lower() != "allow":
        return []
    # The same IAM wildcard matcher ACC001 uses: `sts:AssumeRoleWith*` covers web identity; unknown actions may.
    cover = max(_action_cover(res, a) for a in _WEB_IDENTITY_ACTIONS)
    if cover is Level.NONE:
        return []
    principals = [pid if isinstance(pid, str) else "" for t, pid in raw.principals if str(t) == "Federated"]
    if not principals:
        return []
    entries = _condition_entries(res.conditions)
    subs = [(op, key, vals) for op, key, vals in entries if key.lower().endswith(":sub")]
    pinning = [(key, vals) for op, key, vals in subs if _SUB_PINNING_OPERATOR_RE.match(op.strip())]
    auds = tuple(v for _o, k, vals in entries if k.lower().endswith(":aud") for v in vals)
    key_hosts = [k.rsplit(":", 1)[0] for _o, k, _v in subs]
    out: list[FederatedTrust] = []
    for pid in principals:
        provider = _federated_provider(graph, role, pid)
        known = provider is not None
        # A sub pins this principal only when its key names this principal's provider. An unknown provider or key
        # host may be this one, so such a sub reads as unresolved, never scoped.
        mine = [(key, vals) for key, vals in pinning
                if provider is None or "${" in key or _host(key.rsplit(":", 1)[0]) == _host(provider)]
        sub_values = tuple(v for _k, vals in mine for v in vals)
        if res.conditions_unknown or any("${" in v for v in sub_values) or any("${" in k for k, _v in mine):
            state = SUB_UNRESOLVED
        elif not mine:
            state = SUB_MISSING
        elif not known:
            state = SUB_UNRESOLVED
        elif any(_sub_is_wildcard(v) for v in sub_values):
            state = SUB_WILDCARD
        else:
            state = SUB_SCOPED
        provider = provider or (key_hosts[0] if key_hosts else "unresolved provider")
        lower = provider.lower()
        if "saml-provider/" in pid or lower.startswith("saml-provider/"):
            kind = "saml"
            provider = provider.split("saml-provider/", 1)[-1] if "saml-provider/" in provider else provider
        elif lower == _GITHUB_OIDC_HOST:
            kind = "github_oidc"
        elif lower.startswith("oidc.eks.") and "amazonaws.com" in lower:
            kind = "eks_irsa"
        else:
            kind = "oidc"
        out.append(FederatedTrust(role.id, kind, provider, sub_values, state if kind != "saml" else SUB_SCOPED,
                                  auds, res.file, res.line, possible=not known or cover is Level.POSSIBLE or res.effect_unknown))
    return out


def federated_trusts(graph: "_Graph") -> list[FederatedTrust]:
    """Every federated trust source of every role, in role order."""
    ag = cached_access_graph(graph)
    return [t for ts in ag.federated.values() for t in ts]


def ci_subject(t: FederatedTrust) -> str:
    """The workflow identity a GitHub OIDC trust admits, for display (`repo:org/name:ref:...`)."""
    if t.sub_state == SUB_MISSING:
        return "any repository (no sub condition)"
    if t.sub_state == SUB_UNRESOLVED and not t.subs:
        return "sub condition not resolved"
    return ", ".join(safe_inline(v, 120) for v in t.subs[:3]) + (f" (+{len(t.subs) - 3} more)" if len(t.subs) > 3 else "")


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


@dataclass(frozen=True)
class _Trust:
    """One trust statement source of a role that is not a named identity: it opens the role to a whole account,
    to `*`, or to a principal nobody could resolve. The caller still needs its own half."""
    role: Identity
    src: _Source
    possible: bool
    evidence: Evidence


def _trusts_account(src: _Source, account: str | None) -> tuple[bool, bool]:
    """(does the trust cover callers of this account, only possibly)."""
    if src.kind == "any":
        return True, src.possible
    if src.kind == "unresolved" or src.account is None or account is None:
        return True, True
    return src.account == account, src.possible


def _build_edges(graph: "_Graph", ag: AccessGraph) -> None:
    """Every edge A -> B needs both authorisation halves that apply, evaluated before the edge is made:
      * the trust of B names A explicitly and both are in one known account: the trust half suffices;
      * the trust names A across accounts (or an account is unknown): A's own policy must allow sts:AssumeRole on B
        too, and a half that cannot be settled (unresolved, approximated, conditional) leaves the edge POSSIBLE;
      * the trust names an account root, `*` or something unresolved: the caller half is always required. It runs
        through a hub (see Hub) so N callers and M roles cost N + M edges, not N * M."""
    assumers: dict[str, list[Grant]] = {
        i: gs for i, gs in ag.grants.items()
        if ag.identities[i].kind != "group"
        and any(statement_covers_action(g.statement, "sts:AssumeRole") is not Level.NONE for g in gs)
    }
    trusts: list[_Trust] = []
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
            fed = _federated_trusts(graph, role, raw, res)
            if fed:
                ag.federated.setdefault(role.id, []).extend(fed)
                for t in fed:
                    if t.kind == "eks_irsa":
                        ag.gaps.append(Gap(B.id, f"which Kubernetes service account assumes {safe_inline(B.id, 120)} through {safe_inline(t.provider, 120)} is not known from this code",
                                           res.file, res.line, GapQuestion.SERVICE_ACCOUNT_UNRESOLVED, B.name or "", B.kind))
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
                if src.overflow:
                    ag.gaps.append(Gap(B.id, f"trust principal {safe_inline(src.text, 160)} matches more than {MAX_CANDIDATES} identities; all are possible sources", res.file, res.line, GapQuestion.ARN_UNRESOLVED))
                if src.kind in ("node", "arn"):
                    _named_edges(ag, B, src, tpos, trust_ev, res)
                    continue
                if src.kind == "unresolved":
                    ag.gaps.append(Gap(B.id, f"trust principal unresolved ({safe_inline(src.text, 160)}); any identity that may assume the role is a possible source", res.file, res.line, GapQuestion.TRUST_UNRESOLVED, B.name or "", B.kind))
                trusts.append(_Trust(B, src, tpos, trust_ev))
    _hub_edges(ag, assumers, trusts)


def _half_fields(ag: AccessGraph, A: Identity, B: Identity) -> tuple[Evidence | None, bool, str] | None:
    half, half_ev, cause = _assume_half_cause(ag.grants.get(A.id, []), B)
    if half is Level.NONE and A.account is not None and B.account is not None:
        return None  # proven cross-account and A's own policy does not allow it: no edge
    if half is Level.CERTAIN:
        return half_ev, False, ""
    question = unresolved.ACCOUNT if half is Level.NONE else (cause or unresolved.CONTEXT)
    return half_ev, True, question


def _named_edges(ag: AccessGraph, B: Identity, src: _Source, tpos: bool, trust_ev: Evidence, res: iam.Statement) -> None:
    for m in src.identities:
        A = m.identity
        named: Evidence = (res.file, res.line, f"trust names {safe_inline(src.text, 160)}")
        trust_possible = tpos or src.possible or m.possible
        evidence = (trust_ev, named)
        caller_possible, caller_q = False, ""
        same = (A.account is not None and A.account == B.account) or (
            A.provider_instance is not None and A.provider_instance == B.provider_instance)
        if not same:
            half = _half_fields(ag, A, B)
            if half is None:
                continue
            half_ev, caller_possible, caller_q = half
            if half_ev is not None:
                evidence = (trust_ev, half_ev, named)
        ag.add_edge(Edge(A.id, B.id, trust_possible or caller_possible, evidence,
                         trust_possible=trust_possible, caller_possible=caller_possible, caller_question=caller_q))


def _pinpoint(ag: AccessGraph, sel: arnmatch.Selector) -> list[ArnMatch] | None:
    """The identities a wildcard-free selector names, or None when it is a pattern or unresolved (those go
    through a hub)."""
    if sel.kind is arnmatch.SelKind.REF:
        ident = ag.identities.get(sel.ref)
        return [ArnMatch(ident, False)] if ident is not None and ident.kind == "role" else []
    if sel.kind is arnmatch.SelKind.LITERAL:
        return [m for m in arn_to_identity(ag, sel.text).matches if m.identity.kind == "role"]
    return None


def _trusts_by_role(trusts: list[_Trust]) -> dict[str, list[_Trust]]:
    by_role: dict[str, list[_Trust]] = {}
    for t in trusts:
        by_role.setdefault(t.role.id, []).append(t)
    return by_role


def _direct_hub_edge(ag: AccessGraph, A: Identity, m: ArnMatch, t: _Trust, uncertain: bool, ev: Evidence,
                     q: str = "") -> None:
    ok, tposs = _trusts_account(t.src, A.account)
    if not ok:
        return
    trust_possible = m.possible or t.possible or t.src.possible or tposs
    ag.add_edge(Edge(A.id, m.identity.id, uncertain or trust_possible, (t.evidence, ev),
                     trust_possible=trust_possible, caller_possible=uncertain,
                     caller_question=q))


def _hub_operand(ag: AccessGraph, A: Identity, g: Grant, sel: arnmatch.Selector, uncertain: bool,
                 by_role: dict[str, list[_Trust]], hubs: dict[tuple[str | None, arnmatch.Selector], Hub]) -> None:
    ev = _caller_evidence(g, sel)
    direct = _pinpoint(ag, sel)
    q = _caller_question(g) if uncertain else ""
    if direct is None:
        key = (A.account, sel)
        hub = hubs.get(key)
        if hub is None:
            hub = hubs[key] = Hub(f"hub::{A.account or '?'}::{sel.text}", A.account, sel)
            ag.hubs[hub.id] = hub
        ag.add_edge(Edge(A.id, hub.id, uncertain, (ev,), trust_possible=False,
                         caller_possible=uncertain, caller_question=q))
        return
    for m in direct:
        for t in by_role.get(m.identity.id, ()):
            _direct_hub_edge(ag, A, m, t, uncertain, ev, q)


def _hub_role_edge(ag: AccessGraph, hub: Hub, t: _Trust) -> None:
    ok, tposs = _trusts_account(t.src, hub.account)
    if not ok:
        return
    lvl = arnmatch.match(hub.selector, t.role.target).level
    if lvl is Level.NONE:
        return
    trust_possible = t.possible or t.src.possible or tposs or lvl is not Level.CERTAIN
    ag.add_edge(Edge(hub.id, t.role.id, trust_possible, (t.evidence,), trust_possible=trust_possible))


def _hub_caller(ag: AccessGraph, aid: str, g: Grant, by_role: dict[str, list[_Trust]],
                hubs: dict[tuple[str | None, arnmatch.Selector], Hub]) -> None:
    A = ag.identities[aid]
    for sel, uncertain in _assume_operands(g):
        _hub_operand(ag, A, g, sel, uncertain, by_role, hubs)


def _hub_edges(ag: AccessGraph, assumers: dict[str, list[Grant]], trusts: list[_Trust]) -> None:
    by_role = _trusts_by_role(trusts)
    hubs: dict[tuple[str | None, arnmatch.Selector], Hub] = {}
    for aid, grants in assumers.items():
        for g in grants:
            _hub_caller(ag, aid, g, by_role, hubs)
    for hub in hubs.values():
        for t in trusts:
            _hub_role_edge(ag, hub, t)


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
    _stack_account_gaps(graph, ag)
    _build_grants(graph, ag)
    _build_resource_policy_grants(graph, ag)
    _apply_denies(ag)
    _index_attached_policies(graph, ag)
    _build_edges(graph, ag)
    _permission_gaps(graph, ag)
    _link_workloads(graph, ag)
    return ag


def _stack_account_gaps(graph: "_Graph", ag: AccessGraph) -> None:
    """An identity in a Terragrunt stack whose account is still unknown after the stack's provider was read: say why,
    so "may assume into another account" is a named unknown and not a silent one."""
    from . import coverage, deploy

    for ident in ag.identities.values():
        if ident.account is not None:
            continue
        found = coverage.stack_account_of(graph, ident.node.module_path)
        if found is None or ("value" in found[1] and not found[1].get("inferred")):
            continue
        why = safe_inline(deploy.inferred_text(found[1]) if found[1].get("inferred") else str(found[1].get("unresolved", "not decided")), 160)
        ag.gaps.append(Gap(ident.id, f"account of its stack is not established ({why}); cross-account cannot be confirmed or ruled out",
                           ident.node.file, ident.node.start_line, GapQuestion.ACCOUNT_UNRESOLVED, quiet=True))


def _index_attached_policies(graph: "_Graph", ag: AccessGraph) -> None:
    """Which customer-managed policies each identity carries, as ARN targets: what a policy-version write can bind to."""
    for iid, grants in ag.grants.items():
        for g in grants:
            pol = graph.by_id.get(g.via)
            if pol is None or pol.type != "aws_iam_policy":
                continue
            if g.via not in ag.policy_targets:
                ag.policy_targets[g.via] = _policy_arn_target(graph, pol)
            bucket = ag.attached.setdefault(iid, [])
            if g.via not in bucket:
                bucket.append(g.via)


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


def reach(ag: AccessGraph, start: str) -> Reach:
    """Memoised per start (the edge set is fixed once the graph is built; add_edge clears the memo). Hubs appear
    in the paths; callers that want identities skip ids that are not in `ag.identities`."""
    hit = ag._reach.get(start)
    if hit is None:
        hit = ag._reach[start] = _reach(ag, start)
    return hit


def _reach(ag: AccessGraph, start: str) -> Reach:
    """Dijkstra over assume edges keyed by (possible hops, depth). There is no depth limit: the walk visits each
    node once, so a long chain costs no confidence."""
    best: dict[str, tuple[int, int]] = {start: (0, 0)}
    paths: dict[str, tuple[Edge, ...]] = {start: ()}
    heap: list[tuple[int, int, str]] = [(0, 0, start)]
    while heap:
        poss, depth, node = heapq.heappop(heap)
        if best.get(node) != (poss, depth):
            continue
        for edge in ag.edges.get(node, ()):
            key = (poss + (1 if edge.possible else 0), depth + 1)
            if edge.dst not in best or key < best[edge.dst]:
                best[edge.dst] = key
                paths[edge.dst] = paths[node] + (edge,)
                heapq.heappush(heap, (key[0], key[1], edge.dst))
    return Reach(paths)


def _hop_node(ag: AccessGraph, edge: Edge) -> str:
    """The node an edge's evidence belongs to: the caller for a caller -> hub leg, the target otherwise."""
    return edge.dst if edge.dst in ag.identities else edge.src


def _path_hops(ag: AccessGraph, edges: tuple[Edge, ...]) -> list["HopSpec"]:
    hops: list[HopSpec] = []
    for edge in edges:
        node = _hop_node(ag, edge)
        for file, line, why in edge.evidence:
            hops.append(HopSpec(node, file, line, why + (" (possible)" if edge.possible else "")))
    if len(hops) <= MAX_PATH_HOPS:
        return hops
    keep = MAX_PATH_HOPS // 2
    omitted = len(hops) - 2 * keep
    mid = HopSpec(hops[keep].node, hops[keep].file, hops[keep].line, f"{omitted} intermediate hops of this chain are not rendered (omitted)")
    return hops[:keep] + [mid] + hops[-keep:]


# ---- condensed reach: fixed-size summaries over the whole graph ----

@dataclass
class ReachIndex:
    """Condensed summaries of the assume graph, for every question that asks about all identities at once.
    Bit 2k of an identity's capability mask: it holds catalog entry k CERTAIN; bit 2k+1: it holds it at any level."""
    every: reachindex.Condensed
    certain: reachindex.Condensed
    interesting: frozenset[str]
    interesting_bit: int  # set on the mask of every identity that holds an escalation, a credential or a sensitive resource


def _reach_index(graph: "_Graph", ag: AccessGraph) -> ReachIndex:
    if ag._index is not None:
        return ag._index
    catalog = load_escalation()
    local: dict[str, int] = {}
    interesting: set[str] = set()
    ibit = 2 * len(catalog)
    sensitive = _sensitive_ids(graph)
    for iid in ag.identities:
        mask = 0
        found = _identity_matches(ag, iid, catalog)
        for k, entry in enumerate(catalog):
            hit = found.get(entry.id)
            if hit is not None:
                mask |= 1 << (2 * k + 1)
                if hit[0] is Level.CERTAIN:
                    mask |= 1 << (2 * k)
        r = identity_reach(graph, ag, iid)
        if r.escalations or r.credential_hops or any(e.resource in sensitive for e in r.resources):
            interesting.add(iid)
            mask |= 1 << ibit
        if mask:
            local[iid] = mask
    nodes = list(ag.identities) + list(ag.hubs)
    every: dict[str, list[str]] = {}
    certain: dict[str, list[str]] = {}
    for src, edges in ag.edges.items():
        every[src] = [e.dst for e in edges]
        certain[src] = [e.dst for e in edges if not e.possible]
    accounts = {i: ident.account for i, ident in ag.identities.items()}
    ag._index = ReachIndex(
        reachindex.summarize(nodes, every, local, accounts),
        reachindex.summarize(nodes, certain, local, accounts),
        frozenset(interesting), ibit)
    return ag._index


def _walk_edges(ag: AccessGraph, nodes: list[str]) -> tuple[Edge, ...]:
    out: list[Edge] = []
    for u, v in zip(nodes, nodes[1:]):
        e = ag.edge(u, v)
        if e is not None:
            out.append(e)
    return tuple(out)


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
    reason: str = ""  # why the result is only possible, decided where the level is decided; "" when certain
    workloads: tuple[str, ...] = ()  # workloads that run as the escalating identity (bounded)
    workloads_omitted: int = 0
    holder: Identity | None = None  # the identity whose own policy grants the entry; differs from `identity` across an assume chain
    settle: tuple[settle.Step, ...] = ()  # how to settle the trust that is only possible (settle.py); empty when the trust is proven
    condition_keys: tuple[str, ...] = ()  # Condition keys of the statements that grant the entry (lower case), for the simulate line


MAX_WORKLOADS_NAMED = 5  # rendering only: workloads named on one ACC001 finding; the rest is a count
REASON_UNRESOLVED = "policy value unresolved"  # prefix only: the reason always continues with the named element and statement
REASON_TRUST = "trust not proven"
REASON_SCOPE = "condition or scope not proven"
REASON_NO_TARGET = "no bindable target in code"
REASON_TARGET_UNPROVEN = "resource target not proven"


def _where(g: Grant) -> str:
    return f"{safe_inline(g.file, 120)}:{g.line}"


def _unresolved_reason(stmts: Sequence[Grant]) -> str:
    """Name the unresolved element of the first uncertain statement (the resolver's own text) and cite the statement."""
    for g in stmts:
        if _uncertain(g.statement):
            why = g.statement.unresolved_reason
            if not why or unresolved.is_generic(why):
                why = "a policy value has several possible values"
            return f"{REASON_UNRESOLVED}: {safe_inline(why, 160)} (statement in the block at {_where(g)})"
    return REASON_UNRESOLVED + ": an element of the granting statement"


def _hit_reason(hit: tuple[Level, tuple[Grant, ...], tuple[str, ...]], binder: bool, entry_id: str = "") -> str:
    """Why a holder's catalog hit is not CERTAIN: an unresolved statement, a condition/approximation/scope, or (the
    statement is fully literal) no Resource operand that binds to a target the recipe needs."""
    if hit[0] is Level.CERTAIN:
        return ""
    stmts = [g for g in hit[1]]
    if any(_uncertain(g.statement) for g in stmts):
        return _unresolved_reason(stmts)
    where = f" (statement in the block at {_where(stmts[0])})" if stmts else ""
    if any(g.approx or g.statement.conditions or g.scope for g in stmts):
        return REASON_SCOPE + where
    what = f" for {safe_inline(entry_id, 60)}" if entry_id else ""
    kind = next(iter(_BIND_KINDS.get(entry_id, ())), "")
    if binder and kind and any("*" in r for g in stmts for r in g.statement.resources):
        # a wildcard Resource names every such object in the account, in this code or not
        what += f" (Resource is a wildcard: it also covers every {kind} in the account and not only those this code defines)"
    return (REASON_NO_TARGET if binder else REASON_TARGET_UNPROVEN) + what + where


def _identity_policy_arn(ag: "AccessGraph", ident_id: str) -> str:
    for gap in ag.gaps:
        if gap.identity == ident_id and gap.question is GapQuestion.MANAGED_POLICY_UNKNOWN and gap.value:
            return gap.value
    return ""


def _trust_step_for(ag: "AccessGraph", e: Edge) -> settle.Step:
    B = ag.identities.get(e.dst)
    if B is not None and B.kind == "role":
        return settle.trust_step(B.name, B.id)
    if e.dst in ag.hubs:
        return settle.none("Resource of the sts:AssumeRole grant", "the grant's Resource does not resolve, so no role is named to read "
                                                                   "a trust document from; settle the value the reason names",
                           question=unresolved.TRUST)
    return settle.none(f"trust of {e.dst}", f"{safe_inline(e.dst, 120)} is not a role the code names, so no trust document is read",
                       question=unresolved.TRUST)


def _trust_steps(ag: "AccessGraph", edges: Sequence[Edge]) -> tuple[settle.Step, ...]:
    """The trust document reads for the edges whose trust half is only possible."""
    steps: list[settle.Step] = []
    for e in edges:
        if e.trust_possible:
            step = _trust_step_for(ag, e)
            if step not in steps:
                steps.append(step)
    return tuple(steps[:3])


def _caller_steps_for(ag: "AccessGraph", e: Edge) -> tuple[settle.Step, ...]:
    A = ag.identities.get(e.src)
    if A is None:
        return ()
    q = e.caller_question or unresolved.ATTACHMENTS
    arn = _identity_policy_arn(ag, A.id)
    if q == unresolved.ACCOUNT:
        return (settle.command(f"account of {A.id}", settle.GET_CALLER, "the account of the credentials you run with", question=q),)
    if q == unresolved.POLICY_DOCUMENT:
        return (settle.drift_step(q), settle.policy_fallback_step(arn, q)) if arn else (settle.drift_step(q),)
    if q == unresolved.ATTACHMENTS:
        return settle.attachments_steps(A.name, A.kind, arn, question=q)
    return ()


def _caller_steps(ag: "AccessGraph", edges: Sequence[Edge]) -> tuple[settle.Step, ...]:
    steps: list[settle.Step] = []
    for e in edges:
        if e.caller_possible:
            for step in _caller_steps_for(ag, e):
                if step not in steps:
                    steps.append(step)
    return tuple(steps[:6])


def _edge_steps(ag: "AccessGraph", edges: Sequence[Edge]) -> tuple[settle.Step, ...]:
    steps: list[settle.Step] = []
    for step in _trust_steps(ag, edges) + _caller_steps(ag, edges):
        if step not in steps:
            steps.append(step)
    return tuple(steps[:6])


def _trust_part(e: Edge) -> str:
    if not e.trust_possible:
        return ""
    if not e.evidence:
        return REASON_TRUST
    first, last = e.evidence[0], e.evidence[-1]
    return f"{REASON_TRUST}: {safe_inline(last[2], 220)} ({safe_inline(first[0], 120)}:{first[1]})"


_CALLER_HEADS = {
    unresolved.POLICY_DOCUMENT: "policy document not proven",
    unresolved.ACCOUNT: "account not proven",
    unresolved.CONTEXT: "condition or scope not proven",
}


def _caller_part(e: Edge) -> str:
    if not e.caller_possible:
        return ""
    head = _CALLER_HEADS.get(e.caller_question, "identity policy not proven")
    ev = next((item for item in reversed(e.evidence) if "identity policy" in item[2]), None)
    if ev is None:
        return head
    return f"{head}: {safe_inline(ev[2], 220)} ({safe_inline(ev[0], 120)}:{ev[1]})"


def _edge_parts(e: Edge) -> tuple[str, ...]:
    return tuple(part for part in (_trust_part(e), _caller_part(e)) if part)


def _trust_reason(edges: Sequence[Edge]) -> str:
    """Cite the trust and caller statements behind the first edge that is only possible."""
    for e in edges:
        parts = _edge_parts(e) if e.possible else ()
        if parts:
            return "; ".join(dict.fromkeys(parts))
    return REASON_TRUST


# catalog entry id -> what its resource operand must bind to for the hit to be CERTAIN rather than possible
_BIND_KINDS: dict[str, tuple[str, ...]] = {
    "ESC-PUT-POLICY": ("principal",), "ESC-ATTACH-POLICY": ("principal",), "ESC-POLICY-VERSION": ("policy",),
    "ESC-ASSUME-ROLE-POLICY": ("role",), "ESC-KEY-OTHERS": ("other-user",), "ESC-ADD-TO-GROUP": ("group",),
    "ESC-PASSROLE-COMPUTE": ("role",),
}
_ACTION_KIND = (("user", "user"), ("role", "role"), ("group", "group"))
_PASS_ROLE = "iam:PassRole"


def _stmt_level(g: Grant, actions: tuple[str, ...]) -> tuple[Level, tuple[str, ...]]:
    """Effect, action, condition and resolution of one grant against these actions; the Resource is not looked at."""
    s = g.statement
    eff = _effect_level(s)
    if eff is Level.NONE:
        return Level.NONE, ()
    matched: list[str] = []
    best = Level.NONE
    for action in actions:
        c = _action_cover(s, action)
        if c is not Level.NONE:
            matched.append(action)
            best = max(best, c)
    if not matched:
        # an unresolved statement is never read as safe: it may hold any of these actions
        return (Level.POSSIBLE, ()) if _uncertain(s) else (Level.NONE, ())
    level = min(eff, best)
    if _uncertain(s) or g.approx or s.conditions or g.scope:  # a resource policy's `*` names only the one resource
        level = min(level, Level.POSSIBLE)
    return level, tuple(matched)


def _kinds_of(matched: tuple[str, ...]) -> set[str]:
    """Identity kinds the matched actions write to (`iam:PutRolePolicy` -> role); a wildcard action names them all."""
    out: set[str] = set()
    for action in matched:
        low = action.lower()
        hit = {kind for word, kind in _ACTION_KIND if word in low.split(":", 1)[-1]}
        out |= hit or {"user", "role", "group"}
    return out


def _bind_candidates(ag: AccessGraph, holder: str, kind: str, kinds: set[str]) -> list[tuple[arnmatch.Target, Level]]:
    """Targets a recipe operand can bind to, each with how sure the identity is to be able to use it."""
    if kind == "policy":
        out: list[tuple[arnmatch.Target, Level]] = []
        seen: dict[str, Level] = {}
        for pid in ag.attached.get(holder, ()):
            seen[pid] = Level.CERTAIN
        for rid, edges in reach(ag, holder).paths.items():
            lvl = Level.POSSIBLE if any(e.possible for e in edges) else Level.CERTAIN
            for pid in ag.attached.get(rid, ()):
                seen[pid] = max(seen.get(pid, Level.NONE), lvl)
        for pid, lvl in seen.items():
            out.append((ag.policy_targets[pid], lvl))
        return out
    if kind == "principal":
        reachable = {holder: Level.CERTAIN}
        for rid, edges in reach(ag, holder).paths.items():
            if rid in ag.identities and rid != holder:
                reachable[rid] = Level.POSSIBLE if any(e.possible for e in edges) else Level.CERTAIN
        return [(ag.identities[i].target, lv) for i, lv in reachable.items() if ag.identities[i].kind in kinds]
    want = {"role": "role", "other-user": "user", "group": "group"}[kind]
    return [(i.target, Level.CERTAIN) for i in ag.identities.values() if i.kind == want and not (kind == "other-user" and i.id == holder)]


def _bind_level(ag: AccessGraph, holder: str, kind: str, g: Grant, matched: tuple[str, ...]) -> Level:
    """CERTAIN when one Resource operand of the grant is proven to name a target the recipe needs; POSSIBLE when
    an operand may; NONE otherwise (the caller keeps the action hit as POSSIBLE: it is never dropped)."""
    s = g.statement
    if g.scope or s.not_resources or s.not_resources_unknown:
        return Level.NONE
    sels, unknown = _operands(s)
    best = Level.POSSIBLE if unknown else Level.NONE
    if not sels:
        return best
    for target, how in _bind_candidates(ag, holder, kind, _kinds_of(matched)):
        for sel in sels:
            lvl = min(arnmatch.match(sel, target).level, how)
            if lvl > best:
                best = lvl
                if best is Level.CERTAIN:
                    return best
    return best


def _entry_hit(ag: AccessGraph, holder: str, entry: EscalationEntry, grants: list[Grant]
               ) -> tuple[Level, tuple[Grant, ...], tuple[str, ...]] | None:
    """Does this identity hold the catalog entry, and how surely. An action hit alone is POSSIBLE; CERTAIN needs the
    recipe's operands to bind (the target is self, something it reaches, a policy it carries, a role...). Entries
    without a binder keep the statement-level answer."""
    binder = _BIND_KINDS.get(entry.id)
    if binder is None:
        best: tuple[Level, tuple[Grant, ...], tuple[str, ...]] | None = None
        for g in grants:
            m = explain(entry, g.statement)
            level = min(m.level, Level.POSSIBLE) if g.scope else m.level
            if level is not Level.NONE and (best is None or level > best[0]):
                best = (level, (g,), m.matched_actions)
        if best is None and entry.requires:
            composed = _compose(entry, grants)
            if composed is not None:
                best = composed
        return best
    # every `requires` action must be held (the first is the one whose Resource names the target); then any action
    needs = [(req, req == _PASS_ROLE) for req in entry.requires]
    chosen: list[Grant] = []
    level = Level.CERTAIN
    for req, bound in needs:
        top: tuple[Level, Grant] | None = None
        for g in grants:
            lvl, matched = _stmt_level(g, (req,))
            if lvl is Level.NONE:
                continue
            if bound:
                lvl = min(lvl, max(_bind_level(ag, holder, binder[0], g, matched), Level.POSSIBLE))
            if top is None or lvl > top[0]:
                top = (lvl, g)
        if top is None:
            return None
        level = min(level, top[0])
        chosen.append(top[1])
    top_act: tuple[Level, Grant, tuple[str, ...]] | None = None
    for g in grants:
        lvl, matched = _stmt_level(g, entry.actions)
        if lvl is Level.NONE:
            continue
        if not entry.requires:
            lvl = min(lvl, max(_bind_level(ag, holder, binder[0], g, matched), Level.POSSIBLE))
        if top_act is None or lvl > top_act[0]:
            top_act = (lvl, g, matched)
    if top_act is None:
        return None
    return min(level, top_act[0]), tuple(chosen) + (top_act[1],), top_act[2]


def _identity_matches(ag: AccessGraph, ident_id: str, catalog: tuple[EscalationEntry, ...]
                      ) -> dict[str, tuple[Level, tuple[Grant, ...], tuple[str, ...]]]:
    cached = ag._matches.get(ident_id)
    if cached is not None:
        return cached
    grants = ag.grants.get(ident_id, [])
    out: dict[str, tuple[Level, tuple[Grant, ...], tuple[str, ...]]] = {}
    ag._matches[ident_id] = out
    for entry in catalog:
        hit = _entry_hit(ag, ident_id, entry, grants)
        if hit is not None:
            out[entry.id] = hit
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
    idx = _reach_index(graph, ag)
    results: list[EscalationResult] = []
    for aid, ident in ag.identities.items():
        for k, entry in enumerate(catalog):
            walked = idx.certain.walk(aid, 2 * k)  # a certain path to a certain holder
            possible = False
            if walked is None:
                walked = idx.every.walk(aid, 2 * k + 1)  # anything else that reaches a holder at all is possible
                possible = True
            if walked is None:
                continue
            rid = walked[-1]
            hit = _identity_matches(ag, rid, catalog)[entry.id]
            edges = _walk_edges(ag, walked)
            hops = _hops(ag, ident, entry, rid, edges, hit)
            reasons = [r for r in (_trust_reason(edges) if any(e.possible for e in edges) else "",
                                   _hit_reason(hit, entry.id in _BIND_KINDS, entry.id)) if r]
            if possible and not reasons:
                reasons = [_trust_reason(edges)]
            names = sorted({w.id for w, _p in cached_access_graph(graph).workloads.get(ident.id, ())})
            shown = tuple(names[:MAX_WORKLOADS_NAMED])
            omitted = len(names) - len(shown)
            if shown:
                more = f"; {omitted} more not listed (omitted)" if omitted else ""
                hops = (hops[0], HopSpec(ident.id, ident.node.file, ident.node.start_line,
                                         f"workloads running as {safe_inline(ident.id, 120)}: {', '.join(safe_inline(n, 120) for n in shown)}{more}"),
                        *hops[1:])
            touched = {ident.id, rid} | {h.node for h in hops}
            results.append(EscalationResult(ident, entry, hops, possible, gaps_touching(graph, touched),
                                            "; ".join(dict.fromkeys(reasons)) if possible else "", shown, omitted, ag.identities.get(rid),
                                            _edge_steps(ag, edges) if possible else (), _condition_keys(hit[1])))
    return results


def _condition_keys(grants: Sequence[Grant]) -> tuple[str, ...]:
    """The Condition keys the granting statements test: simulate-principal-policy needs a context value for each."""
    keys: dict[str, None] = {}
    for g in grants:
        for variable, _op, _values in iam.normalized_conditions(g.statement):
            keys[variable] = None
    return tuple(keys)


def _hops(ag: AccessGraph, ident: Identity, entry: EscalationEntry, rid: str, path: tuple[Edge, ...],
          hit: tuple[Level, tuple[Grant, ...], tuple[str, ...]]) -> tuple[HopSpec, ...]:
    node = ident.node
    hops = [HopSpec(ident.id, node.file, node.start_line,
                    f"{ident.kind} {safe_inline(ident.id, 120)} can escalate privileges: {safe_inline(entry.title, 120)} ({entry.id})")]
    hops.extend(_path_hops(ag, path))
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


# ---- ACC002: workload -> reachable identities and what they can do that matters ----

# workload type -> attributes that link it to its role (directly, or through an instance profile).
# One row per workload type. Only the role the application code runs as is linked: an ECS task's `execution_role_arn`
# is the agent pulling images and writing logs, not the app, so it is left out on purpose.
WORKLOAD_LINKS: dict[str, tuple[str, ...]] = {
    "aws_instance": ("iam_instance_profile", "role"),
    "aws_launch_template": ("iam_instance_profile", "role"),
    "aws_launch_configuration": ("iam_instance_profile", "role"),
    "aws_lambda_function": ("iam_instance_profile", "role"),
    "aws_ecs_task_definition": ("task_role_arn",),
    "aws_sfn_state_machine": ("role_arn",),
    "aws_codebuild_project": ("service_role",),
    "aws_glue_job": ("role_arn",),
    "aws_glue_crawler": ("role",),
    "aws_sagemaker_notebook_instance": ("role_arn",),
    "aws_sagemaker_model": ("execution_role_arn",),
    "aws_eks_pod_identity_association": ("role_arn",),
}
# Workload types the graph sees whose role is not a plain attribute (a JSON blob, a nested block, a separate resource).
# They are counted in the coverage JSON so the Q2 answer never reads complete when it is not.
UNLINKED_WORKLOAD_TYPES = frozenset({
    "aws_batch_job_definition", "aws_emr_cluster", "aws_apprunner_service", "aws_datapipeline_pipeline",
    "aws_kinesisanalyticsv2_application", "aws_sagemaker_endpoint_configuration", "aws_ecs_service",
    "aws_autoscaling_group", "aws_lightsail_instance", "aws_mwaa_environment", "aws_cloudformation_stack",
})
_PROFILE_ATTRS = frozenset({"iam_instance_profile"})

# stored-credential source type -> (read actions, attribute naming its customer key)
CREDENTIAL_SOURCES: dict[str, tuple[tuple[str, ...], str]] = {
    "aws_secretsmanager_secret": (("secretsmanager:GetSecretValue",), "kms_key_id"),
    "aws_ssm_parameter": (("ssm:GetParameter", "ssm:GetParameters"), "key_id"),
}
DECRYPT_ACTION = "kms:Decrypt"
_AWS_KEY_RE = re.compile(r"^(alias/)?aws/", re.I)

TIERS = {"escalation": 0, "sensitive": 1, "account": 2, "other": 3}
MAX_CAPS_RENDERED = 5  # rendering only: capabilities of one target listed on a finding's path
MAX_TARGETS_PER_WORKLOAD = 25  # rendering only: reachable identities shown per workload; the rest is a counted roll-up
LABEL_BROADER = "broader"
LABEL_REACHABLE = "reachable (possibly broader)"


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
class Capability:
    """Something a reachable identity can do that matters. `lacking`: the workload's own identity is proven not to
    have it (its policies are fully resolved and none matches), which is the only thing that earns "broader"."""
    tier: str
    what: str
    resource: str
    possible: bool = False
    grant: Grant | None = field(default=None, compare=False)
    lacking: bool = False
    entry: Entry | None = field(default=None, compare=False)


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


def rank_caps(caps: list[Capability]) -> list[Capability]:
    return sorted(caps, key=lambda a: (TIERS[a.tier], a.resource, a.what))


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


def _credential_nodes(graph: "_Graph") -> list["NodeRecord"]:
    cached = getattr(graph, "_credential_nodes", None)
    if cached is None:
        cached = [n for n in graph.nodes if n.kind == "resource" and n.type in CREDENTIAL_SOURCES]
        setattr(graph, "_credential_nodes", cached)
    return cached


def _credential_hops(graph: "_Graph", ag: AccessGraph, ident_id: str) -> dict[str, CredHop]:
    out: dict[str, CredHop] = {}
    for node in _credential_nodes(graph):
        actions, key_attr = CREDENTIAL_SOURCES[node.type]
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
    entries, escalation catalog ids hit, and stored credentials it can read (a hop, never followed further).
    Memoised per access graph."""
    hit = ag._identity_reach.get(ident_id)
    if hit is None:
        catalog = load_escalation()
        esc = {eid: lvl for eid, (lvl, _g, _a) in _identity_matches(ag, ident_id, catalog).items()}
        hit = ag._identity_reach[ident_id] = IdentityReach(_entries(ag, ident_id), esc, _credential_hops(graph, ag, ident_id))
    return hit


@dataclass
class _Linked:
    """What one link attribute of a workload (or of an instance profile) names."""
    roles: dict[str, bool] = field(default_factory=dict)  # role id -> link possible
    profiles: dict[str, bool] = field(default_factory=dict)  # instance profile id -> link possible
    unresolved: str = ""  # why some part of the value names nothing the graph can place
    literal: str = ""  # a literal that matched nothing (for the settle command)


_BARE_REF_RE = re.compile(r"^\$\{\s*[A-Za-z_][\w.\[\]\"*-]*\s*\}$")


def _bare_reference(raw: Any) -> bool:
    """The attribute is one plain reference (`aws_iam_role.a.arn`), not a conditional or an interpolation."""
    parts = [v for d in raw if isinstance(d, dict) for k, v in d.items() if k in ("name", "arn")] if isinstance(raw, list) else [raw]
    return bool(parts) and all(isinstance(p, str) and _BARE_REF_RE.match(p.strip()) is not None for p in parts)


def _literal_values(graph: "_Graph", node: "NodeRecord", attr: str) -> tuple[list[str], str]:
    """Every string the attribute can be, looking inside blocks (a launch template's iam_instance_profile {name/arn});
    the second item is why a part of it could not be read."""
    raw = node.attrs[attr]
    parts = [v for d in raw if isinstance(d, dict) for k, v in d.items() if k in ("name", "arn")] if isinstance(raw, list) else [raw]
    out: list[str] = []
    for part in parts:
        res = graph.resolve_value(node, part)
        if res.unresolved or not res.values:
            return out, res.reason or "value not resolved"
        for v in res.values:
            if not isinstance(v, str):
                return out, "value is not text"
            if v:
                out.append(v)
    return out, ""


def _name_tail(literal: str) -> str:
    return literal.rsplit("/", 1)[-1]


def _match_named(graph: "_Graph", W: "NodeRecord", literal: str, kind: str,
                 pool: list[tuple[str, str | None, arnmatch.Target]]) -> list[tuple[str, bool]]:
    """Identities / profiles (id, literal name, ARN target) a literal ARN or bare name may name, decided by the one
    matcher. A bare name is read in the workload's account and any path; with no known account it is only POSSIBLE."""
    facts = _provider_facts(graph, W)
    if literal.startswith("arn:"):
        sels, pinned = [arnmatch.selector(literal)], True
    else:
        part = facts.partition[0] or "aws"
        acct = facts.account or "*"
        sels = [arnmatch.selector(f"arn:{part}:iam::{acct}:{kind}/{literal}"),
                arnmatch.selector(f"arn:{part}:iam::{acct}:{kind}/*/{literal}")]
        pinned = facts.account is not None
    tail = _name_tail(literal)
    found: list[tuple[str, bool]] = []
    for rid, name, target in pool:
        if name is not None and name != tail:
            continue  # proven a different name; the matcher still decides everything else
        lvl = max((arnmatch.match(sel, target).level for sel in sels), default=Level.NONE)
        if lvl is not Level.NONE:
            found.append((rid, lvl is not Level.CERTAIN or not pinned))
    return [(rid, True) for rid, _p in found] if len(found) > 1 else found


def _link_workloads(graph: "_Graph", ag: AccessGraph) -> None:
    """role id -> workloads that run as it, through a reference, a literal ARN or a literal name, across all stacks.
    An unplaceable role (a variable, a literal that matches no identity) is a typed gap on the workload, never silence."""
    roles_pool = [(i.id, i.name, i.target) for i in ag.identities.values() if i.kind == "role"]
    profiles = graph.resources("aws_iam_instance_profile")
    profile_pool: list[tuple[str, str | None, arnmatch.Target]] = []
    for p in profiles:
        facts = _provider_facts(graph, p)
        part, assumed = facts.partition
        path = _literal(graph, p, "path") if "path" in p.attrs else "/"
        profile_pool.append((p.id, _literal(graph, p, "name"), arnmatch.identity_target(
            "instance-profile", facts.account, None if path is None else ("" if path == "/" else path.strip("/") + "/"),
            _literal(graph, p, "name"), p.id, part, assumed)))

    def link(node: "NodeRecord", attr: str, kind: str) -> _Linked:
        out = _Linked()
        if attr not in node.attrs:
            return out
        targets = graph.resolved_targets(node, (attr,))
        foreign: list[str] = []
        for t in targets:
            if t.id in ag.identities:
                out.roles[t.id] = False
            elif t.type == "aws_iam_instance_profile":
                out.profiles[t.id] = False
            else:
                foreign.append(t.id)  # a data source or another type: not a role the code defines
        bare = _bare_reference(node.attrs[attr])
        if targets and bare and not foreign:
            return out
        if targets and not bare:
            # a conditional or interpolation naming a role in one branch: that link is possible, and what the
            # other branches can be is read below, never dropped.
            out.roles = {rid: True for rid in out.roles}
            out.profiles = {pid: True for pid in out.profiles}
        lits, why = _literal_values(graph, node, attr)
        if foreign:
            why = f"{safe_inline(', '.join(foreign), 120)} is not a role or instance profile defined in the code"
        if why:
            out.unresolved = why
        for lit in lits:
            as_role = kind == "role" or lit.startswith("arn:") and ":role/" in lit
            if as_role and lit.startswith("arn:"):
                hit = [(m.identity.id, m.possible) for m in arn_to_identity(ag, lit).matches]
                if len(hit) > 1:
                    hit = [(i, True) for i, _p in hit]
            else:
                hit = _match_named(graph, node, lit, "role" if as_role else "instance-profile", roles_pool if as_role else profile_pool)
            dest = out.roles if as_role else out.profiles
            for rid, poss in hit:
                dest[rid] = dest.get(rid, True) and poss
            if not hit:
                out.unresolved = out.unresolved or f"{safe_inline(lit, 120)} names no {'role' if as_role else 'instance profile'} in the code"
                out.literal = out.literal or lit
        return out

    profile_roles: dict[str, _Linked] = {p.id: link(p, "role", "role") for p in profiles}
    seen: set[tuple[str, str]] = set()

    def gap(W: "NodeRecord", why: str, literal: str) -> None:
        if (W.id, why) in seen:
            return
        seen.add((W.id, why))
        if W.type == "aws_lambda_function":
            value, kind = _literal(graph, W, "function_name") or "", "lambda"
        elif W.type == "aws_ecs_task_definition":
            value, kind = _literal(graph, W, "family") or "", "ecs_task"
        elif W.type not in ("aws_instance", "aws_launch_template", "aws_launch_configuration"):
            value, kind = "", ""  # no read-only command names this type's role
        else:
            value, kind = (_name_tail(literal) if literal else ""), "instance_profile"
        ag.gaps.append(Gap(W.id, f"which role {safe_inline(W.id, 120)} runs as is not known: {why}", W.file, W.start_line,
                           GapQuestion.WORKLOAD_ROLE_UNRESOLVED, value, kind))

    for node in graph.nodes:
        attrs = WORKLOAD_LINKS.get(node.type) if node.kind == "resource" else None
        if attrs is None:
            continue
        roles: dict[str, bool] = {}

        def add(rid: str, possible: bool) -> None:
            roles[rid] = roles.get(rid, True) and possible  # two routes to one role: the surer one counts

        for attr in attrs:
            linked = link(node, attr, "profile" if attr in _PROFILE_ATTRS else "role")
            for rid, poss in linked.roles.items():
                add(rid, poss)
            for pid, ppossible in linked.profiles.items():
                inner = profile_roles.get(pid)
                if inner is None:
                    continue
                for rid, poss in inner.roles.items():
                    add(rid, poss or ppossible)
                if inner.unresolved:
                    prof = graph.by_id.get(pid)
                    gap(node, f"instance profile {safe_inline(pid, 120)}: {inner.unresolved}",
                        (_literal(graph, prof, "name") or "") if prof is not None else "")
            if linked.unresolved:
                gap(node, linked.unresolved, linked.literal)
        for rid, poss in roles.items():
            ag.workloads.setdefault(rid, []).append((node, poss))


def unlinked_workloads(graph: "_Graph") -> dict[str, int]:
    """Count by type of workloads the graph sees but cannot link to a role (UNLINKED_WORKLOAD_TYPES)."""
    out: dict[str, int] = {}
    for n in graph.nodes:
        if n.kind == "resource" and n.type in UNLINKED_WORKLOAD_TYPES:
            out[n.type] = out.get(n.type, 0) + 1
    return dict(sorted(out.items()))


def workload_links(graph: "_Graph", role: "NodeRecord") -> list[tuple["NodeRecord", bool]]:
    """(workload, link possible) for each workload that runs as the role."""
    return list(cached_access_graph(graph).workloads.get(role.id, ()))


def workloads_for_role(graph: "_Graph", role: "NodeRecord") -> list["NodeRecord"]:
    return [w for w, _p in workload_links(graph, role)]


def _sensitive_ids(graph: "_Graph") -> frozenset[str]:
    """Resources the sensitivity closure found secret attributes on; sensitivity.compute alone decides."""
    cached = getattr(graph, "_sensitive_ids", None)
    if cached is None:
        from . import sensitivity

        closure = sensitivity.compute(list(graph.nodes))
        cached = frozenset(i for i, attrs in closure.secret_attrs.items() if attrs)
        setattr(graph, "_sensitive_ids", cached)
    return cached


def _target_caps(graph: "_Graph", B: Identity, rB: IdentityReach) -> list[Capability]:
    """What a reachable identity can do that matters, independent of who reaches it: escalation catalog hits,
    stored credentials it can read, resources the sensitivity closure marked. Nothing is compared with anyone."""
    sensitive = _sensitive_ids(graph)
    caps: list[Capability] = []
    for eid, lvl in rB.escalations.items():
        caps.append(Capability("escalation", eid, B.id, lvl is Level.POSSIBLE))
    for nid, hop in rB.credential_hops.items():
        caps.append(Capability("sensitive", f"can obtain stored credentials in {safe_inline(nid, 120)}", nid, hop.possible, hop.grant))
    seen: set[tuple[str, str]] = set()
    for e in rB.resources:
        if e.resource in sensitive and (e.resource, e.action) not in seen:
            seen.add((e.resource, e.action))
            caps.append(Capability("sensitive", f"{safe_inline(e.action, 80)} on {safe_inline(e.resource, 160)}", e.resource,
                                   e.possible, e.grant, entry=e))
    return caps


def _prove_lacking(cap: Capability, rA: IdentityReach, A_resolved: bool) -> Capability:
    """Set `lacking` only on a proof: A's operands are all resolved and none matches the capability."""
    if not A_resolved or cap.possible:
        return cap
    if cap.tier == "escalation":
        lacking = cap.resource != "" and cap.what not in rA.escalations
    elif cap.entry is not None:
        lacking = entry_status(cap.entry, rA.resources) == "lacks"
    elif cap.tier == "sensitive":
        lacking = cap.resource not in rA.credential_hops
    else:
        lacking = False
    return replace(cap, lacking=lacking)


@dataclass(frozen=True)
class Acc002Result:
    workload: "NodeRecord"
    path: tuple[HopSpec, ...]
    possible: bool
    payload: dict[str, Any]
    reason: str = ""  # why it is only possible; "" when certain
    settle: tuple[settle.Step, ...] = ()  # how to settle the trust or workload link that is only possible (settle.py)


REASON_LINK = "workload-to-role link not proven"
REASON_CREDENTIAL = "stored credential read not proven"
REASON_CREDENTIAL_USE = "stored credential is readable but what it opens is not in this code"


def _credential_reason(hops: Sequence[Any]) -> str:
    """A credential hop whose grant is proven is possible only because the code cannot say which identity the stored
    secret unlocks; a hop whose grant is itself conditional or unresolved is possible because the read is not proven."""
    unproven = [h for h in hops if h.possible]
    if unproven:
        return REASON_CREDENTIAL
    first = hops[0]
    where = f" (grant at {_where(first.grant)})" if getattr(first, "grant", None) is not None else ""
    return f"{REASON_CREDENTIAL_USE}: {safe_inline(first.node.id, 120)}{where}"
REASON_OMITTED = "more reachable identities carry ranked capabilities but are not named here (rendering limit)"
MAX_OMITTED_LISTED = 50  # bound on the omitted identities named in the JSON payload; the count is always exact


def _with_link_possible(res: "Acc002Result", detail: str, steps: tuple[settle.Step, ...]) -> "Acc002Result":
    return replace(res, possible=True, reason="; ".join(dict.fromkeys([r for r in (res.reason, f"{REASON_LINK}: {detail}") if r])),
                   settle=res.settle + tuple(s for s in steps if s not in res.settle))


def _cap_hop(cap: Capability, who: str, fallback: "NodeRecord") -> HopSpec:
    g = cap.grant
    node, file, line = (g.node_id, g.file, g.line) if g else (fallback.id, fallback.file, fallback.start_line)
    return HopSpec(node, file, line, f"{safe_inline(who, 120)} can [{cap.tier}] {cap.what}" + (" (possible)" if cap.possible else "") + (" (the workload's own identity lacks this)" if cap.lacking else ""))


def acc002_results(graph: "_Graph") -> list[Acc002Result]:
    """Per workload W running as A: every identity B reachable by assume chains, with what B can do that matters,
    ranked escalation, stored credentials / sensitive resources, account crossing. Nothing is subtracted: B is
    reported even when A seems to cover it. The label says "broader" only when a ranked capability of B is one A is
    proven to lack; otherwise it says "reachable (possibly broader)". A B with nothing that matters (no catalog hit,
    no credential, nothing sensitive, no account crossing; any unresolved statement counts as a possible catalog hit)
    is the only thing not reported.
    At most MAX_TARGETS_PER_WORKLOAD targets are rendered per workload; the rest is one counted roll-up finding."""
    ag = cached_access_graph(graph)
    out: list[Acc002Result] = []
    target_caps: dict[str, list[Capability]] = {}

    def caps_of(bid: str) -> list[Capability]:
        if bid not in target_caps:
            target_caps[bid] = _target_caps(graph, ag.identities[bid], identity_reach(graph, ag, bid))
        return target_caps[bid]

    for aid, A in ag.identities.items():
        if A.kind != "role":
            continue
        workloads = workload_links(graph, A.node)
        ci_sources = [t for t in ag.federated.get(aid, ()) if t.kind == "github_oidc"]
        if not workloads and not ci_sources:
            continue
        rA = identity_reach(graph, ag, aid)
        a_resolved = not rA.has_possible
        rc = reach(ag, aid)
        cands: list[tuple[tuple[int, int, bool, int, str], str, Identity, bool]] = []
        for bid, edges in rc.paths.items():
            B = ag.identities.get(bid)
            if B is None or bid == aid:
                continue
            base = caps_of(bid)
            cross = _cross_account(A, B)
            if not base and not cross and not _account_unknown(A, B):
                continue  # an unresolved statement is never here: it makes every catalog entry possible, so it is in `base`
            tier = min([TIERS[c.tier] for c in base] + ([TIERS["account"]] if cross or _account_unknown(A, B) else []))
            cands.append(((0 if cross else 1, tier, any(e.possible for e in edges), len(edges), bid), bid, B, cross))
        cands.sort(key=lambda c: c[0])
        sources: list[tuple["NodeRecord", bool, FederatedTrust | None]] = [(W, p, None) for W, p in workloads]
        sources += [(A.node, t.possible or t.sub_state == SUB_UNRESOLVED, t) for t in ci_sources]
        for W, link_possible, ci in sources:
            first = len(out)
            if ci is None:
                link_detail = (f"role {safe_inline(aid, 120)} is named by a literal that may match several identities or an unknown "
                               f"account (workload {safe_inline(W.id, 120)})")
                w_hop = HopSpec(W.id, W.file, W.start_line, f"{safe_inline(W.type, 60)} {safe_inline(W.id, 120)} runs as {safe_inline(aid, 120)}"
                                + (" (possible: the role is named by a literal that may match several identities or an unknown account)" if link_possible else ""))
            else:
                link_detail = (f"the trust statement, sub condition or provider of {safe_inline(aid, 120)} at "
                               f"{safe_inline(ci.file, 120)}:{ci.line} is not resolved")
                w_hop = HopSpec(W.id, ci.file, ci.line, f"CI job of GitHub Actions ({ci_subject(ci)}) assumes {safe_inline(aid, 120)} through OIDC provider {safe_inline(ci.provider, 120)}"
                                + (" (possible: the trust statement, its sub condition or the provider is not resolved)" if link_possible else ""))
            if rA.credential_hops:
                hops = sorted(rA.credential_hops.values(), key=lambda h: h.node.id)
                path = [w_hop] + [HopSpec(h.node.id, h.node.file, h.node.start_line,
                                          f"{safe_inline(aid, 120)} can obtain stored credentials in {safe_inline(h.node.id, 120)}"
                                          + (" (possible)" if h.possible else ""))
                                  for h in hops]
                out.append(Acc002Result(W, tuple(path), True, reason=_credential_reason(hops), payload={
                    "rank_key": f"{TIERS['sensitive']}|{W.id}|{aid}", "target": aid, "target_account": A.account,
                    "label": LABEL_REACHABLE, "capabilities": [], "credential_hops": [h.node.id for h in hops],
                    "gaps": list(gaps_touching(graph, {aid, W.id} | {h.node.id for h in hops}))}))
            for key, bid, B, cross in cands[:MAX_TARGETS_PER_WORKLOAD]:
                res = _target_result(graph, ag, W, w_hop, A, rA, a_resolved, B, cross, rc.paths[bid], caps_of(bid))
                link_steps = (settle.link_step(W.id),) if ci is None else (settle.trust_step(A.name, aid),)
                out.append(_with_link_possible(res, link_detail, link_steps) if link_possible else res)
            rest = cands[MAX_TARGETS_PER_WORKLOAD:]
            if rest:
                note = (f"{len(rest)} more identities reachable from {safe_inline(W.id, 120)} carry ranked capabilities "
                        f"and are omitted from rendering (showing the {MAX_TARGETS_PER_WORKLOAD} highest ranked)")
                graph.note_unknown(W, f"access graph: {note}")
                out.append(Acc002Result(W, (w_hop, HopSpec(W.id, W.file, W.start_line, note)), True,
                                        reason=f"{len(rest)} {REASON_OMITTED}", payload={
                    "rank_key": f"9|{W.id}|~omitted", "target": aid, "target_account": A.account, "label": LABEL_REACHABLE,
                    "omitted": len(rest), "omitted_targets": [safe_inline(c[1], 160) for c in rest[:MAX_OMITTED_LISTED]],
                    "capabilities": [], "credential_hops": [],
                    "gaps": list(gaps_touching(graph, {aid, W.id}))}))
            if ci is not None:  # the source is a CI workflow, not a resource that runs as the role
                tag = {"source": "ci", "ci": {"provider": safe_inline(ci.provider, 160), "sub": safe_inline(ci_subject(ci), 240), "sub_state": ci.sub_state}}
                out[first:] = [replace(r, payload={**r.payload, **tag}) for r in out[first:]]
    return out


def _cap_actions(caps: Sequence[Capability]) -> list[str]:
    """Action names behind the capabilities: the entry's own action, or the escalation catalog's actions for an id."""
    by_id = {e.id: [*e.requires, *e.actions] for e in load_escalation()}
    out: list[str] = []
    for c in caps:
        out.extend([c.entry.action] if c.entry is not None else by_id.get(c.what, []) if c.tier == "escalation" else [])
    return out


def _sim_payload(ident: Identity, actions: Sequence[str]) -> dict[str, Any]:
    cmd = identity_simulate_cmd(ident, [a for a in actions if _SIM_ACTION_RE.fullmatch(a)][:_SIM_MAX_ACTIONS])
    return {"simulate_cmd": [safe_inline(a, 300) for a in cmd]} if cmd else {}


def _caps_reason(caps: Sequence[Capability]) -> str:
    """No capability of the target is certain: name the first possible one and the statement that makes it possible."""
    for c in caps:
        if c.grant is not None:
            detail = (_unresolved_reason([c.grant]) if _uncertain(c.grant.statement)
                      else f"{REASON_SCOPE} (statement in the block at {_where(c.grant)})")
            return f"no capability of the target is certain ({safe_inline(c.what, 120)}): {detail}"
    return "no capability of the target is certain: its account or permissions are not resolved"


def _target_result(graph: "_Graph", ag: AccessGraph, W: "NodeRecord", w_hop: HopSpec, A: Identity, rA: IdentityReach,
                   a_resolved: bool, B: Identity, cross: bool, edges: tuple[Edge, ...], base: list[Capability]) -> Acc002Result:
    rB = identity_reach(graph, ag, B.id)
    caps = [_prove_lacking(c, rA, a_resolved) for c in base]
    if cross:
        caps.append(Capability("account", f"assumes into account {safe_inline(B.account or '?', 20)}", B.id, False, None, a_resolved))
    elif _account_unknown(A, B):  # same account is unproven, so crossing one is possible
        caps.append(Capability("account", f"may assume into another account (the account of {safe_inline(B.id, 120)} or of its caller is unknown)", B.id, True))
    caps = rank_caps(caps)
    label = LABEL_BROADER if any(c.lacking and not c.possible for c in caps) else LABEL_REACHABLE
    path_poss = any(e.possible for e in edges)
    path = [w_hop] + _path_hops(ag, edges)
    path.extend(_cap_hop(c, B.id, B.node) for c in caps[:MAX_CAPS_RENDERED])
    if len(caps) > MAX_CAPS_RENDERED:
        path.append(HopSpec(B.id, B.node.file, B.node.start_line, f"{len(caps) - MAX_CAPS_RENDERED} further capabilities of {safe_inline(B.id, 120)} are not rendered (omitted)"))
    possible = path_poss or not any(not c.possible for c in caps)
    reason = "; ".join(r for r in (_trust_reason(edges) if path_poss else "",
                                   _caps_reason(caps) if not any(not c.possible for c in caps) else "") if r)
    steps = _edge_steps(ag, edges) if path_poss else ()
    if not any(not c.possible for c in caps):  # no capability is certain: read what the target is attached to
        steps += settle.attachments_steps(B.name, B.kind, _identity_policy_arn(ag, B.id),
                                          question=unresolved.ATTACHMENTS)
    return Acc002Result(W, tuple(path), possible, reason=reason if possible else "", settle=steps, payload={
        "cross_account": cross,
        "rank_key": f"{TIERS[caps[0].tier]}|{W.id}|{B.id}", "target": B.id, "target_account": B.account, "label": label,
        "capabilities": [{"tier": c.tier, "what": c.what, "resource": c.resource, "possible": c.possible, "lacking": c.lacking}
                         for c in caps[:MAX_CAPS_RENDERED * 4]],
        "capabilities_omitted": max(0, len(caps) - MAX_CAPS_RENDERED * 4),
        "credential_hops": sorted(rB.credential_hops),
        "gaps": list(gaps_touching(graph, {A.id, B.id, W.id} | {h.node for h in path})),
        **_sim_payload(B, _cap_actions(caps))})


# ---- gap records: what could not be resolved, the one read-only command that would settle it, and how much it matters ----

_NAME_RE = re.compile(r"[\w+=,.@-]{1,64}", re.ASCII)
_ARN_VALUE_RE = re.compile(r"arn:aws[a-z-]*:(?:iam|kms|s3)::?\d{0,12}:[\w+=,./@:-]+", re.ASCII)
_BUCKET_RE = re.compile(r"[a-z0-9.-]{3,63}", re.ASCII)
_FUNCTION_RE = re.compile(r"[\w-]{1,64}", re.ASCII)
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
        "group": (("aws", "iam", "list-attached-group-policies", "--group-name"), _NAME_RE, ()),
    },
    GapQuestion.MANAGED_POLICY_UNKNOWN: {
        "": (("aws", "iam", "get-policy", "--policy-arn"), _ARN_VALUE_RE, ()),
    },
    GapQuestion.WORKLOAD_ROLE_UNRESOLVED: {
        "lambda": (("aws", "lambda", "get-function-configuration", "--function-name"), _FUNCTION_RE, ("--query", "Role")),
        "instance_profile": (("aws", "iam", "get-instance-profile", "--instance-profile-name"), _NAME_RE, ()),
        "ecs_task": (("aws", "ecs", "describe-task-definition", "--task-definition"), _FUNCTION_RE, ("--query", "taskDefinition.taskRoleArn")),
    },
    GapQuestion.RESOURCE_POLICY_UNRESOLVED: {
        "bucket": (("aws", "s3api", "get-bucket-policy", "--bucket"), _BUCKET_RE, ()),
        "key": (("aws", "kms", "get-key-policy", "--key-id"), _KEY_ID_RE, ("--policy-name", "default")),
    },
}

# inline policies are read by name, not listed as attachments: list the names, then read the document
_INLINE: dict[str, tuple[tuple[str, ...], tuple[str, ...], str]] = {
    "role": (("aws", "iam", "list-role-policies", "--role-name"), ("aws", "iam", "get-role-policy", "--role-name"), "--policy-name"),
    "user": (("aws", "iam", "list-user-policies", "--user-name"), ("aws", "iam", "get-user-policy", "--user-name"), "--policy-name"),
    "group": (("aws", "iam", "list-group-policies", "--group-name"), ("aws", "iam", "get-group-policy", "--group-name"), "--policy-name"),
}
VERSION_ID_PLACEHOLDER = "<DefaultVersionId>"

# questions whose command takes no value: fixed argv, read-only
_FIXED_COMMAND: dict[GapQuestion, tuple[str, ...]] = {
    GapQuestion.ACCOUNT_UNRESOLVED: settle.GET_CALLER,  # the account of the credentials in use; the code decides it only through allowed_account_ids
    GapQuestion.SERVICE_ACCOUNT_UNRESOLVED: settle.KUBECTL_SA,  # the cluster's service accounts with their eks.amazonaws.com/role-arn annotation
}

_NO_COMMAND = {
    # no command: reading applied state means running terraform in the scanned stack, which runs the repo's code
    GapQuestion.ARN_UNRESOLVED: "no AWS call settles this; read the address's applied value " + settle.TRUSTED_STATE + ", or pin the literal ARN in the code",
}


def gap_cmd(question: GapQuestion, value: str, kind: str = "", account: str = "") -> tuple[str, ...] | None:
    """The only place a settle command is built: fixed argv template, one substituted value that must full-match an
    anchored pattern. Anything else (empty, leading '-', URL, space, shell syntax, endpoint override) is None.
    A bucket is named by the code's author, who may own it: the command is only built when the account that should
    own it is known, and it pins that owner so a bucket owned by someone else is refused, not queried."""
    if question in _FIXED_COMMAND:
        return _FIXED_COMMAND[question]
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


def gap_cmds(question: GapQuestion, value: str, kind: str = "", account: str = "", inline: bool = False,
             policy_name: str = "") -> tuple[tuple[str, ...], ...]:
    """The ordered read-only commands that together settle a gap; the first is what gap_cmd returns. Same construction:
    fixed templates, every substituted value must full-match an anchored pattern. Empty when none can be built."""
    if question is GapQuestion.PERMISSION_UNRESOLVED and inline and kind in _INLINE:
        listing, getting, flag = _INLINE[kind]
        if not isinstance(value, str) or value.startswith("-") or _NAME_RE.fullmatch(value) is None:  # pyright: ignore[reportUnnecessaryIsInstance]
            return ()
        out = [listing + (value,)]
        if isinstance(policy_name, str) and not policy_name.startswith("-") and _NAME_RE.fullmatch(policy_name):  # pyright: ignore[reportUnnecessaryIsInstance]
            out.append(getting + (value, flag, policy_name))
        return tuple(out)
    first = gap_cmd(question, value, kind, account)
    if first is None:
        return ()
    if question is GapQuestion.MANAGED_POLICY_UNKNOWN:
        return (first, ("aws", "iam", "get-policy-version", "--policy-arn", value, "--version-id", VERSION_ID_PLACEHOLDER))
    return (first,)


_SIM_ARN_RE = re.compile(r"arn:aws[a-z-]*:iam::\d{12}:(?:role|user)/[\w+=,./@-]{1,512}", re.ASCII)
_SIM_ACTION_RE = re.compile(r"[a-z0-9-]{1,40}:[A-Za-z0-9*?]{1,128}", re.ASCII)
_SIM_MAX_ACTIONS = 20


def simulate_cmd(principal_arn: str | None, actions: Sequence[str]) -> tuple[str, ...] | None:
    """The one place the simulate-principal-policy settle line is built: fixed argv, the principal ARN and every action
    name must full-match an anchored pattern, the resource is the fixed wildcard. None when any value is missing or odd,
    so the finding simply carries no line (and keeps whatever confidence it had)."""
    if not isinstance(principal_arn, str) or _SIM_ARN_RE.fullmatch(principal_arn) is None:  # pyright: ignore[reportUnnecessaryIsInstance]
        return None
    names = list(dict.fromkeys(actions))
    if not names or len(names) > _SIM_MAX_ACTIONS or any(_SIM_ACTION_RE.fullmatch(a) is None for a in names):
        return None
    return ("aws", "iam", "simulate-principal-policy", "--policy-source-arn", principal_arn,
            "--action-names", *names, "--resource-arns", "*")


def identity_simulate_cmd(ident: Identity, actions: Sequence[str]) -> tuple[str, ...] | None:
    """simulate_cmd for a role or user whose account, partition and full name are all literal in the code."""
    if ident.kind not in ("role", "user") or ident.account is None or ident.partition is None or ident.full_name is None:
        return None
    return simulate_cmd(f"arn:{ident.partition}:iam::{ident.account}:{ident.kind}/{ident.full_name}", actions)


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
    GapQuestion.RESOURCE_POLICY_UNRESOLVED: "the resource policy of the bucket or key",
    GapQuestion.WORKLOAD_ROLE_UNRESOLVED: "which role this workload runs as",
    GapQuestion.ACCOUNT_UNRESOLVED: "the account the identity's stack deploys to",
    GapQuestion.SERVICE_ACCOUNT_UNRESOLVED: "which Kubernetes service account runs as this role",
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
    settle_cmds: tuple[tuple[str, ...], ...] = ()  # every command in order; settle_cmd is the first

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource": safe_inline(self.resource, 160), "question": self.question.value,
            "why_unresolved": safe_inline(self.why_unresolved, 240), "evidence_needed": safe_inline(self.evidence_needed, 400),
            "settle_cmd": [safe_inline(a, 300) for a in self.settle_cmd] if self.settle_cmd else None,
            "settle_cmds": [[safe_inline(a, 300) for a in c] for c in self.settle_cmds],
            "file": safe_inline(self.file, 300), "line": self.line, "on_path": self.on_path, "rank_key": safe_inline(self.rank_key, 400),
        }


def _permission_gaps(graph: "_Graph", ag: AccessGraph) -> None:
    """Identities whose effective statements are unresolved or reference a policy the built-in table cannot read."""
    seen: set[tuple[str, GapQuestion, str]] = set()

    def add(ident: Identity, q: GapQuestion, why: str, g: Grant, value: str, kind: str) -> None:
        key = (ident.id, q, value)
        if key not in seen:
            seen.add(key)
            inline, pname = False, ""
            node = graph.by_id.get(g.node_id)
            if q is GapQuestion.PERMISSION_UNRESOLVED and node is not None and node.type in _INLINE_TYPES:
                inline = True
                names = graph._literal_candidates(node, ("name",))  # pyright: ignore[reportPrivateUsage]
                pname = names[0] if len(names) == 1 else ""
            ag.gaps.append(Gap(ident.id, why, g.file, g.line, q, value, kind, True, inline=inline, policy_name=pname))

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


def _closure(start: set[str], adj: dict[str, list[str]]) -> set[str]:
    seen = set(start)
    stack = list(start)
    while stack:
        for v in adj.get(stack.pop(), ()):
            if v not in seen:
                seen.add(v)
                stack.append(v)
    return seen


def _on_path_ids(graph: "_Graph", ag: AccessGraph) -> set[str]:
    """Identities on a path that ends at an escalation, a sensitive resource or credentials, or an account
    crossing. One condensed pass answers "does this identity reach an interesting identity" and "which accounts
    does it reach"; the path members are forward-reachable from such an identity and can reach a target."""
    idx = _reach_index(graph, ag)
    succ: dict[str, list[str]] = {n: [e.dst for e in es] for n, es in ag.edges.items()}
    pred: dict[str, list[str]] = {}
    for n, vs in succ.items():
        for v in vs:
            pred.setdefault(v, []).append(n)
    out: set[str] = set(idx.interesting)
    starts = {a for a in ag.identities if idx.every.caps_from(a) >> idx.interesting_bit & 1}
    if starts:
        out |= starts | (_closure(starts, succ) & _closure(set(idx.interesting), pred))
    # an account crossing: a node lies on a walk from an identity of one account to an identity of another when the
    # accounts that reach it and the accounts it reaches are not one and the same single account
    nodes = list(ag.identities) + list(ag.hubs)
    accounts = {i: ident.account for i, ident in ag.identities.items()}
    back = reachindex.summarize(nodes, pred, {}, accounts)
    for n in nodes:
        fwd, src = idx.every.accounts_from(n), back.accounts_from(n)
        if fwd and src and not (len(fwd) == 1 and fwd == src):
            out.add(n)
    return out


def _record(graph: "_Graph", gap: Gap, on_path: bool) -> GapRecord:
    q = gap.question or GapQuestion.ARN_UNRESOLVED
    value = gap.value or (gap.identity if q is GapQuestion.ARN_UNRESOLVED else "")  # an ARN gap names the resource whose reference did not resolve
    cmds = gap_cmds(q, value, gap.kind, gap.account, gap.inline, gap.policy_name)
    cmd = cmds[0] if cmds else None
    needed = _NEEDED[q]
    if gap.inline and cmds:
        evidence = f"{needed}: run {' then '.join(' '.join(c) for c in cmds)}"
        evidence += ("; it lists the inline policy names, then read the one in question with get-" + gap.kind + "-policy --policy-name <that name>" if len(cmds) == 1 else "; the second reads the inline policy document")
        evidence += " and compare it with the code"
    elif len(cmds) > 1:
        evidence = (f"{needed}: run {' then '.join(' '.join(c) for c in cmds)}, using the DefaultVersionId that the first call "
                    f"returns as the version id of the second, and compare the document with the code")
    elif cmd is not None:
        evidence = f"{needed}: run {' '.join(cmd)} and compare it with the code"
    else:
        evidence = f"{needed}: {_no_cmd_reason(q, value, gap.kind, gap.account)}"
    return GapRecord(
        gap.identity, q, gap.why, evidence, cmd, gap.file, gap.line, on_path,
        f"{0 if on_path else 1}|{QUESTION_ORDER[q]:02d}|{gap.identity}|{gap.line}", cmds,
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
    on_path = _on_path_ids(graph, ag)
    sensitive = _sensitive_ids(graph)
    records: dict[tuple[str, GapQuestion, str], GapRecord] = {}
    for gap in gaps:
        rec = _record(graph, gap, gap.question in (GapQuestion.WORKLOAD_ROLE_UNRESOLVED, GapQuestion.SERVICE_ACCOUNT_UNRESOLVED) or gap.identity in on_path or gap.identity in sensitive)
        records.setdefault((rec.resource, rec.question, gap.value), rec)  # one question per resource and value
    out = sorted(records.values(), key=lambda r: (r.rank_key, r.file, r.why_unresolved))
    setattr(graph, "_gap_records", out)
    return out


def gaps_touching(graph: "_Graph", node_ids: set[str]) -> tuple[dict[str, Any], ...]:
    """Gap records whose resource is one of the nodes a finding's path runs through."""
    records = gap_records(graph)
    by_resource = getattr(graph, "_gap_by_resource", None)
    if by_resource is None or by_resource[0] is not records:
        index: dict[str, list[tuple[int, GapRecord]]] = {}
        for pos, r in enumerate(records):
            index.setdefault(r.resource, []).append((pos, r))
        by_resource = (records, index)
        setattr(graph, "_gap_by_resource", by_resource)
    hit = sorted(pr for n in node_ids for pr in by_resource[1].get(n, ()))
    return tuple(r.to_dict() for _pos, r in hit)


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


def _account_unknown(a: Identity, b: Identity) -> bool:
    """One side has no known account, so "same account" is not proven."""
    return a.account is None or b.account is None


def _cross_account(a: Identity, b: Identity) -> bool:
    return a.account is not None and b.account is not None and a.account != b.account


GrowthKey = tuple[str, ...]  # ("can_assume", B) | ("escalation", eid) | ("credential", node) | ("resource", res, action)


@dataclass
class _GrowthView:
    """One snapshot's reach for the delta, condensed. Every identity B holds a set of keys locally (itself, the
    escalations, credential hops and resource entries of its own statements), at any level and certain-only. The
    keys an identity A reaches are the union over everything reachable from it, which the condensed assume graph
    gives per component: over all edges for "reachable at all", over certain edges and certain keys for "certain".
    A reaches B certainly exactly when a path of certain edges exists, which is when the per-identity search found a
    path with no possible hop. Nothing here walks out from each identity."""
    ag: AccessGraph
    index: ReachIndex
    local: dict[bool, dict[str, set[GrowthKey]]]  # certain? -> identity -> keys it holds itself
    closed: dict[bool, list[frozenset[GrowthKey]]]  # certain? -> component -> keys reachable from it
    is_ref: dict[tuple[str, str], bool]
    roles_of: dict[str, list[str]]  # workload id -> roles it runs as, in identity order
    resources: dict[str, list[Entry]]
    _entries: list[frozenset[Entry]] | None = field(default=None, repr=False)
    _holders: dict[bool, dict[GrowthKey, frozenset[str]]] = field(default_factory=dict, repr=False)
    _holder_accounts: dict[tuple[bool, GrowthKey], frozenset[str]] = field(default_factory=dict, repr=False)
    _nearest: dict[tuple[bool, frozenset[str]], dict[str, str]] = field(default_factory=dict, repr=False)

    def cond(self, certain: bool) -> reachindex.Condensed:
        return self.index.certain if certain else self.index.every

    def comps(self, ids: list[str], certain: bool) -> tuple[int, ...]:
        c = self.cond(certain).comp_of
        return tuple(sorted({c[i] for i in ids}))

    def keys(self, comps: tuple[int, ...], certain: bool) -> frozenset[GrowthKey]:
        sets = self.closed[certain]
        if len(comps) == 1:
            return sets[comps[0]]
        return frozenset().union(*(sets[c] for c in comps))

    def entries(self, comps: tuple[int, ...]) -> frozenset[Entry]:
        """Every resource entry of every identity reachable over any edge: what a head entry is checked against."""
        if self._entries is None:
            self._entries = reachindex.closure_sets(self.index.every, self.resources)
        return frozenset().union(*(self._entries[c] for c in comps))

    def holders(self, key: GrowthKey, certain: bool) -> frozenset[str]:
        table = self._holders.get(certain)
        if table is None:
            inv: dict[GrowthKey, set[str]] = {}
            for iid, ks in self.local[certain].items():
                for k in ks:
                    if k[0] != "can_assume":
                        inv.setdefault(k, set()).add(iid)
            table = self._holders[certain] = {k: frozenset(v) for k, v in inv.items()}
        return table.get(key, frozenset())

    def holder_accounts(self, key: GrowthKey, certain: bool) -> frozenset[str]:
        hit = self._holder_accounts.get((certain, key))
        if hit is None:
            accts = (self.ag.identities[i].account for i in self.holders(key, certain))
            hit = self._holder_accounts[(certain, key)] = frozenset(a for a in accts if a is not None)
        return hit

    def witness(self, start: str, key: GrowthKey, certain: bool) -> str:
        """The holder of `key` that `start` reaches first: for a certain item over certain edges, otherwise by
        (possible hops, hops) over every edge, the order the per-identity search discovered holders in."""
        holders = self.holders(key, certain)
        nxt = self._nearest.get((certain, holders))
        if nxt is None:
            def cost(u: str, v: str) -> int:
                e = self.ag.edge(u, v)
                return 0 if certain or (e is not None and not e.possible) else 1
            nxt = self._nearest[(certain, holders)] = reachindex.nearest(self.cond(certain), holders, cost)
        node = start
        while node not in holders and node in nxt:
            node = nxt[node]
        return node


def _growth_view(graph: "_Graph") -> _GrowthView:
    ag = cached_access_graph(graph)
    index = _reach_index(graph, ag)
    every: dict[str, set[GrowthKey]] = {}
    certain: dict[str, set[GrowthKey]] = {}
    is_ref: dict[tuple[str, str], bool] = {}
    roles_of: dict[str, list[str]] = {}
    resources: dict[str, list[Entry]] = {}
    for bid, B in ag.identities.items():
        r = identity_reach(graph, ag, bid)
        ke: set[GrowthKey] = {("can_assume", bid)}
        kc: set[GrowthKey] = {("can_assume", bid)}
        for eid, lvl in r.escalations.items():
            ke.add(("escalation", eid))
            if lvl is not Level.POSSIBLE:
                kc.add(("escalation", eid))
        for nid, hop in r.credential_hops.items():
            ke.add(("credential", nid))
            if not hop.possible:
                kc.add(("credential", nid))
        for e in r.resources:
            k = ("resource", e.resource, e.action)
            ke.add(k)
            is_ref.setdefault((e.resource, e.action), e.is_ref)
            if not e.possible:
                kc.add(k)
        every[bid], certain[bid], resources[bid] = ke, kc, r.resources
        if B.kind == "role":
            for W in workloads_for_role(graph, B.node):
                roles_of.setdefault(W.id, []).append(bid)
    closed = {False: reachindex.closure_sets(index.every, every), True: reachindex.closure_sets(index.certain, certain)}
    return _GrowthView(ag, index, {False: every, True: certain}, closed, is_ref, roles_of, resources)


def reach_growth(base: "_Graph", head: "_Graph") -> list[GrowthItem]:
    """Items in reach(head) that are not in reach(base) or that were only possible there and are certain now,
    ranked most serious first. A head item that is possible still counts. Both sides come from the same analysis,
    so an item's confidence is comparable across them.

    Per subject (an identity, or a workload through the roles it runs as) the head keys are diffed against the base
    keys of the same subject: grown = (reachable in head - reachable in base) | (certain in head - certain in base),
    possible = not certain in head. Subjects whose components match share one diff, so on a hub graph where every
    role reaches every other the work is one set difference, not one search per role."""
    b, h = _growth_view(base), _growth_view(head)
    sensitive = _sensitive_ids(head)
    diffs: dict[tuple[tuple[int, ...], ...], list[tuple[GrowthKey, bool]]] = {}
    statuses: dict[tuple[Any, ...], str] = {}

    def grown(h_ids: list[str], b_ids: list[str]) -> tuple[list[tuple[GrowthKey, bool]], tuple[int, ...]]:
        he, hc = h.comps(h_ids, False), h.comps(h_ids, True)
        be, bc = b.comps(b_ids, False), b.comps(b_ids, True)
        hit = diffs.get((he, hc, be, bc))
        if hit is None:
            He, Hc = h.keys(he, False), h.keys(hc, True)
            Be: frozenset[GrowthKey] = b.keys(be, False) if be else frozenset()
            Bc: frozenset[GrowthKey] = b.keys(bc, True) if bc else frozenset()
            hit = diffs[(he, hc, be, bc)] = sorted((k, k not in Hc) for k in (He - Be) | (Hc - Bc))
        return hit, be

    def status(be: tuple[int, ...], entry: Entry) -> str:
        key = (be, entry)
        hit = statuses.get(key)
        if hit is None:
            hit = statuses[key] = entry_status(entry, list(b.entries(be)) if be else [])
        return hit

    out: list[GrowthItem] = []
    for aid, A in h.ag.identities.items():
        items, be = grown([aid], [aid] if aid in b.ag.identities else [])
        for key, possible in items:
            kind = key[0]
            if kind == "can_assume":
                bid = key[1]
                if bid == aid:
                    continue
                tier = "account" if _cross_account(A, h.ag.identities[bid]) else "other"
                out.append(GrowthItem(aid, kind, tier, f"can assume {safe_inline(bid, 120)}", bid, possible))
            elif kind == "escalation":
                via = h.witness(aid, key, not possible)
                out.append(GrowthItem(aid, kind, "escalation", f"{key[1]} via {safe_inline(via, 120)}", via, possible))
            elif kind == "credential":
                nid = key[1]
                out.append(GrowthItem(aid, kind, "sensitive", f"can obtain stored credentials in {safe_inline(nid, 120)}",
                                      nid, possible))
            else:
                res, action = key[1], key[2]
                is_ref = h.is_ref[(res, action)]
                st = status(be, Entry(res, action, possible, None, is_ref))
                if st == "covered":
                    continue
                if res in sensitive:
                    tier = "sensitive"
                elif A.account is None or h.holder_accounts(key, not possible) <= {A.account}:
                    tier = "other"  # no holder in another known account: no witness can cross
                else:
                    tier = "account" if _cross_account(A, h.ag.identities[h.witness(aid, key, not possible)]) else "other"
                out.append(GrowthItem(aid, kind, tier, f"{safe_inline(action, 80)} on {safe_inline(res, 160)}", res,
                                      possible or st == "unknown", is_ref))
    for wid, roles in h.roles_of.items():
        items, _be = grown(roles, b.roles_of.get(wid, []))
        for key, possible in items:
            if key[0] != "can_assume":
                continue
            bid = key[1]
            # the role it is reached through: the first (in identity order) that reaches it at the item's level
            via = next(r for r in roles if key in h.keys(h.comps([r], not possible), not possible))
            tier = "account" if _cross_account(h.ag.identities[via], h.ag.identities[bid]) else "other"
            out.append(GrowthItem(wid, "identity", tier, f"can reach identity {safe_inline(bid, 120)}", bid, possible))
    return sorted(out, key=lambda i: (TIERS[i.tier], i.identity, i.kind, i.what))
