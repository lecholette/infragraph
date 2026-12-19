"""Exposure and hardening checks over the indexed infrastructure graph."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from importlib import resources
from pathlib import Path
from typing import Any, Mapping

from infragraph_slicer import confine, iam, netcheck, plan_ingest, progress, store, unresolved, values, verdict
from infragraph_slicer import settle as settle_mod
from infragraph_slicer.netcheck import IngressRule
from infragraph_slicer.refs import extract_refs
from infragraph_slicer.scope import infer_scope
from infragraph_slicer.safe_text import safe_inline, safe_json_dumps
from infragraph_slicer.slicer import _Node
from infragraph_slicer.store import DiagnosticRecord, NodeRecord

SEVERITIES = ("low", "medium", "high")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}
SINK_TYPES = frozenset(
    {
        "aws_db_instance",
        "aws_rds_cluster",
        "aws_rds_cluster_instance",
        "aws_instance",
        "aws_eks_cluster",
        "aws_lb",
        "aws_launch_template",
        "aws_autoscaling_group",
        "aws_eks_node_group",
        "aws_ecs_service",
    }
)
SINK_PREFIXES = ("aws_elasticache_",)
RDS_TYPES = frozenset({"aws_db_instance", "aws_rds_cluster"})
PUBLIC_ACCESS_FLAGS = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)
SENSITIVE_POLICY_TYPES = frozenset(
    {
        "aws_s3_bucket_policy",
        "aws_kms_key",
        "aws_sqs_queue_policy",
        "aws_sns_topic_policy",
        "aws_secretsmanager_secret_policy",
    }
)
POLICY_TARGET_ATTRS = (
    "bucket",
    "key_id",
    "queue_url",
    "topic_arn",
    "resource_arn",
    "secret_arn",
    "queue_arn",
)
WILDCARD_SERVICES = frozenset({"iam", "kms", "s3", "secretsmanager"})
EXP004_REQUIRED_SERVICES = frozenset(
    {"iam", "kms", "s3", "secretsmanager", "sts", "organizations"}
)
TLS_POLICY_PATTERNS = (
    re.compile(r"^ELBSecurityPolicy-TLS13-1-2-"),
    re.compile(r"^ELBSecurityPolicy-TLS13-1-3-"),
    re.compile(r"^ELBSecurityPolicy-FS-1-2-"),
    re.compile(r"^ELBSecurityPolicy-TLS-1-2-"),
)
CLOUDFRONT_TLS_PATTERNS = (re.compile(r"^TLSv1\.2"),)
COMPUTE_TYPES = frozenset(
    {
        "aws_instance",
        "aws_launch_template",
        "aws_launch_configuration",
        "aws_lambda_function",
    }
)
ROLE_POLICY_TYPES = frozenset({"aws_iam_role_policy"})
USER_GROUP_POLICY_TYPES = frozenset({"aws_iam_user_policy", "aws_iam_group_policy"})
ROLE_ATTACHMENT_TYPES = frozenset({"aws_iam_role_policy_attachment", "aws_iam_policy_attachment"})
USER_GROUP_ATTACHMENT_TYPES = frozenset(
    {"aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment"}
)
POLICY_PRINCIPAL_TYPES: dict[str, tuple[str, tuple[str, ...]]] = {
    "aws_iam_role_policy": ("aws_iam_role", ("role", "roles")),
    "aws_iam_user_policy": ("aws_iam_user", ("user", "users")),
    "aws_iam_group_policy": ("aws_iam_group", ("group", "groups")),
}
ATTACHMENT_PRINCIPAL_TYPES: dict[str, tuple[str, tuple[str, ...]]] = {
    "aws_iam_role_policy_attachment": ("aws_iam_role", ("role", "roles")),
    "aws_iam_policy_attachment": ("aws_iam_role", ("role", "roles")),
    "aws_iam_user_policy_attachment": ("aws_iam_user", ("user", "users")),
    "aws_iam_group_policy_attachment": ("aws_iam_group", ("group", "groups")),
}
SG_TYPES = frozenset({"aws_security_group", "aws_default_security_group"})
CLOUDFRONT_TYPES = frozenset(
    {"aws_cloudfront_distribution", "aws_cloudfront_distribution_config"}
)
ARN_ACCOUNT_RE = re.compile(r"arn:[^:]+:iam::(\d{12}):")
ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
INT_RE = re.compile(r"^-?\d+$")
VAR_REF_RE = re.compile(r"^var\.([A-Za-z_][A-Za-z0-9_-]*)(?:\.(?:id|bucket|arn))?$")
ALL_TRUST_PRINCIPALS = [("*", "*")]
CLI_MUTATING_PREFIXES = (
    "put-",
    "create-",
    "delete-",
    "update-",
    "attach-",
    "authorize-",
    "modify-",
)
CLI_OPEN_CIDR_RE = re.compile(
    r"(?<![0-9A-Fa-f:./])(?:0\.0\.0\.0/0|::/0)(?![0-9A-Fa-f:./])"
)
PUBLIC_ACLS = frozenset({"public-read", "public-read-write"})


@dataclass(frozen=True)
class RuleMeta:
    id: str
    severity: str
    title: str
    remediation: str
    enabled: bool = True

    @classmethod
    def from_mapping(
        cls, mapping: Mapping[str, Any], fallback_id: str = ""
    ) -> RuleMeta | None:
        raw_id = mapping.get("id", fallback_id)
        if not isinstance(raw_id, str) or not raw_id:
            return None
        severity = str(mapping.get("severity", "medium"))
        return cls(
            id=raw_id,
            severity=severity if severity in SEVERITY_RANK else "medium",
            title=str(mapping.get("title", raw_id)),
            remediation=str(mapping.get("remediation", "")),
            enabled=bool(mapping.get("enabled", True)),
        )


SCHEMA_VERSION = 2  # exposure JSON: 1 = findings carried title, remediation and full gap objects; 2 = rules table + interned gaps


@dataclass(frozen=True)
class Hop:
    node: str
    file: str
    line: int
    why: str

    def to_dict(self) -> dict[str, Any]:
        return {"node": self.node, "file": self.file, "line": self.line, "why": self.why}


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    anchor: str
    path: list[Hop]
    remediation: str
    contributing_rules: list[str] = field(default_factory=list)
    confidence: str = "confirmed"
    status: str = "active"
    mitigation: Hop | None = None
    access: dict[str, Any] | None = None  # ACC002: rank key, target identity and account, label, capabilities
    possible_reason: str = ""  # why confidence is "possible"; mandatory then (unresolved.require), never defaulted at output
    scope: str = "unknown"  # prod | nonprod | unknown, see scope.py; a tag only, never a reason to drop the finding
    scope_evidence: str = ""
    account: str = ""  # decided stack account, when the finding's stack has one
    account_evidence: str = ""
    settle: list[settle_mod.Step] = field(default_factory=lambda: [])  # possible only: how to settle it (settle.py); never empty then
    module_src: str = ""  # module source@ref of the statement's module; presentation key only, not in to_dict
    live: dict[str, Any] | None = None  # ACC001/ACC002 only, with --live: verdict from a drift snapshot

    def __post_init__(self) -> None:
        if self.confidence == "possible":
            unresolved.require(self.possible_reason)

    def set_possible(self, reason: str) -> None:
        """Downgrade to possible; the reason is required, an earlier more specific one is kept."""
        unresolved.require(self.possible_reason or reason)
        self.confidence = "possible"
        self.possible_reason = self.possible_reason or reason

    def finding_id(self) -> str:
        """Short stable id: rule, anchor, title and the evidence path (node, file, line, why). Confidence is not in it."""
        material = json.dumps(
            [self.rule_id, self.anchor, self.title, [[h.node, h.file, h.line, h.why] for h in self.path]],
            ensure_ascii=False,
            separators=(",", ":"),
        )
        return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:12]

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "anchor": self.anchor,
            "path": [hop.to_dict() for hop in self.path],
            "remediation": self.remediation,
            "contributing_rules": list(self.contributing_rules),
            "confidence": self.confidence,
            "possible_reason": unresolved.require(self.possible_reason) if self.confidence == "possible" else "",
            "id": self.finding_id(),
            "status": self.status,
            "scope": self.scope,
            "scope_evidence": self.scope_evidence,
        }
        if self.account:
            payload["account"] = self.account
            payload["account_evidence"] = self.account_evidence
        if self.confidence == "possible":
            payload["settle"] = [step.to_dict() for step in self.settle]
        if self.mitigation is not None:
            payload["mitigation"] = self.mitigation.to_dict()
        if self.access is not None:
            payload["access"] = self.access
        if self.live is not None:
            payload["live"] = self.live
        return payload


@dataclass
class ExposureResult:
    findings: list[Finding] = field(default_factory=list)
    unknown_values: list[dict[str, Any]] = field(default_factory=list)
    policy_diagnostics: list[DiagnosticRecord] = field(default_factory=list)
    omitted: dict[str, int] = field(default_factory=dict)  # findings a narrowing option left out, by reason
    omitted_possible: int = 0  # of those, how many were unresolved (possible): never to be read as safe
    omitted_cmd: str = ""  # the command that shows everything the filters left out
    live_meta: dict[str, Any] | None = None  # account and fetch time of --live snapshot; markdown summary only
    question_accounts: dict[str, str] = field(default_factory=dict)  # anchor -> decided stack account, for questions view
    accounts: list[dict[str, Any]] = field(default_factory=list)  # one row per stack account, markdown summary only

    def active_findings(self) -> list[Finding]:
        return [finding for finding in self.findings if finding.status == "active"]

    def mitigated_findings(self) -> list[Finding]:
        return [finding for finding in self.findings if finding.status == "mitigated"]

    def to_dict(self) -> dict[str, Any]:
        active = len(self.active_findings())
        mitigated = len(self.mitigated_findings())
        coverage: dict[str, Any] = {
            "active": active,
            "mitigated": mitigated,
            "findings": {"active": active, "mitigated": mitigated},
        }
        if self.unknown_values:
            coverage["unknown_values"] = self.unknown_values
        if self.omitted:
            coverage["omitted"] = dict(self.omitted)
            coverage["omitted_possible"] = self.omitted_possible
            coverage["omitted_cmd"] = self.omitted_cmd
        if self.policy_diagnostics:
            coverage["policy_unparsed"] = [
                {
                    "file": d.file,
                    "line": d.line,
                    "code": d.code,
                    "message": d.message,
                }
                for d in self.policy_diagnostics
            ]
        rules, gaps, findings = self.interned()
        return {"schema_version": SCHEMA_VERSION, "rules": rules, "gaps": gaps, "findings": findings, "coverage": coverage}

    def interned(self) -> tuple[dict[str, dict[str, str]], dict[str, dict[str, Any]], list[dict[str, Any]]]:
        """Schema 2 body: rule title/remediation once, each distinct gap once (G1.. in first-seen order), findings by reference.

        Lossless except two internal duplicates: `rank_key` (a sort key) and `settle_cmd` when it equals `settle_cmds[0]`.
        A finding whose title or remediation differs from its rule's table entry keeps its own."""
        rules: dict[str, dict[str, str]] = {}
        gaps: dict[str, dict[str, Any]] = {}
        gap_ids: dict[str, str] = {}
        findings: list[dict[str, Any]] = []
        for finding in self.findings:
            payload = finding.to_dict()
            rule = rules.setdefault(finding.rule_id, {"title": finding.title, "remediation": finding.remediation})
            if payload["title"] == rule["title"]:
                del payload["title"]
            if payload["remediation"] == rule["remediation"]:
                del payload["remediation"]
            access = payload.get("access")
            if access is not None:
                access = {k: v for k, v in access.items() if k != "rank_key"}
                if "gaps" in access:
                    ids: list[str] = []
                    for gap in access["gaps"]:
                        slim = {k: v for k, v in gap.items() if k != "rank_key"}
                        cmds = slim.get("settle_cmds") or []
                        if slim.get("settle_cmd") == (cmds[0] if cmds else None):
                            slim.pop("settle_cmd", None)
                        key = json.dumps(slim, sort_keys=True, separators=(",", ":"))
                        if key not in gap_ids:
                            gap_ids[key] = f"G{len(gap_ids) + 1}"
                            gaps[gap_ids[key]] = slim
                        ids.append(gap_ids[key])
                    access["gaps"] = ids
                payload["access"] = access
            findings.append(payload)
        return rules, gaps, findings


def apply_filters(
    result: ExposureResult, confidence: str | None = None, rules: list[str] | None = None,
    anchors: list[str] | None = None, limit: int | None = None, rest_cmd: str = "",
) -> ExposureResult:
    """Opt-in narrowing. Every finding left out is counted by rule and reason ("ACC001:limit"); unresolved ones are
    counted again in omitted_possible; omitted_cmd is the command without the filters. --limit keeps the worst first."""
    want_rules = {r.upper() for r in rules or ()}
    want_anchors = set(anchors or ())
    if confidence is None and not want_rules and not want_anchors and limit is None:
        return result
    omitted: dict[str, int] = {}
    kept: list[Finding] = []
    possible = 0

    def drop(finding: Finding, reason: str) -> None:
        nonlocal possible
        key = f"{finding.rule_id}:{reason}"
        omitted[key] = omitted.get(key, 0) + 1
        possible += finding.confidence != "confirmed"

    for finding in result.findings:
        if confidence is not None and finding.confidence != confidence:
            drop(finding, "confidence")
        elif want_rules and finding.rule_id.upper() not in want_rules:
            drop(finding, "rule")
        elif want_anchors and finding.anchor not in want_anchors:
            drop(finding, "anchor")
        else:
            kept.append(finding)
    if limit is not None and len(kept) > limit:
        rank = {"high": 0, "medium": 1, "low": 2}
        ordered = sorted(kept, key=lambda f: (rank.get(f.severity, 9), f.confidence != "confirmed", f.status != "active"))
        keep_ids = {id(f) for f in ordered[:limit]}
        for finding in ordered[limit:]:
            drop(finding, "limit")
        kept = [f for f in kept if id(f) in keep_ids]
    if not omitted:
        return result
    return replace(
        result, findings=kept, omitted={**result.omitted, **omitted},
        omitted_possible=result.omitted_possible + possible, omitted_cmd=rest_cmd,
    )


def _merge_entries(rules: dict[str, RuleMeta], data: Any) -> None:
    entries: Any = data.get("rules", data) if isinstance(data, dict) else data
    if isinstance(entries, list):
        for entry in entries:
            if isinstance(entry, dict):
                meta = RuleMeta.from_mapping(entry)
                if meta is not None:
                    rules[meta.id] = meta
        return
    if isinstance(entries, dict):
        for rule_id, entry in entries.items():
            if isinstance(entry, dict):
                meta = RuleMeta.from_mapping(entry, str(rule_id))
                if meta is not None:
                    rules[meta.id] = meta


def load_default_spec() -> dict[str, RuleMeta]:
    text = resources.files("infragraph_slicer.rules").joinpath("default.json").read_text(
        encoding="utf-8"
    )
    rules: dict[str, RuleMeta] = {}
    _merge_entries(rules, json.loads(text))
    return rules


def _read_spec_payload(path: str | Path | None) -> Any:
    if path is None:
        return None
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _spec_owned_accounts(payload: Any) -> set[str]:
    if not isinstance(payload, dict):
        return set()
    raw = payload.get("owned_accounts")
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return set()
    return {str(item).strip() for item in raw if str(item).strip()}


def load_spec(path: str | Path | None = None) -> dict[str, RuleMeta]:
    rules = load_default_spec()
    payload = _read_spec_payload(path)
    if payload is not None:
        _merge_entries(rules, payload)
    return rules


def _to_record(node: _Node) -> NodeRecord:
    return NodeRecord(
        node.id,
        node.kind,
        node.type,
        node.name,
        node.module_path,
        node.file,
        node.start_line,
        node.end_line,
        node.attrs,
    )


def _overlay_node(
    node: NodeRecord, entry: dict[str, Any]
) -> tuple[NodeRecord, dict[str, str]]:
    attrs, sources = plan_ingest.overlay_values(
        node.attrs, entry.get("planned"), entry.get("state_values")
    )
    return _with_attrs(node, attrs, sources)


def _with_attrs(
    node: NodeRecord, attrs: dict[str, Any], sources: dict[str, str]
) -> tuple[NodeRecord, dict[str, str]]:
    if not sources:
        return node, {}
    return (
        NodeRecord(
            node.id,
            node.kind,
            node.type,
            node.name,
            node.module_path,
            node.file,
            node.start_line,
            node.end_line,
            attrs,
        ),
        sources,
    )


def _source_from(
    sources: dict[str, str], attrs: tuple[str, ...]
) -> str:
    for key in attrs:
        if key in sources:
            return sources[key]
    for container in ("ingress", "inline_rules"):
        if container in sources:
            return sources[container]
    return ""


def _invokes_map(conn: sqlite3.Connection) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for row in store.load_edges(conn):
        if str(row.get("kind")) != "INVOKES":
            continue
        src = str(row.get("src", ""))
        dst = str(row.get("dst", ""))
        out.setdefault(src, []).append(dst)
    return out


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _as_dicts(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        out: list[dict[str, Any]] = []
        for item in value:
            out.extend(_as_dicts(item))
        return out
    return []


def _single_reference_text(raw: Any) -> str:
    text = raw.strip() if isinstance(raw, str) else ""
    if "${" not in text:
        return text
    if not (text.startswith("${") and text.endswith("}")):
        return ""
    text = text[2:-1].strip()
    return "" if "${" in text or "{" in text or "}" in text else text


def _iterator_name(raw: Any, default: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        return default
    text = raw.strip()
    if text.startswith("${") and text.endswith("}"):
        text = text[2:-1].strip()
    return text or default


_qualify = values.qualified_ref


def _unique_nodes(nodes: list[NodeRecord]) -> list[NodeRecord]:
    seen: set[str] = set()
    out: list[NodeRecord] = []
    for node in nodes:
        if node.id not in seen:
            seen.add(node.id)
            out.append(node)
    return out


def _load_root_tfvars(conn: sqlite3.Connection) -> dict[str, Any]:
    raw = store.get_meta(conn, "root_tfvars")
    try:
        data = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


# arn:<partition>:iam::${<one expression>}:(root|role/<name>|user/<name>): only the account id is interpolated.
_ACCOUNT_SHAPE_RE = re.compile(
    r"arn:(?:aws|aws-cn|aws-us-gov|aws-iso|aws-iso-b|aws-iso-e|aws-iso-f|\$\{[^${}]+\}):iam::\$\{[^${}]+\}"
    r":(?:root|(?:role|user)/[A-Za-z0-9_+=,.@/*?-]+)"
)
def _is_partial_template(node: Any) -> bool:
    """Literal text around at least one interpolation, e.g. arn:aws:iam::${var.a}:role/x-*; a bare ${...} is not."""
    if not isinstance(node, str) or "${" not in node:
        return False
    return re.fullmatch(r"\s*\$\{[^${}]*\}\s*", node) is None


_ARN_REF_RE = re.compile(r"(?:\$\{\s*([A-Za-z0-9_.\-]+)\.arn\s*\}|([A-Za-z0-9_.\-]+)\.arn)")
_ARN_REF_TYPES = frozenset({"aws_iam_role", "aws_iam_user", "aws_iam_group", "aws_iam_policy"})


class _Graph:
    def __init__(
        self, conn: sqlite3.Connection, accounts: Iterable[str] | None = None
    ) -> None:
        self.nodes: list[NodeRecord] = [
            _to_record(_Node.from_row(row)) for row in store.load_nodes(conn)
        ]
        self.by_id: dict[str, NodeRecord] = {node.id: node for node in self.nodes}
        self.unknowns: list[dict[str, Any]] = []
        self._unknown_keys: set[tuple[Any, ...]] = set()
        self._targets_memo: dict[tuple[int, tuple[str, ...]], tuple[NodeRecord, list[NodeRecord]]] = {}
        self._literal_memo: dict[tuple[int, tuple[str, ...]], tuple[NodeRecord, list[str]]] = {}
        self._attachments_by_policy: dict[str, list[NodeRecord]] | None = None
        self.policy_diagnostics: list[DiagnosticRecord] = []
        self.root = store.get_meta(conn, "root")
        self.ctx = iam.make_context(set(self.by_id), self.policy_diagnostics)
        self._statements: dict[str, list[iam.Statement]] | None = None
        self._instance_statements: dict[str, list[tuple[str, list[iam.Statement]]]] = {}
        self.accounts: set[str] = {
            str(account).strip() for account in (accounts or ()) if str(account).strip()
        }
        self.value_sources: dict[str, dict[str, str]] = {}
        self.instance_value_sources: dict[tuple[str, str], dict[str, str]] = {}
        self._instance_nodes: dict[str, list[tuple[str, NodeRecord]]] = {}
        self._static_instances: dict[str, list[tuple[str, NodeRecord]]] = {}
        self.plan_actions: dict[str, list[str]] = {}
        self.invokes = _invokes_map(conn)
        self._attachment_nodes: list[NodeRecord] | None = None
        self._attachment_basis: list[NodeRecord] | None = None
        self._apply_plan_data(conn)
        self.resolver = values.ValueResolver(self.by_id, _load_root_tfvars(conn))
        self.resolver.stack_account = self._stack_account
        self._prune_zero_instances()

    def _stack_account(self, module_path: str) -> tuple[str, bool, str, tuple[str, ...]] | None:
        from . import coverage

        found = coverage.stack_account_of(self, module_path)
        value = found[1].get("value") if found else None
        if found is None or not isinstance(value, str):
            return None
        via = found[1].get("via")
        return value, bool(found[1].get("inferred")), str(found[1].get("path", "")), tuple(via) if isinstance(via, list) else ()

    def _prune_zero_instances(self) -> None:
        kept = [n for n in self.nodes if not (
            n.kind == "resource" and values.has_static_repeat(n) and not self._instance_nodes.get(n.id)
            and values.expand_instances(n, self.resolver).zero)]
        if len(kept) == len(self.nodes): return
        self.nodes = kept
        self.by_id = {n.id: n for n in kept}
        self.ctx = iam.make_context(set(self.by_id), self.policy_diagnostics)
        self.resolver.by_id = self.by_id

    def _apply_plan_data(self, conn: sqlite3.Connection) -> None:
        plan_data = store.load_plan_data(conn)
        if not plan_data:
            return
        overlaid: list[NodeRecord] = []
        for node in self.nodes:
            entry = plan_data.get(node.id)
            if entry is None:
                overlaid.append(node)
                continue
            actions = entry.get("plan_actions", [])
            self.plan_actions[node.id] = [str(a) for a in actions]
            self._record_instances(node, entry)
            resolved, sources = _overlay_node(node, entry)
            if sources:
                self.value_sources[node.id] = sources
            overlaid.append(resolved)
        self.nodes = overlaid
        self.by_id = {node.id: node for node in self.nodes}

    def _record_instances(
        self, node: NodeRecord, entry: dict[str, Any]
    ) -> None:
        raw = entry.get("instances")
        instances: list[dict[str, Any]] = (
            [item for item in raw if isinstance(item, dict)]
            if isinstance(raw, list) and raw
            else [entry]
        )
        variants: list[tuple[str, NodeRecord]] = []
        for label, attrs, sources in plan_ingest.overlay_instance_values(
            node.attrs, instances
        ):
            variant, found_sources = _with_attrs(node, attrs, sources)
            if found_sources:
                self.instance_value_sources[(node.id, label)] = found_sources
            variants.append((label, variant))
        if variants:
            self._instance_nodes[node.id] = variants

    def resolve_value(
        self, node: NodeRecord, value: Any, env: dict[str, Any] | None = None
    ) -> values.Resolution:
        return self.resolver.resolve(node, value, env)

    def _resolve_structure(
        self, node: NodeRecord, value: Any, env: dict[str, Any]
    ) -> Any:
        if isinstance(value, dict):
            return {
                key: self._resolve_structure(node, item, env)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [
                self._resolve_structure(node, item, env) for item in value
            ]
        result = self.resolve_value(node, value, env)
        if result.unresolved or len(result.values) != 1:
            return value
        return result.values[0]

    def instance_nodes(self, node: NodeRecord) -> list[tuple[str, NodeRecord]]:
        variants = self._instance_nodes.get(node.id)
        if variants is not None:
            return variants
        if node.kind == "resource" and values.has_static_repeat(node):
            return self._static_variants(node)
        return [("", node)]

    def _static_variants(self, node: NodeRecord) -> list[tuple[str, NodeRecord]]:
        cached = self._static_instances.get(node.id)
        if cached is not None:
            return cached
        expansion = values.expand_instances(node, self.resolver)
        variants = [
            (label, self._variant_node(node, env, expansion.possible))
            for label, env in expansion.envs
        ]
        self._static_instances[node.id] = variants
        return variants

    def _variant_node(
        self, node: NodeRecord, env: dict[str, Any], possible: str = ""
    ) -> NodeRecord:
        dynamic_blocks, dynamic_possible = self._expand_dynamic(
            node, node.attrs, env
        )
        attrs: dict[str, Any] = {}
        for key, value in node.attrs.items():
            if key == "dynamic":
                continue
            attrs[key] = self._resolve_structure(node, value, env)
        for key, blocks in dynamic_blocks.items():
            existing = _as_list(attrs.get(key))
            attrs[key] = existing + blocks
        marker = possible or dynamic_possible
        if marker:
            attrs["__ig_possible__"] = marker
        return NodeRecord(
            node.id,
            node.kind,
            node.type,
            node.name,
            node.module_path,
            node.file,
            node.start_line,
            node.end_line,
            attrs,
        )

    def _expand_dynamic(
        self,
        node: NodeRecord,
        attrs: dict[str, Any],
        env: dict[str, Any],
    ) -> tuple[dict[str, list[Any]], str]:
        expanded: dict[str, list[Any]] = {}
        possible = ""
        for entry in _as_dicts(attrs.get("dynamic")):
            for label, spec in entry.items():
                if label.startswith("__") or not isinstance(spec, dict):
                    continue
                blocks, reason = self._dynamic_items(node, label, spec, env)
                expanded.setdefault(label, []).extend(blocks)
                possible = possible or reason
        return expanded, possible

    def _dynamic_envs(
        self, iter_name: str, result: values.Resolution, raw: Any = None
    ) -> tuple[list[dict[str, Any]], str]:
        if result.unresolved:
            env = {
                iter_name: values.unknown_iter_env("for_each", result.reason)["each"]
            }
            return [env], f"dynamic block for_each {result.describe(raw)}"
        possible = "multiple candidates" if len(result.values) > 1 else ""
        envs: list[dict[str, Any]] = []
        for candidate in result.values:
            for key, value in values.for_each_items(candidate):
                envs.append(
                    {iter_name: {"key": key, "value": value}}
                )
        return envs, possible

    def _dynamic_items(
        self,
        node: NodeRecord,
        label: str,
        spec: dict[str, Any],
        env: dict[str, Any],
    ) -> tuple[list[Any], str]:
        iter_name = _iterator_name(spec.get("iterator"), label)
        contents = _as_dicts(spec.get("content"))
        raw_each = spec.get("for_each")
        result = self.resolve_value(node, raw_each, env)
        iter_envs, possible = self._dynamic_envs(iter_name, result, raw_each)
        blocks: list[Any] = []
        for iter_env in iter_envs:
            scoped = dict(env)
            scoped.update(iter_env)
            for content in contents:
                block = self._resolve_structure(node, content, scoped)
                if isinstance(block, dict) and possible:
                    block["__ig_possible__"] = possible
                blocks.append(block)
        return blocks, possible

    def value_source_for(
        self, node: NodeRecord, attrs: tuple[str, ...]
    ) -> str:
        sources = self.value_sources.get(node.id, {})
        return _source_from(sources, attrs)

    def value_source_for_instance(
        self, node: NodeRecord, attrs: tuple[str, ...], instance: str
    ) -> str:
        sources = self.instance_value_sources.get((node.id, instance))
        if sources:
            return _source_from(sources, attrs)
        return self.value_source_for(node, attrs)

    def source_note(self, node_id: str) -> str:
        sources = self.value_sources.get(node_id)
        if not sources:
            return ""
        kinds = sorted(set(sources.values()))
        return "resolved from " + " and ".join(kinds)

    def note_unknown(self, node: NodeRecord, why: str, line: int | None = None) -> None:
        entry = {
            "node": node.id,
            "file": node.file,
            "line": line if line is not None else node.start_line,
            "why": why,
        }
        key = (entry["node"], entry["file"], entry["line"], entry["why"])
        if key not in self._unknown_keys:
            self._unknown_keys.add(key)
            self.unknowns.append(entry)

    def check_unresolved(self, node: NodeRecord, value: Any, attr: str) -> None:
        for ref in extract_refs(value):
            if _qualify(ref, node.module_path) not in self.by_id:
                self.note_unknown(node, f"{attr} references unresolved {ref}")

    def resolved_refs(self, node: NodeRecord, value: Any) -> list[NodeRecord]:
        out: list[NodeRecord] = []
        for ref in extract_refs(value):
            for target in self._resolve_ref_targets(node, ref, set()):
                if all(t.id != target.id for t in out):
                    out.append(target)
        return out

    def _resolve_ref_targets(
        self, node: NodeRecord, ref: str, seen: set[str]
    ) -> list[NodeRecord]:
        target = self.by_id.get(_qualify(ref, node.module_path))
        if target is None or target.id in seen:
            return []
        seen.add(target.id)
        if target.kind == "local" or target.kind == "output":
            return self._resolve_attr_targets(target, "value", seen)
        if target.kind == "variable":
            return self._resolve_var_targets(target, seen)
        return [target]

    def _resolve_attr_targets(
        self, node: NodeRecord, attr: str, seen: set[str]
    ) -> list[NodeRecord]:
        out: list[NodeRecord] = []
        for ref in extract_refs(node.attrs.get(attr)):
            for target in self._resolve_ref_targets(node, ref, seen):
                if all(t.id != target.id for t in out):
                    out.append(target)
        return out

    def _resolve_var_targets(
        self, variable: NodeRecord, seen: set[str]
    ) -> list[NodeRecord]:
        module = self.by_id.get(variable.module_path) if variable.module_path else None
        if module is None or variable.name not in module.attrs:
            return []
        raw = module.attrs[variable.name]
        refs = extract_refs(raw)
        if not refs:
            return []
        out: list[NodeRecord] = []
        for ref in refs:
            for target in self._resolve_ref_targets(module, ref, seen):
                if all(t.id != target.id for t in out):
                    out.append(target)
        return out

    def resolved_targets(
        self, node: NodeRecord, attrs: tuple[str, ...]
    ) -> list[NodeRecord]:
        """Memoized per node object: the graph is read-only once rules run, and the notes it records
        are deduplicated, so repeating the resolution could only repeat work."""
        key = (id(node), attrs)
        hit = self._targets_memo.get(key)
        if hit is None:
            hit = self._targets_memo[key] = (node, self._resolved_targets(node, attrs))
        return list(hit[1])

    def _resolved_targets(
        self, node: NodeRecord, attrs: tuple[str, ...]
    ) -> list[NodeRecord]:
        targets: list[NodeRecord] = []
        for attr in attrs:
            if attr not in node.attrs:
                continue
            value = node.attrs[attr]
            for target in self.resolved_refs(node, value):
                if all(t.id != target.id for t in targets):
                    targets.append(target)
            self.check_unresolved(node, value, attr)
        return targets

    def resources(self, node_type: str) -> list[NodeRecord]:
        return [
            n for n in self.nodes if n.kind == "resource" and n.type == node_type
        ]

    def statements(self, node_id: str) -> list[iam.Statement]:
        if self._statements is None:
            self._statements = {
                node.id: [
                    self._resolve_statement(stmt)
                    for stmt in iam.statements_for_node(
                        node, self.ctx, self.by_id
                    )
                ]
                for node in self.nodes
            }
        return self._statements.get(node_id, [])

    def inline_policy_statements(self, node: NodeRecord, value: Any) -> list[iam.Statement]:
        """Statements of a policy document written inside `node` (a role's inline_policy block), resolved like any other."""
        ctx = iam.IamContext(set(self.by_id), None, node.file, node.start_line, node.id)
        return [self._resolve_statement(s) for s in iam.parse_policy(value, ctx)]

    def attribute_statements(
        self, node: NodeRecord, attr: str, env: dict[str, Any] | None = None
    ) -> list[tuple[iam.Statement, iam.Statement]] | None:
        """(as written, as resolved) for each statement of one policy attribute of `node` (an instance variant with
        its `env`, or the node itself), resolved field by field exactly as the rules read them; None when the IAM
        reader does not see the whole value (iam.attribute_statements). For the show/coverage views only: the
        rules keep reading statements()/instance_statement_sets()."""
        written = iam.attribute_statements(node, attr, self.ctx, self.by_id)
        if written is None:
            return None
        out: list[tuple[iam.Statement, iam.Statement]] = []
        for statement in written:
            # the rules resolve a plain node's statements in their source (the document), an instance in its variant
            source = node if env or statement.source_node == node.id else self.by_id.get(statement.source_node, node)
            out.append((statement, replace(statement, **self._resolve_statement_fields(source, statement, env))))
        return out

    def _resolve_statement(self, statement: iam.Statement) -> iam.Statement:
        source = self.by_id.get(statement.source_node)
        if source is None:
            return statement
        return replace(statement, **self._resolve_statement_fields(source, statement))

    def instance_statement_sets(
        self, node: NodeRecord
    ) -> list[tuple[str, list[iam.Statement]]]:
        if not (node.kind == "resource" and values.has_static_repeat(node)):
            return [("", self.statements(node.id))]
        cached = self._instance_statements.get(node.id)
        if cached is not None:
            return cached
        expansion = values.expand_instances(node, self.resolver)
        envs = dict(expansion.envs)
        out: list[tuple[str, list[iam.Statement]]] = []
        for label, variant in self.instance_nodes(node):
            env = envs.get(label, {})
            raw = iam.statements_for_node(variant, self.ctx, self.by_id)
            out.append((
                label,
                [replace(s, **self._resolve_statement_fields(variant, s, env)) for s in raw],
            ))
        self._instance_statements[node.id] = out
        return out

    def _resolve_statement_fields(
        self, source: NodeRecord, statement: iam.Statement,
        env: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        env = env or {}
        fields = {
            "actions": ("action", statement.actions),
            "not_actions": ("not_action", statement.not_actions),
            "resources": ("resource", statement.resources),
            "not_resources": ("not_resource", statement.not_resources),
        }
        unresolved_raws: dict[str, list[str]] = {name: [] for name in fields}
        resolved = {
            name: self._resolve_text_field(source, raws, label, statement.line, env, unresolved_raws[name])
            for name, (label, raws) in fields.items()
        }
        ref_nodes, ref_only = self._arn_reference_operands(source, unresolved_raws["resources"], env)
        principals, arns, p_unk, p_pos, p_why, p_acct, p_opaque = self._resolve_principals(
            source, statement.principals, statement.line, env
        )
        not_principals, not_arns, np_unk, np_pos, np_why, _, _ = self._resolve_principals(
            source, statement.not_principals, statement.line, env
        )
        effect, e_unk, e_pos, e_why = self._resolve_effect(source, statement, env)
        conds, c_unk, c_pos, c_why = self._resolve_conditions(
            source, statement.conditions, statement.line, env
        )
        reasons = [v[3] for v in resolved.values()] + [p_why, np_why, e_why, c_why]
        flags = [v[2] for v in resolved.values()] + [v[1] for v in resolved.values()]
        flags += [p_unk, np_unk, e_unk, c_unk, p_pos, np_pos, e_pos, c_pos]
        out: dict[str, Any] = {
            "principals": principals,
            "account_arns": arns,
            "not_principals": not_principals,
            "not_principal_arns": not_arns,
            "not_principals_unknown": np_unk,
            "effect": effect,
            "conditions": conds,
            "principals_unknown": p_unk,
            "principals_account_unresolved": p_acct,
            "principals_opaque": p_opaque,
            "effect_unknown": e_unk,
            "conditions_unknown": c_unk,
            "unresolved_reason": next((r for r in reasons if r), ""),
            "possible": any(flags),
            "ref_resources": ref_nodes,
            "ref_only_resources": ref_only,
        }
        if ref_only:
            rest = [v[2] for v in resolved.values()] + [v[1] for n, v in resolved.items() if n != "resources"]
            out["uncertain_beyond_refs"] = any(rest + flags[2 * len(resolved):])
        for name, (items, unknown, _possible, _reason) in resolved.items():
            out[name] = items
            out[f"{name}_unknown"] = unknown
        return out

    def _resolve_text_field(
        self,
        source: NodeRecord,
        raw_items: list[str],
        field_name: str,
        line: int,
        env: dict[str, Any] | None = None,
        unresolved_raws: list[str] | None = None,
    ) -> tuple[list[str], bool, bool, str]:
        out: list[str] = []
        unknown = False
        possible = False
        reason = ""
        for raw in raw_items:
            result = self.resolve_value(source, raw, env)
            if result.unresolved:
                unknown = True
                if unresolved_raws is not None:
                    unresolved_raws.append(raw)
                reason = reason or result.describe(raw)
                continue
            possible = possible or len(result.values) > 1
            for item in result.values:
                if not self._append_text_values(out, item):
                    unknown = True
                    reason = reason or unresolved.phrase(unresolved.Unresolved(
                        unresolved.MALFORMED_POLICY, f"{safe_inline(field_name, 40)} is {unresolved.type_noun(item)}; a string or a list of strings is expected"))
                    if unresolved_raws is not None:  # an unreadable value is part of the unknown, not explained by refs
                        unresolved_raws.append(raw)
        if unknown:
            self.note_unknown(
                source,
                f"policy {field_name} value unresolved ({reason}); "
                "possible exposure",
                line,
            )
        return out, unknown, possible, reason

    def _arn_reference_operands(
        self, source: NodeRecord, raws: list[str], env: dict[str, Any] | None
    ) -> tuple[list[str], bool]:
        """The unresolved Resource entries that are exactly `<role|user|group|policy>.arn`: those nodes, and whether
        every unresolved entry is such a reference (so the only thing unknown about Resource is which ARN it holds)."""
        nodes: list[str] = []
        only = bool(raws)
        for raw in raws:
            text = raw.strip() if isinstance(raw, str) else ""
            m = _ARN_REF_RE.fullmatch(text)
            targets = self.resolved_refs(source, text) if m else []
            if (len(targets) == 1 and targets[0].type in _ARN_REF_TYPES and targets[0].kind == "resource"
                    and not values.has_static_repeat(targets[0])):
                if targets[0].id not in nodes:
                    nodes.append(targets[0].id)
            else:
                only = False
        return nodes, only

    def _append_text_values(self, out: list[str], item: Any) -> bool:
        if isinstance(item, values.AccountArn):
            out.append(item.display())
            return True
        if isinstance(item, list):
            valid = True
            for nested in item:
                if not self._append_text_values(out, nested):
                    valid = False
            return valid
        if isinstance(item, (str, int, float)) and not isinstance(item, bool):
            out.append(str(item))
            return True
        return False

    def _resolve_principals(
        self, source: NodeRecord, pairs: list[tuple[str, str]], line: int,
        env: dict[str, Any] | None = None,
    ) -> tuple[list[tuple[str, str]], list[Any], bool, bool, str, list[str], bool]:
        principals: list[tuple[str, str]] = []
        account_arns: list[Any] = []
        unknown = possible = False
        reason = ""
        account_unresolved: list[str] = []
        opaque = False
        for ptype, pid in pairs:
            out, arns, unk, pos, why = self._principal_pair(
                source, ptype, pid, env
            )
            if unk:
                text = self._account_unresolved_text(source, ptype, pid, env)
                if text is None:
                    opaque = True
                else:
                    account_unresolved.append(text)
            principals.extend(out)
            account_arns.extend(arns)
            unknown = unknown or unk
            possible = possible or pos
            reason = reason or why
        if unknown:
            self.note_unknown(
                source,
                f"policy principal value unresolved ({reason}); possible exposure",
                line,
            )
        return principals, account_arns, unknown, possible, reason, account_unresolved, opaque

    def _account_unresolved_text(
        self, source: NodeRecord, ptype: str, pid: str,
        env: dict[str, Any] | None = None,
    ) -> str | None:
        """The text of an AWS principal whose only unknown part is the account id, else None."""
        if not isinstance(pid, str) or _ACCOUNT_SHAPE_RE.fullmatch(pid.strip()) is None:
            return None
        type_result = self.resolve_value(source, ptype, env)
        if type_result.unresolved or list(type_result.values) != ["AWS"]:
            return None
        if not self.resolve_value(source, pid, env).unresolved:
            return None
        return pid.strip()

    def _principal_pair(
        self, source: NodeRecord, ptype: str, pid: str,
        env: dict[str, Any] | None = None,
    ) -> tuple[list[tuple[str, str]], list[Any], bool, bool, str]:
        type_result = self.resolve_value(source, ptype, env)
        id_result = self.resolve_value(source, pid, env)
        if type_result.unresolved or id_result.unresolved:
            return [], [], True, False, (
                id_result.describe(pid) if id_result.unresolved else type_result.describe(ptype))
        possible = len(type_result.values) > 1 or len(id_result.values) > 1
        out, arns, unknown = self._principal_values(type_result, id_result)
        hole = next((v for v in id_result.values if isinstance(v, values.AccountIdHole)), None)
        why = ""
        if unknown:
            why = unresolved.phrase(
                unresolved.Unresolved(unresolved.ACCOUNT_UNRESOLVED, hole.source) if hole is not None
                else unresolved.Unresolved(unresolved.MALFORMED_POLICY, f"a principal id is {unresolved.type_noun(pid)}; a string or a list of strings is expected"))
        return out, arns, unknown, possible, why

    def _principal_values(
        self, type_result: values.Resolution, id_result: values.Resolution
    ) -> tuple[list[tuple[str, str]], list[Any], bool]:
        out: list[tuple[str, str]] = []
        arns: list[Any] = []
        unknown = False
        for ptype in type_result.values:
            ptype_valid = isinstance(ptype, (str, int, float)) and not isinstance(
                ptype, bool
            )
            for pid in id_result.values:
                if str(ptype) == "AWS" and isinstance(pid, values.AccountArn):
                    arns.append(pid)
                elif isinstance(pid, values.AccountIdHole):
                    unknown = True
                elif not ptype_valid or not self._append_principals(
                    out, ptype, pid
                ):
                    unknown = True
        return out, arns, unknown

    def _append_principals(
        self, out: list[tuple[str, str]], ptype: Any, pid: Any
    ) -> bool:
        if isinstance(pid, values.AccountArn):
            out.append((str(ptype), pid.display()))
            return True
        if isinstance(pid, list):
            valid = True
            for item in pid:
                if not self._append_principals(out, ptype, item):
                    valid = False
            return valid
        if isinstance(pid, (str, int, float)) and not isinstance(pid, bool):
            out.append((str(ptype), str(pid)))
            return True
        return False

    def _resolve_effect(
        self, source: NodeRecord, statement: iam.Statement,
        env: dict[str, Any] | None = None,
    ) -> tuple[str, bool, bool, str]:
        result = self.resolve_value(source, statement.effect, env)
        if not result.unresolved:
            unique = sorted(
                {item for item in result.values if isinstance(item, str)}
            )
            if len(unique) == 1:
                return unique[0], False, len(result.values) > 1, ""
            reason = "ambiguous effect"
        else:
            reason = result.describe(statement.effect)
        self.note_unknown(
            source,
            f"policy effect value unresolved ({reason}); possible exposure",
            statement.line,
        )
        return statement.effect, True, not result.unresolved, reason

    def _resolve_conditions(
        self, source: NodeRecord, conditions: dict[str, Any], line: int,
        env: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], bool, bool, str]:
        tree, unknown, possible, reason = self._resolve_condition_tree(
            source, conditions, env
        )
        if unknown:
            self.note_unknown(
                source,
                f"policy condition value unresolved ({reason}); possible exposure",
                line,
            )
        return tree if isinstance(tree, dict) else {}, unknown, possible, reason

    def _resolve_condition_tree(
        self, source: NodeRecord, node: Any,
        env: dict[str, Any] | None = None,
    ) -> tuple[Any, bool, bool, str]:
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            unknown = possible = False
            reason = ""
            for key, item in node.items():
                value, unk, pos, why = self._resolve_condition_tree(
                    source, item, env
                )
                out[str(key)] = value
                unknown = unknown or unk
                possible = possible or pos
                reason = reason or why
            return out, unknown, possible, reason
        if isinstance(node, list):
            return self._resolve_condition_list(source, node, env)
        result = self.resolve_value(source, node, env)
        if result.unresolved:
            ref = next(
                (item for item in result.values
                 if isinstance(item, values.ManagedRef)), None
            )
            why = result.describe(node)
            if ref is not None:
                return ref, True, False, why
            if _is_partial_template(node):
                return node.strip(), True, False, why
            return None, True, False, why
        if len(result.values) == 1:
            return result.values[0], False, False, ""
        return list(result.values), False, True, ""

    def _resolve_condition_list(
        self, source: NodeRecord, node: list[Any],
        env: dict[str, Any] | None = None,
    ) -> tuple[Any, bool, bool, str]:
        out: list[Any] = []
        unknown = possible = False
        reason = ""
        for item in node:
            value, unk, pos, why = self._resolve_condition_tree(source, item, env)
            if unk:
                unknown = True
                reason = reason or why
                out.append(value)
                continue
            possible = possible or pos
            out.extend(value if isinstance(value, list) else [value])
        return out, unknown, possible, reason

    def profiles_for_role(self, role: NodeRecord) -> list[NodeRecord]:
        out: list[NodeRecord] = []
        for profile in self.resources("aws_iam_instance_profile"):
            targets = self.resolved_targets(profile, ("role",))
            if role.id in {t.id for t in targets}:
                out.append(profile)
        return out

    def compute_for_role(self, role: NodeRecord) -> list[NodeRecord]:
        carriers = {role.id} | {p.id for p in self.profiles_for_role(role)}
        found: list[NodeRecord] = []
        for candidate in self.nodes:
            if candidate.kind != "resource" or candidate.type not in COMPUTE_TYPES:
                continue
            targets = self.resolved_targets(
                candidate, ("iam_instance_profile", "role")
            )
            if any(t.id in carriers for t in targets):
                found.append(candidate)
        return found

    def _attachment_specs(
        self, node: NodeRecord
    ) -> tuple[tuple[str, tuple[str, ...]], ...]:
        if node.type == "aws_iam_policy_attachment":
            return (
                ("aws_iam_role", ("role", "roles")),
                ("aws_iam_user", ("user", "users")),
                ("aws_iam_group", ("group", "groups")),
            )
        spec = ATTACHMENT_PRINCIPAL_TYPES.get(node.type)
        return (spec,) if spec else ()

    def _principal_specs(
        self, source: NodeRecord,
        specs: Iterable[tuple[str, tuple[str, ...]]],
    ) -> list[NodeRecord]:
        out: list[NodeRecord] = []
        for ptype, attrs in specs:
            for attr in attrs:
                if attr in source.attrs:
                    out.extend(self._principal_nodes(source, attr, ptype))
        return _unique_nodes(out)

    def direct_principals(self, source: NodeRecord) -> list[NodeRecord]:
        spec = POLICY_PRINCIPAL_TYPES.get(source.type)
        if spec is not None:
            return self._principal_specs(source, (spec,))
        if source.type not in ATTACHMENT_PRINCIPAL_TYPES:
            return []
        return self._principal_specs(source, self._attachment_specs(source))

    def _attachments(self) -> list[NodeRecord]:
        """Resources that attach policies to principals (one pass over the graph, not one per policy)."""
        cached = self._attachment_nodes
        if cached is None or self._attachment_basis is not self.nodes:
            cached = self._attachment_nodes = [
                n for n in self.nodes if n.kind == "resource" and self._attachment_specs(n)
            ]
            self._attachment_basis = self.nodes
        return cached

    def attached_policy_principals(
        self, source: NodeRecord
    ) -> list[NodeRecord]:
        if source.type != "aws_iam_policy":
            return []
        principals: list[NodeRecord] = []
        for attachment in self._policy_attachments().get(source.id, ()):
            principals.extend(
                self._principal_specs(
                    attachment, self._attachment_specs(attachment)
                )
            )
        return _unique_nodes(principals)

    def _policy_attachments(self) -> dict[str, list[NodeRecord]]:
        """Policy id -> the attachments that name it, in node order.

        One pass over the attachments: each one is resolved once and matched against every policy by
        reference or by a literal name/ARN, instead of testing every attachment against every policy."""
        if self._attachments_by_policy is not None:
            return self._attachments_by_policy
        by_known: dict[str, set[str]] = {}
        by_name: dict[str, set[str]] = {}
        for policy in self.nodes:
            if policy.kind != "resource" or policy.type != "aws_iam_policy":
                continue
            for known in self._policy_known(policy):
                by_known.setdefault(known, set()).add(policy.id)
            by_name.setdefault(policy.name, set()).add(policy.id)
        index: dict[str, list[NodeRecord]] = {}
        for attachment in self.nodes:
            if attachment.kind != "resource" or not self._attachment_specs(attachment):
                continue
            hits = {t.id for t in self.resolved_targets(attachment, ("policy_arn",))}
            for candidate in self._literal_candidates(attachment, ("policy_arn",)):
                hits |= by_known.get(candidate, set())
                for pos, ch in enumerate(candidate):
                    if ch == "/":
                        hits |= by_name.get(candidate[pos + 1 :], set())
            for policy_id in sorted(hits):
                index.setdefault(policy_id, []).append(attachment)
        self._attachments_by_policy = index
        return index

    @staticmethod
    def _policy_known(target: NodeRecord) -> set[str]:
        known = {target.id, target.name}
        for attr in ("name", "name_prefix", "arn", "id"):
            value = target.attrs.get(attr)
            if isinstance(value, str) and "${" not in value:
                known.add(value)
        return known

    def _literal_candidates(self, node: NodeRecord, attrs: tuple[str, ...]) -> list[str]:
        key = (id(node), attrs)
        hit = self._literal_memo.get(key)
        if hit is None:
            hit = self._literal_memo[key] = (
                node,
                _literal_strings(
                    [self.resolve_value(node, node.attrs[attr]) for attr in attrs if attr in node.attrs]
                ),
            )
        return hit[1]

    def _literal_identifies(
        self,
        node: NodeRecord,
        attrs: tuple[str, ...],
        target: NodeRecord,
    ) -> bool:
        candidates = self._literal_candidates(node, attrs)
        if not candidates:
            return False
        known = self._policy_known(target)
        for candidate in candidates:
            if candidate in known:
                return True
            if target.type == "aws_iam_policy" and (
                candidate.endswith(f":policy/{target.name}")
                or candidate.endswith(f"/{target.name}")
            ):
                return True
        return False

    def principals_for_policy_node(
        self, source: NodeRecord
    ) -> list[NodeRecord]:
        principals = (
            self.direct_principals(source)
            + self.attached_policy_principals(source)
        )
        return _unique_nodes(principals)

    def role_policy_nodes(self, role: NodeRecord) -> list[NodeRecord]:
        out: list[NodeRecord] = []
        for node in self.nodes:
            if node.kind != "resource":
                continue
            if node.type == "aws_iam_role_policy":
                targets = self.resolved_targets(node, ("role",))
                if role.id in {t.id for t in targets}:
                    out.append(node)
            elif node.type in ROLE_ATTACHMENT_TYPES:
                targets = self.resolved_targets(node, ("role", "roles"))
                if role.id in {t.id for t in targets}:
                    out.extend(self.resolved_targets(node, ("policy_arn",)))
        return _unique_nodes(out)

    def _principal_nodes(self, node: NodeRecord, attr: str, ptype: str) -> list[NodeRecord]:
        targets = [t for t in self.resolved_targets(node, (attr,)) if t.type == ptype]
        if targets: return targets
        return [p for p in self.resources(ptype) if p.module_path == node.module_path and self._literal_identifies(node, (attr,), p)]

    def group_members(self, group: NodeRecord) -> list[NodeRecord]:
        users: list[NodeRecord] = []
        for node in self.nodes:
            if node.kind != "resource": continue
            if node.type == "aws_iam_group_membership":
                if group.id in {g.id for g in self._principal_nodes(node, "group", "aws_iam_group")}: users.extend(self._principal_nodes(node, "users", "aws_iam_user"))
            elif node.type == "aws_iam_user_group_membership":
                if group.id in {g.id for g in self._principal_nodes(node, "groups", "aws_iam_group")}: users.extend(self._principal_nodes(node, "user", "aws_iam_user"))
        return _unique_nodes(users)

    def owner_principals(self, principal: NodeRecord) -> list[NodeRecord]:
        if principal.type != "aws_iam_group": return [principal]
        return self.group_members(principal) or [principal]

    def line_for_attr(self, node: NodeRecord, attr: str) -> int:
        path = Path(node.file)
        if self.root and not path.is_absolute():
            path = Path(self.root) / path
        text = confine.read_text_confined(path)
        if text is None:
            return node.start_line
        lines = text.splitlines()
        pattern = re.compile(rf"^\s*{re.escape(attr)}\s*[=:]")
        start = max(0, node.start_line - 1)
        end = min(len(lines), node.end_line)
        for index in range(start, end):
            if pattern.match(lines[index]):
                return index + 1
        return node.start_line


def _hop(node: NodeRecord, why: str, line: int | None = None) -> Hop:
    return Hop(
        node=node.id,
        file=node.file,
        line=line if line is not None else node.start_line,
        why=why,
    )


def _finding(
    meta: RuleMeta,
    anchor: str,
    path: list[Hop],
    severity: str | None = None,
    contributing_rules: list[str] | None = None,
    possible: bool = False,
    reason: str = "",
    title: str = "",
) -> Finding:
    """`reason` is required when `possible`: what is unresolved or unproven, in words (unresolved.require)."""
    return Finding(
        rule_id=meta.id,
        severity=severity if severity is not None else meta.severity,
        title=title or meta.title,
        anchor=anchor,
        path=path,
        remediation=meta.remediation,
        contributing_rules=list(contributing_rules or []),
        confidence="possible" if possible else "confirmed",
        possible_reason=reason if possible else "",
    )


# --- path rules -----------------------------------------------------------


IngressGroupKey = tuple[str, str, int | None, int | None]


def _group_cidrs(group: list[IngressRule]) -> tuple[str, ...]:
    ordered: list[str] = []
    for rule in group:
        for cidr in rule.cidrs:
            if cidr not in ordered:
                ordered.append(cidr)
    return tuple(ordered)


def _ingress_groups(
    rules: list[IngressRule],
) -> dict[IngressGroupKey, list[IngressRule]]:
    groups: dict[IngressGroupKey, list[IngressRule]] = {}
    for rule in rules:
        key: IngressGroupKey = (
            rule.sg,
            rule.sg_instance,
            rule.from_port,
            rule.to_port,
        )
        groups.setdefault(key, []).append(rule)
    return groups


def _rule_possible(rule: IngressRule) -> bool:
    return bool(rule.possible or rule.unresolved_reason)


def _group_kind(group: list[IngressRule]) -> str:
    cidrs = _group_cidrs(group)
    internet = (
        netcheck.union_is_internet(cidrs)
        or any(rule.cls == "internet" for rule in group)
        or any(_rule_possible(rule) for rule in group)
    )
    broad_public = any(netcheck.is_broad_public(cidr) for cidr in cidrs)
    if not internet and not broad_public:
        return ""
    return "internet" if internet else "public"


def _ranked_ingress_groups(
    rules: list[IngressRule],
) -> dict[
    IngressGroupKey, tuple[IngressRule, str, tuple[str, ...], int]
]:
    ranked: dict[
        IngressGroupKey, tuple[IngressRule, str, tuple[str, ...], int]
    ] = {}
    for key, group in _ingress_groups(rules).items():
        kind = _group_kind(group)
        if not kind:
            continue
        chosen = min(
            group, key=lambda rule: (rule.line, rule.source, rule.file)
        )
        ranked[key] = (
            chosen,
            kind,
            _group_cidrs(group),
            len(group),
        )
    return ranked


def _select_ingress_rule(
    rules: list[IngressRule],
) -> tuple[IngressRule | None, str, tuple[str, ...]]:
    ranked = _ranked_ingress_groups(rules)
    if not ranked:
        return None, "", ()
    candidates = [
        (
            2 if kind == "internet" else 1,
            rule.line,
            rule.source,
            rule.file,
            kind,
            rule,
            cidrs,
        )
        for rule, kind, cidrs, _count in ranked.values()
    ]
    best = min(
        candidates,
        key=lambda item: (-item[0], item[1], item[2], item[3]),
    )
    return best[5], best[4], best[6]


def _instance_address(node_id: str, label: str) -> str:
    if not label:
        return node_id
    if label.isdigit():
        return f"{node_id}[{label}]"
    escaped = label.replace("\\", "\\\\").replace('"', '\\"')
    return f'{node_id}["{escaped}"]'


def _rule_address(graph: _Graph, rule: IngressRule) -> str:
    source = graph.by_id.get(rule.source)
    node_id = source.id if source is not None else rule.source
    return _instance_address(node_id, rule.instance)


def _ingress_hop(
    graph: _Graph, rule: IngressRule, why: str
) -> Hop:
    return Hop(
        _rule_address(graph, rule),
        rule.file,
        rule.line,
        why,
    )


SG_BLOCK_ATTRS = (
    ("network_interface", ("security_groups", "vpc_security_group_ids")),
    ("network_interfaces", ("security_groups", "vpc_security_group_ids")),
    ("vpc_config", ("security_group_ids", "security_groups")),
    ("network_configuration", ("security_groups", "vpc_security_group_ids")),
)
LAUNCH_TEMPLATE_SINKS = frozenset(
    {"aws_autoscaling_group", "aws_eks_node_group"}
)


def _append_unique(nodes: list[NodeRecord], extra: list[NodeRecord]) -> None:
    for node in extra:
        if all(existing.id != node.id for existing in nodes):
            nodes.append(node)


def _sink_security_groups(graph: _Graph, sink: NodeRecord) -> list[NodeRecord]:
    return _collect_sink_security_groups(graph, sink, {})


def _listener_references_target_group(
    graph: _Graph, listener: NodeRecord, target_group: NodeRecord
) -> bool:
    blocks = _as_dicts(listener.attrs.get("default_action")) + _as_dicts(
        listener.attrs.get("action")
    ) + _as_dicts(listener.attrs.get("actions"))
    return any(
        target.id == target_group.id
        for block in blocks
        for target in graph.resolved_refs(listener, block.get("target_group_arn"))
    )


def _target_group_balancers(graph: _Graph, target_group: NodeRecord) -> list[NodeRecord]:
    out: list[NodeRecord] = []
    for lb in graph.resolved_targets(target_group, ("load_balancer_arn", "load_balancer_arns")):
        if lb.type == "aws_lb":
            _append_unique(out, [lb])
    for node in graph.nodes:
        if node.kind != "resource" or node.type not in ("aws_lb_listener", "aws_lb_listener_rule"):
            continue
        if not _listener_references_target_group(graph, node, target_group):
            continue
        for lb in graph.resolved_targets(node, ("load_balancer_arn",)):
            if lb.type == "aws_lb":
                _append_unique(out, [lb])
    return out


def _ecs_load_balancer_security_groups(
    graph: _Graph, sink: NodeRecord, memo: dict[str, list[NodeRecord]]
) -> list[NodeRecord]:
    target_groups: list[NodeRecord] = []
    for block in _as_dicts(sink.attrs.get("load_balancer")):
        for target in graph.resolved_refs(sink, block.get("target_group_arn")):
            if target.type == "aws_lb_target_group":
                _append_unique(target_groups, [target])
    out: list[NodeRecord] = []
    for target_group in target_groups:
        for lb in _target_group_balancers(graph, target_group):
            _append_unique(out, _collect_sink_security_groups(graph, lb, memo))
    return out


def _launch_template_security_groups(
    graph: _Graph, sink: NodeRecord, memo: dict[str, list[NodeRecord]]
) -> list[NodeRecord]:
    out: list[NodeRecord] = []
    for block in _as_dicts(sink.attrs.get("launch_template")):
        for attr in ("id", "name"):
            for target in graph.resolved_refs(sink, block.get(attr)):
                if target.type == "aws_launch_template":
                    _append_unique(
                        out, _collect_sink_security_groups(graph, target, memo)
                    )
    return out


def _block_security_groups(
    graph: _Graph, sink: NodeRecord
) -> list[NodeRecord]:
    out: list[NodeRecord] = []
    for block_name, attrs in SG_BLOCK_ATTRS:
        for block in _as_dicts(sink.attrs.get(block_name)):
            for attr in attrs:
                _append_unique(
                    out, graph.resolved_refs(sink, block.get(attr))
                )
    return out


def _collect_sink_security_groups(
    graph: _Graph, sink: NodeRecord, memo: dict[str, list[NodeRecord]]
) -> list[NodeRecord]:
    if sink.id in memo:
        return memo[sink.id]
    memo[sink.id] = []
    attached = graph.resolved_targets(
        sink,
        (
            "vpc_security_group_ids",
            "security_groups",
            "security_group_ids",
        ),
    )
    _append_unique(attached, _block_security_groups(graph, sink))
    if sink.type in LAUNCH_TEMPLATE_SINKS:
        _append_unique(
            attached, _launch_template_security_groups(graph, sink, memo)
        )
    if sink.type == "aws_ecs_service":
        _append_unique(
            attached, _ecs_load_balancer_security_groups(graph, sink, memo)
        )
    result = [sg for sg in attached if sg.type in SG_TYPES]
    memo[sink.id] = result
    return result


def _is_sink(node: NodeRecord) -> bool:
    return node.type in SINK_TYPES or node.type.startswith(SINK_PREFIXES)


def _listener_port_is_443(listener: NodeRecord) -> bool:
    raw_port = listener.attrs.get("port")
    if isinstance(raw_port, int):
        return raw_port == 443
    if isinstance(raw_port, str) and INT_RE.match(raw_port):
        return int(raw_port) == 443
    return False


def _sink_port_443_only(graph: _Graph, sink: NodeRecord) -> bool:
    if sink.type != "aws_lb":
        return False
    listeners: list[NodeRecord] = []
    for node in graph.nodes:
        if node.kind != "resource":
            continue
        if node.type not in ("aws_lb_listener", "aws_lb_listener_rule"):
            continue
        targets = graph.resolved_targets(node, ("load_balancer_arn",))
        if sink.id in {t.id for t in targets}:
            listeners.append(node)
    if not listeners:
        return False
    return all(_listener_port_is_443(listener) for listener in listeners)


def _note_unresolved_cidrs(
    graph: _Graph, rules: list[IngressRule]
) -> None:
    for rule in rules:
        source = graph.by_id.get(rule.source)
        if source is None:
            continue
        if rule.unresolved_reason:
            attr = rule.unresolved_attr or "cidr"
            graph.note_unknown(
                source,
                f"ingress {attr} value unresolved ({rule.unresolved_reason}); "
                "possible exposure",
                rule.line,
            )
            for ref in extract_refs(rule.unresolved_value):
                graph.note_unknown(
                    source,
                    f"ingress {attr} references unresolved {ref}",
                    rule.line,
                )
        for cidr in rule.cidrs:
            if "${" not in cidr:
                continue
            refs = extract_refs(cidr) or [cidr]
            for ref in refs:
                graph.note_unknown(
                    source,
                    f"ingress cidr_blocks references unresolved {ref}",
                    rule.line,
                )


def _note_instance_disagreements(
    graph: _Graph, rules: list[IngressRule]
) -> None:
    groups: dict[tuple[str, str], list[IngressRule]] = {}
    for rule in rules:
        if rule.instance and rule.source == rule.sg:
            groups.setdefault((rule.sg, rule.source), []).append(rule)
    for grouped in groups.values():
        labels = {rule.instance for rule in grouped}
        signatures = {
            (rule.cls, tuple(rule.cidrs)) for rule in grouped
        }
        if len(labels) < 2 or len(signatures) < 2:
            continue
        source = graph.by_id.get(grouped[0].source)
        if source is None:
            continue
        detail = ", ".join(
            f"instance [{rule.instance}] {', '.join(rule.cidrs)} ({rule.cls})"
            for rule in grouped
        )
        graph.note_unknown(
            source,
            f"instances disagree on ingress: {detail}",
            grouped[0].line,
        )


SEVERAL_VALUES = "a policy value has several possible values"


def _worst_case_suffix(reason: str) -> str:
    return f" (possible: {safe_inline(reason, 200)})" if reason else ""


def _stmt_reason(statement: iam.Statement, fallback: str = SEVERAL_VALUES) -> str:
    """Why the statement is only possible: the specific unresolved element the resolver named, else `fallback`."""
    why = statement.unresolved_reason
    return why if why and not unresolved.is_generic(why) else fallback


def _statement_why(statement: iam.Statement, base: str, reason: str = "") -> str:
    if statement.unresolved_reason or statement.possible or statement.effect_unknown:
        return base + _worst_case_suffix(reason or _stmt_reason(statement))
    return base


def _first_reason(statement: iam.Statement, *extras: str) -> str:
    """The statement's own specific reason, else the first non-empty extra, else the several-values note."""
    return _stmt_reason(statement, "") or next((e for e in extras if e), SEVERAL_VALUES)


def _rule_reason(rule: IngressRule) -> str:
    return rule.possible_reason or rule.unresolved_reason or "ingress source has several candidate values"


def _ingress_summary(rule: IngressRule) -> str:
    if rule.cidrs:
        return ", ".join(rule.cidrs)
    return "possible internet ingress (CIDR unresolved)"


def _exp001_why(rule: IngressRule) -> str:
    why = f"security group ingress allows {_ingress_summary(rule)}"
    if not rule.instance:
        return why + _worst_case_suffix(_rule_reason(rule) if _rule_possible(rule) else "")
    source = f", resolved from {rule.value_source}" if rule.value_source else ""
    return (
        f"{why} (instance [{rule.instance}]{source})"
        + _worst_case_suffix(_rule_reason(rule) if _rule_possible(rule) else "")
    )


def _rule_exp001(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    """Emit one EXP001 per (sink, security group, port range) with every
    contributing ingress rule as its own hop."""
    rules = netcheck.ingress_rules(graph)
    _note_unresolved_cidrs(graph, rules)
    _note_instance_disagreements(graph, rules)
    by_sg: dict[str, list[IngressRule]] = {}
    for rule in rules:
        by_sg.setdefault(rule.sg, []).append(rule)
    for sink in graph.nodes:
        if sink.kind != "resource" or not _is_sink(sink):
            continue
        for sg in _sink_security_groups(graph, sink):
            _emit_exp001_sg(graph, meta, out, sink, sg, by_sg.get(sg.id, []))


def _emit_exp001_sg(
    graph: _Graph,
    meta: RuleMeta,
    out: list[Finding],
    sink: NodeRecord,
    sg: NodeRecord,
    rules: list[IngressRule],
) -> None:
    groups = _ingress_groups(rules)
    ordered = sorted(
        groups,
        key=lambda key: (
            _group_kind(groups[key]) != "internet",
            key[0],
            key[1],
            key[2] if key[2] is not None else -1,
            key[3] if key[3] is not None else -1,
        ),
    )
    for key in ordered:
        group = groups[key]
        kind = _group_kind(group)
        if not kind:
            continue
        _emit_exp001_group(
            graph, meta, out, sink, sg, kind, group
        )


def _rule_contributes(rule: IngressRule) -> bool:
    return (
        _rule_possible(rule)
        or rule.cls == "internet"
        or any(netcheck.is_broad_public(cidr) for cidr in rule.cidrs)
    )


def _emit_exp001_group(
    graph: _Graph,
    meta: RuleMeta,
    out: list[Finding],
    sink: NodeRecord,
    sg: NodeRecord,
    kind: str,
    group: list[IngressRule],
) -> None:
    severity = _exp001_severity(graph, sink, kind, meta)
    ordered_rules = sorted(
        (rule for rule in group if _rule_contributes(rule)),
        key=lambda rule: (rule.line, rule.source, rule.file),
    )
    if not ordered_rules:
        return
    path = [
        _ingress_hop(graph, rule, _exp001_why(rule))
        for rule in ordered_rules
    ]
    addresses = [_rule_address(graph, rule) for rule in ordered_rules]
    if any(rule.source != sg.id for rule in ordered_rules):
        path.append(_hop(sg, f"security group {sg.name} allows ingress"))
    sink_why = f"{sink.type} attaches security group {sg.id}"
    path.append(_hop(sink, sink_why))
    unique_addresses = list(dict.fromkeys(addresses))
    reason = next((_rule_reason(rule) for rule in ordered_rules if _rule_possible(rule)), "")
    out.append(
        _finding(
            meta,
            sink.id,
            path,
            severity,
            unique_addresses,
            possible=bool(reason),
            reason=reason,
        )
    )


def _exp001_severity(
    graph: _Graph, sink: NodeRecord, kind: str, meta: RuleMeta
) -> str:
    if kind != "internet":
        return "medium"
    return "medium" if _sink_port_443_only(graph, sink) else meta.severity


def _principal_allows_public(principals: list[tuple[str, str]]) -> bool:
    return any(
        ptype in ("*", "AWS") and pid == "*" for ptype, pid in principals
    )


def _account_principal_only(statement: iam.Statement) -> bool:
    """Every unresolved principal is an account-scoped ARN whose account id did not resolve (never `*`)."""
    return bool(
        statement.principals_unknown and statement.principals_account_unresolved
        and not statement.principals_opaque
        and not _principal_allows_public(statement.principals)
        and all(ptype == "AWS" for ptype, _ in statement.principals)  # a resolved Service or Federated entry is a mix
    )


def _account_principal_text(statement: iam.Statement) -> str:
    return "account principal, account unresolved (" + ", ".join(statement.principals_account_unresolved) + ")"


def _principal_public_state(
    statement: iam.Statement,
) -> tuple[bool, bool]:
    if _principal_allows_public(statement.principals):
        return True, False
    if statement.principals_unknown:
        return False, True
    return False, False


def _risky_actions(statement: iam.Statement) -> list[str]:
    if statement.actions_unknown or statement.not_actions or statement.not_actions_unknown: return ["*"]
    if statement.actions:
        wild = [a for a in statement.actions if _is_wildcard_action(a)]
        return wild or list(statement.actions)
    return ["*"]


def _statement_may_allow(statement: iam.Statement) -> bool:
    return statement.effect_unknown or statement.effect == "Allow"


def _rule_targets(graph: _Graph, statement: iam.Statement) -> list[NodeRecord]:
    targets = [
        graph.by_id[nid]
        for nid in statement.resolved_nodes
        if nid in graph.by_id
    ]
    if targets:
        return targets
    source = graph.by_id.get(statement.source_node)
    if source is None:
        return []
    return graph.resolved_targets(source, POLICY_TARGET_ATTRS)


def _has_service_principal(statement: iam.Statement) -> bool:
    return any(str(ptype).strip().lower() == "service" for ptype, _ in statement.principals)


def _condition_evidence(statement: iam.Statement) -> str:
    entries = iam.normalized_conditions(statement)
    if not entries:
        return ""
    parts = [
        f"{variable} {operator} {', '.join(values)}"
        for variable, operator, values in entries
    ]
    return " (conditions: " + "; ".join(parts) + ")"


def _exp002_match(statement: iam.Statement) -> bool:
    if not _statement_may_allow(statement):
        return False
    confirmed_public, possible_public = _principal_public_state(statement)
    return bool(
        confirmed_public
        or possible_public
        or _has_service_principal(statement)
    )


def _rule_exp002_lambda(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in graph.resources("aws_lambda_permission"):
        for statement in graph.statements(node.id):
            if not _exp002_match(statement):
                continue
            why = "Lambda permission allows public invocation" + _condition_evidence(statement)
            path = [Hop(node.id, statement.file, statement.line, _statement_why(statement, why))]
            possible = bool(statement.possible or statement.effect_unknown)
            out.append(_finding(meta, node.id, path, possible=possible, reason=_stmt_reason(statement) if possible else ""))


def _allow_actions(statement: iam.Statement) -> list[str]:
    if (
        statement.actions_unknown or statement.not_actions
        or statement.not_actions_unknown
    ):
        return ["*"]
    return list(statement.actions) or ["*"]


def _allow_resources(statement: iam.Statement) -> list[str]:
    if (
        statement.resources_unknown or statement.not_resources
        or statement.not_resources_unknown
    ):
        return ["*"]
    return list(statement.resources) or ["*"]


def _rule_exp002(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    _rule_exp002_lambda(graph, meta, out)
    for node in graph.nodes:
        if node.type not in SENSITIVE_POLICY_TYPES:
            continue
        for label, statements in graph.instance_statement_sets(node):
            for statement in statements:
                _emit_exp002(graph, meta, out, node, statement, label)


def _emit_exp002(
    graph: _Graph, meta: RuleMeta, out: list[Finding], node: NodeRecord,
    statement: iam.Statement, label: str,
) -> None:
    if not _exp002_match(statement):
        return
    _, possible_public = _principal_public_state(statement)
    targets = _rule_targets(graph, statement)
    lead = ""
    if _principal_allows_public(statement.principals):
        why = "Allow with public Principal"
    elif _account_principal_only(statement):
        why = "Allow to " + _account_principal_text(statement)
    else:
        why = "Allow to Service principal without concrete aws:SourceArn/aws:SourceAccount scoping"
        lead = "service principal without aws:SourceArn/aws:SourceAccount scoping"
    why += _condition_evidence(statement)
    stmt_reason = _stmt_reason(statement, "") or (
        "the principal is not resolved" if possible_public else SEVERAL_VALUES)
    reason = f"{lead}; {stmt_reason}" if lead else stmt_reason
    path = [
        Hop(
            node.id, statement.file, statement.line,
            _statement_why(statement, why, reason),
        )
    ]
    path.extend(
        _hop(target, f"resource policy targets {target.type}")
        for target in targets
    )
    anchor = targets[0].id if targets else node.id
    if label:
        anchor = _instance_address(anchor, label)
    possible = bool(
        statement.possible
        or statement.effect_unknown
        or possible_public
    )
    title = ""
    if _account_principal_only(statement) and not _principal_allows_public(statement.principals):
        title = "Resource policy grants access to an account principal whose account id is unresolved"
    out.append(_finding(meta, anchor, path, possible=possible, reason=reason if possible else "", title=title))


def _has_concrete_trust_condition(statement: iam.Statement) -> bool:
    if statement.conditions_unknown:
        return False
    for variable, operator, values in iam.normalized_conditions(statement):
        if variable not in ("sts:externalid", "aws:principalorgid"):
            continue
        if operator.strip().lower() != "stringequals":
            continue
        if iam.non_wildcard_values(values):
            return True
    return False


def _principal_account(principal_id: str) -> str | None:
    match = ARN_ACCOUNT_RE.search(principal_id)
    if match is not None:
        return match.group(1)
    stripped = principal_id.strip()
    if ACCOUNT_ID_RE.match(stripped):
        return stripped
    return None


def _foreign_principals(
    graph: _Graph, statement: iam.Statement, role: NodeRecord
) -> tuple[list[str], bool, bool, str, bool]:
    """(foreign principals, possible, ownership established, inferred path, inferred hit). `inferred path` is non-empty
    when the stack's account comes only from its path; a principal in that account (`inferred hit`) is then not cleared
    as ours (a convention never decides ownership) and the finding is possible, naming the path. Our accounts are --account-id plus the role's own
    account from the access graph's provider facts (the stack account in Terragrunt); with neither, who is foreign
    cannot be told, and the finding says so instead of calling the account foreign."""
    from . import access

    foreign: list[str] = []
    possible = False
    own = set(graph.accounts)
    facts = access._provider_facts(graph, role)  # pyright: ignore[reportPrivateUsage]
    if facts.account:
        own.add(facts.account)
    note = facts.inferred_path if facts.inferred_account and not facts.account else ""
    hit = False
    for ptype, pid in statement.principals:
        if ptype not in ("AWS", "*"):
            continue
        account = _principal_account(pid)
        if account is None:
            continue
        if account not in own:
            foreign.append(pid)
            hit = hit or bool(note and account == facts.inferred_account)
    for account_arn in statement.account_arns:
        foreign.append(account_arn.display())
        possible = True
    return foreign, possible or hit, bool(own), note, hit


def _action_pattern_matches(pattern: str, target: str) -> bool:
    from infragraph_slicer.arnmatch import wild_match

    return wild_match(pattern, target, fold=True)


def _action_may_match(statement: iam.Statement, target: str, include_wildcard: bool = False) -> tuple[bool, bool]:
    if statement.actions_unknown: return True, True
    if statement.actions:
        lowered = target.lower()
        matched = any(action.strip().lower() == lowered or (include_wildcard and action.strip() == "*") for action in statement.actions)
        return matched, bool(matched and statement.possible)
    if statement.not_actions or statement.not_actions_unknown:
        excluded = any(
            _action_pattern_matches(entry, target)
            for entry in statement.not_actions
        )
        return not excluded, bool(
            not excluded
            and (statement.possible or statement.not_actions_unknown)
        )
    return False, False


def _trust_allows_assume(statement: iam.Statement) -> tuple[bool, bool]:
    if not _statement_may_allow(statement):
        return False, False
    matched, possible = _action_may_match(statement, "sts:assumerole", include_wildcard=True)
    if not matched:
        return False, False
    return True, bool(
        possible or statement.effect_unknown or statement.possible
    )


def _role_permission_hops(graph: _Graph, role: NodeRecord) -> list[Hop]:
    hops: list[Hop] = []
    for policy_node in graph.role_policy_nodes(role):
        for perm in graph.statements(policy_node.id):
            actions = ",".join(perm.actions)
            resources = ",".join(perm.resources)
            hops.append(
                Hop(
                    perm.source_node or policy_node.id,
                    perm.file,
                    perm.line,
                    _statement_why(
                        perm,
                        f"permission actions={actions} resources={resources}",
                    ),
                )
            )
    return hops


def _rule_exp003(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for role in graph.resources("aws_iam_role"):
        for label, statements in graph.instance_statement_sets(role):
            for statement in statements:
                _emit_exp003(graph, meta, out, role, statement, label)


def _emit_exp003(
    graph: _Graph, meta: RuleMeta, out: list[Finding], role: NodeRecord,
    statement: iam.Statement, label: str,
) -> None:
    allows, allows_possible = _trust_allows_assume(statement)
    if not allows or _has_concrete_trust_condition(statement):
        return
    foreign, foreign_possible, owned, inferred, inferred_hit = _foreign_principals(graph, statement, role)
    if not foreign:
        return
    path = [
        Hop(
            role.id, statement.file, statement.line,
            _statement_why(
                statement,
                f"trust policy allows AssumeRole from {', '.join(foreign)}"
                + _condition_evidence(statement),
            ),
        ),
        _hop(role, f"role {role.name} trusts a foreign account" if owned
             else f"role {role.name} trusts another account (account ownership not established: no --account-id and no provider account for the role)"),
    ]
    path.extend(_role_permission_hops(graph, role))
    anchor = _instance_address(role.id, label) if label else role.id
    possible = bool(allows_possible or foreign_possible or statement.possible)
    out.append(
        _finding(
            meta, anchor, path, possible=possible,
            reason=(_first_reason(
                statement,
                (f"the principal's account equals the account inferred from path {inferred}; a path convention never decides ownership"
                 if inferred_hit else "the trusted principal's account id is unresolved") if foreign_possible else "",
                "sts:AssumeRole is matched only through an unresolved or wildcard action" if allows_possible else "",
            ) + (f"; account inferred from path {inferred} (a path convention never decides ownership)" if inferred and foreign_possible and not inferred_hit else "")) if possible else "",
        )
    )


def _rule_exp006(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for role in graph.resources("aws_iam_role"):
        for statement in graph.statements(role.id):
            allows, allows_possible = _trust_allows_assume(statement)
            if not allows:
                continue
            confirmed_public, possible_public = _principal_public_state(statement)
            if not confirmed_public and not possible_public:
                continue
            path = [
                Hop(
                    role.id,
                    statement.file,
                    statement.line,
                    _statement_why(
                        statement,
                        "trust policy allows AssumeRole from any AWS principal"
                        + _condition_evidence(statement),
                    ),
                ),
                _hop(role, f"role {role.name} is assumable by any AWS principal"),
            ]
            possible = bool(allows_possible or possible_public or statement.possible)
            out.append(
                _finding(
                    meta,
                    role.id,
                    path,
                    possible=possible,
                    reason=_first_reason(
                        statement,
                        "the trusted principal is not resolved" if possible_public else "",
                        "sts:AssumeRole is matched only through an unresolved or wildcard action" if allows_possible else "",
                    ) if possible else "",
                )
            )


def _rule_exp007(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    rules = netcheck.ingress_rules(graph)
    _note_unresolved_cidrs(graph, rules)
    unresolved_rules = [rule for rule in rules if not rule.sg_resolved]
    ranked = _ranked_ingress_groups(unresolved_rules)
    for key in sorted(ranked, key=lambda item: (item[0], item[2], item[3])):
        rule, kind, cidrs, _rule_count = ranked[key]
        joined = ", ".join(cidrs) if cidrs else "possible internet"
        why = (
            f"security group {rule.sg} allows {kind} ingress "
            f"from {joined}"
            + _worst_case_suffix(_rule_reason(rule) if _rule_possible(rule) else "")
        )
        if kind == "internet":
            severity = max(
                (meta.severity, "high"), key=lambda name: SEVERITY_RANK[name]
            )
        else:
            severity = meta.severity
        hop = Hop(rule.source, rule.file, rule.line, why)
        out.append(
            _finding(
                meta,
                rule.source,
                [hop],
                severity,
                possible=_rule_possible(rule),
                reason=_rule_reason(rule) if _rule_possible(rule) else "",
            )
        )


def _is_wildcard_action(action: str) -> bool:
    if action == "*":
        return True
    if ":" not in action:
        return False
    service, verb = action.split(":", 1)
    return service.lower() in WILDCARD_SERVICES and verb == "*"


def _is_wildcard_resource(resources: list[str]) -> bool:
    return any(resource == "*" for resource in resources)


def _not_action_covers_service(not_action: str, service: str) -> bool:
    action = not_action.strip().lower()
    if action in ("*", "*:*"):
        return True
    if ":" not in action:
        return action == service
    svc, verb = action.split(":", 1)
    return svc in ("*", service) and verb == "*"


def _not_actions_cover_all(not_actions: list[str]) -> bool:
    return all(
        any(
            _not_action_covers_service(not_action, service)
            for not_action in not_actions
        )
        for service in EXP004_REQUIRED_SERVICES
    )


def _exp004_action_matches(statement: iam.Statement) -> bool:
    if statement.actions_unknown:
        return True
    if any(_is_wildcard_action(action) for action in statement.actions):
        return True
    if statement.not_actions or statement.not_actions_unknown:
        return not _not_actions_cover_all(statement.not_actions)
    return False


def _not_resources_cover_all(not_resources: list[str]) -> bool:
    return any(
        entry.strip() in ("*", "*:*", "arn:*:*:*:*:*")
        for entry in not_resources
    )


def _exp004_resource_matches(statement: iam.Statement) -> bool:
    if statement.resources_unknown:
        return True
    if _is_wildcard_resource(statement.resources):
        return True
    if statement.not_resources or statement.not_resources_unknown:
        return not _not_resources_cover_all(statement.not_resources)
    return False


def _exp004_statement_matches(statement: iam.Statement) -> bool:
    if not _statement_may_allow(statement):
        return False
    return _exp004_action_matches(statement) and _exp004_resource_matches(statement)


def _exp004_path_statement(
    statement: iam.Statement, source_node: str
) -> Hop:
    has_not = statement.not_actions or statement.not_actions_unknown
    if has_not and not any(
        _is_wildcard_action(action) for action in statement.actions
    ):
        why = "Allow with NotAction on Resource '*'"
    else:
        why = "Allow with wildcard Action on Resource '*'"
    return Hop(
        source_node,
        statement.file,
        statement.line,
        _statement_why(statement, why),
    )


def _literal_strings(values_in: list[Any]) -> list[str]:
    out: list[str] = []
    for value in values_in:
        if isinstance(value, values.Resolution):
            if not value.unresolved:
                out.extend(_literal_strings(list(value.values)))
            continue
        if isinstance(value, str):
            if "${" not in value:
                out.append(value)
        elif isinstance(value, list):
            out.extend(_literal_strings(value))
    return out


def _exp004_anchor(node: NodeRecord, principal: NodeRecord) -> str:
    return node.id if node.type == "aws_iam_policy" else principal.id


def _principal_hop(principal: NodeRecord) -> Hop:
    if principal.type == "aws_iam_role":
        why = f"policy attached to role {principal.name}"
    else:
        why = f"policy attached to {principal.type} {principal.name}"
    return _hop(principal, why)


def _boundary_limit_hops(graph: _Graph, principals: list[NodeRecord]) -> list[Hop]:
    if not principals: return []
    policies: dict[str, NodeRecord] = {}
    for principal in principals:
        for owner in graph.owner_principals(principal):
            if "permissions_boundary" not in owner.attrs: return []
            targets = [t for t in graph.resolved_targets(owner, ("permissions_boundary",)) if t.type == "aws_iam_policy"]
            if len(targets) != 1: return []
            policies[targets[0].id] = targets[0]
    return [Hop(p.id, p.file, p.start_line, f"effective access limited by permissions boundary {p.id}") for p in policies.values()]


def _rule_exp004(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in graph.nodes:
        if node.kind != "resource":
            continue
        if node.type not in (
            ROLE_POLICY_TYPES
            | ROLE_ATTACHMENT_TYPES
            | USER_GROUP_POLICY_TYPES
            | USER_GROUP_ATTACHMENT_TYPES
            | {"aws_iam_policy", "aws_iam_role"}
        ):
            continue
        _emit_exp004_node(graph, meta, out, node)


def _emit_exp004_node(
    graph: _Graph, meta: RuleMeta, out: list[Finding], node: NodeRecord
) -> None:
    principals = graph.principals_for_policy_node(node)
    for label, statements in graph.instance_statement_sets(node):
        for statement in statements:
            if not _exp004_statement_matches(statement):
                continue
            _emit_exp004_statement(
                graph, meta, out, node, principals, statement, label
            )


def _emit_exp004_statement(
    graph: _Graph, meta: RuleMeta, out: list[Finding], node: NodeRecord,
    principals: list[NodeRecord], statement: iam.Statement, label: str,
) -> None:
    first = _exp004_path_statement(statement, node.id)
    possible = bool(statement.possible or statement.effect_unknown)
    if not principals:
        anchor = _instance_address(node.id, label) if label else node.id
        out.append(_finding(meta, anchor, [first], possible=possible, reason=_first_reason(statement) if possible else ""))
        return
    boundary_hops = _boundary_limit_hops(graph, principals)
    for principal in principals:
        path = [first, _principal_hop(principal)]
        if principal.type == "aws_iam_role":
            path.extend(
                _hop(compute, f"{compute.type} carries role {principal.id}")
                for compute in graph.compute_for_role(principal)
            )
        path.extend(boundary_hops)
        anchor = _exp004_anchor(node, principal)
        if label:
            anchor = _instance_address(anchor, label)
        out.append(_finding(meta, anchor, path, possible=possible, reason=_first_reason(statement) if possible else ""))


def _rule_exp005(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in graph.nodes:
        if node.kind != "resource":
            continue
        principals = graph.principals_for_policy_node(node)
        for label, statements in graph.instance_statement_sets(node):
            for statement in statements:
                _emit_exp005(
                    graph, meta, out, node, principals, statement, label
                )


def _emit_exp005(
    graph: _Graph, meta: RuleMeta, out: list[Finding], node: NodeRecord,
    principals: list[NodeRecord], statement: iam.Statement, label: str,
) -> None:
    if not _statement_may_allow(statement):
        return
    action_match, action_possible = _action_may_match(
        statement, "iam:passrole"
    )
    if not action_match or not _exp004_resource_matches(statement):
        return
    possible = bool(
        statement.possible or statement.effect_unknown or action_possible
    )
    hop = Hop(
        node.id, statement.file, statement.line,
        _statement_why(statement, "Allow iam:PassRole on Resource '*'"),
    )
    path = [hop]
    path.extend(_boundary_limit_hops(graph, principals))
    anchor = _instance_address(node.id, label) if label else node.id
    out.append(_finding(meta, anchor, path, possible=possible, reason=_first_reason(
        statement, "the action list is matched only through an unresolved or wildcard action" if action_possible else "") if possible else ""))


# --- hardening rules ------------------------------------------------------


_BUCKET_EXPR_RE = re.compile(r"^(?P<base>(?:module\.[A-Za-z_][A-Za-z0-9_-]*\.)*aws_s3_bucket\.[A-Za-z_][A-Za-z0-9_-]*)(?:\[(?P<index>[^\]]+)\])?(?:\.(?:id|bucket|arn))?$")
_EACH_VALUE_RE = re.compile(r"^each\.value(?:\.(?:id|bucket|arn))?$")
_USE_ENV = object()
_UNKNOWN_ITER = object()
_BUCKET = tuple[NodeRecord, list[str]]

@dataclass(frozen=True)
class _BucketMarker:
    bucket_id: str
    label: str

def _buckets_for_base(graph: _Graph, config: NodeRecord, base: str) -> list[NodeRecord]:
    qualified = _qualify(base, config.module_path)
    out: list[NodeRecord] = []
    for b in graph.resources("aws_s3_bucket"):
        ref = _qualify(f"aws_s3_bucket.{b.name}", b.module_path)
        if base == b.id or qualified == ref: out.append(b)
    return out

def _bucket_ref_iter_envs(graph: _Graph, config: NodeRecord, raw: Any) -> list[tuple[str, dict[str, Any], Any]] | None:
    inner = _single_reference_text(raw)
    match = _BUCKET_EXPR_RE.match(inner) if inner else None
    if match is None or match.group("index") is not None or match.group("base") != inner: return None
    out = [(l, {"each": {"key": l, "value": _BucketMarker(b.id, l)}}, _BucketMarker(b.id, l))
           for b in _buckets_for_base(graph, config, inner) for l, _ in graph.instance_nodes(b)]
    return out or None

def _config_instance_envs(graph: _Graph, config: NodeRecord) -> list[tuple[str, dict[str, Any], Any]]:
    if "for_each" in config.attrs:
        raw = config.attrs.get("for_each")
        if isinstance(raw, dict): return [(str(k), {"each": {"key": k, "value": v}}, v) for k, v in raw.items()]
        bucket_envs = _bucket_ref_iter_envs(graph, config, raw)
        if bucket_envs is not None: return bucket_envs
    if "for_each" in config.attrs or "count" in config.attrs:
        expansion = values.expand_instances(config, graph.resolver)
        if expansion.unresolved: return [("", expansion.envs[0][1] if expansion.envs else {}, _UNKNOWN_ITER)]
        return [(label, env, _USE_ENV) for label, env in expansion.envs]
    return [("", {}, _USE_ENV)]

def _literal_bucket_targets(graph: _Graph, literal: Any, buckets: dict[str, _BUCKET]) -> set[tuple[str, str]]:
    if not isinstance(literal, (str, int)): return set()
    text = str(literal); out: set[tuple[str, str]] = set()
    for bid, (b, labels) in buckets.items():
        ref = _qualify(f"aws_s3_bucket.{b.name}", b.module_path)
        if text in (b.name, b.id, ref): out.update((bid, l) for l in labels)
        for label, variant in graph.instance_nodes(b):
            raw = variant.attrs.get("bucket")
            if raw is None: continue
            result = graph.resolve_value(variant, raw)
            if not result.unresolved and any(str(v) == text for v in result.values): out.add((bid, label))
    return out

def _bind_each_value(graph: _Graph, config: NodeRecord, marker: Any, buckets: dict[str, _BUCKET]) -> tuple[set[tuple[str, str]], set[tuple[str, str]], bool]:
    if isinstance(marker, _BucketMarker):
        info = buckets.get(marker.bucket_id)
        ok = info is not None and marker.label in info[1]
        return ({(marker.bucket_id, marker.label)}, set(), False) if ok else (set(), set(), False)
    if marker is _UNKNOWN_ITER: return set(), set(), True
    if isinstance(marker, str): return _bind_bucket_attr(graph, config, marker, {}, _USE_ENV, buckets)
    return set(), set(), False

def _bind_indexed_bucket(graph: _Graph, config: NodeRecord, match: re.Match[str], env: dict[str, Any], buckets: dict[str, _BUCKET]) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    definite: set[tuple[str, str]] = set(); maybe: set[tuple[str, str]] = set()
    index_expr = match.group("index")
    for b in _buckets_for_base(graph, config, match.group("base")):
        info = buckets.get(b.id)
        if info is None: continue
        labels = info[1]
        if index_expr is None: definite.update((b.id, l) for l in labels); continue
        result = graph.resolve_value(config, "${" + index_expr.strip() + "}", env)
        if result.unresolved or len(result.values) != 1: maybe.update((b.id, l) for l in labels)
        elif str(result.values[0]) in labels: definite.add((b.id, str(result.values[0])))
    return definite, maybe

def _bind_unresolved_bucket_refs(graph: _Graph, config: NodeRecord, raw: str, buckets: dict[str, _BUCKET]) -> tuple[set[tuple[str, str]], bool]:
    maybe: set[tuple[str, str]] = set(); matched = False
    for ref in extract_refs(raw):
        for b in _buckets_for_base(graph, config, ref):
            info = buckets.get(b.id)
            if info is not None: matched = True; maybe.update((b.id, l) for l in info[1])
    return maybe, not matched

def _bind_module_var_bucket(graph: _Graph, config: NodeRecord, name: str, buckets: dict[str, _BUCKET]) -> tuple[set[tuple[str, str]], set[tuple[str, str]], bool]:
    call = graph.by_id.get(config.module_path) if config.module_path else None
    var_id = _qualify(f"var.{name}", config.module_path)
    if call is None or var_id not in graph.by_id or name not in call.attrs:
        return set(), set(), False
    return _bind_bucket_attr(graph, call, call.attrs[name], {}, _USE_ENV, buckets)

def _bind_single_bucket_ref(graph: _Graph, config: NodeRecord, inner: str, env: dict[str, Any], marker: Any, buckets: dict[str, _BUCKET]) -> tuple[set[tuple[str, str]], set[tuple[str, str]], bool] | None:
    if not inner: return None
    if _EACH_VALUE_RE.match(inner) and marker is not _USE_ENV: return _bind_each_value(graph, config, marker, buckets)
    var = VAR_REF_RE.match(inner)
    if var is not None: return _bind_module_var_bucket(graph, config, var.group(1), buckets)
    match = _BUCKET_EXPR_RE.match(inner)
    if match is None: return None
    definite, maybe = _bind_indexed_bucket(graph, config, match, env, buckets)
    return definite, maybe, False

def _bind_bucket_attr(graph: _Graph, config: NodeRecord, raw: Any, env: dict[str, Any], marker: Any, buckets: dict[str, _BUCKET]) -> tuple[set[tuple[str, str]], set[tuple[str, str]], bool]:
    if not isinstance(raw, str): return set(), set(), False
    special = _bind_single_bucket_ref(graph, config, _single_reference_text(raw), env, marker, buckets)
    if special is not None: return special
    literal = graph.resolve_value(config, raw, env)
    if not literal.unresolved and len(literal.values) == 1: return _literal_bucket_targets(graph, literal.values[0], buckets), set(), False
    if "${" not in raw: return _literal_bucket_targets(graph, raw, buckets), set(), False
    maybe, maybe_all = _bind_unresolved_bucket_refs(graph, config, raw, buckets)
    return set(), maybe, maybe_all

def _bucket_config_bindings(graph: _Graph, config: NodeRecord, buckets: dict[str, _BUCKET]) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    definite: set[tuple[str, str]] = set(); maybe: set[tuple[str, str]] = set(); maybe_all = False
    raw = config.attrs.get("bucket")
    if raw is None: return definite, maybe
    for _label, env, marker in _config_instance_envs(graph, config):
        found, perhaps, all_flag = _bind_bucket_attr(graph, config, raw, env, marker, buckets)
        definite |= found; maybe |= perhaps; maybe_all = maybe_all or all_flag
    if maybe_all: maybe.update((bid, l) for bid, (_, labels) in buckets.items() for l in labels)
    return definite, maybe

def _pab_protection(graph: _Graph, config: NodeRecord) -> tuple[bool, bool]:
    uncertain = False
    for flag in PUBLIC_ACCESS_FLAGS:
        raw = config.attrs.get(flag)
        if raw is None: return False, False
        result = graph.resolve_value(config, raw)
        if result.unresolved or len(result.values) != 1:
            graph.note_unknown(config, "public access block flag unresolved"); uncertain = True; continue
        if not _choice_true(result.values[0]): return False, False
    return (False, True) if uncertain else (True, False)
def _sse_protection(graph: _Graph, config: NodeRecord) -> tuple[bool, bool]: return True, False

def _inline_sse(graph: _Graph, variant: NodeRecord) -> tuple[bool, bool]:
    blocks = _as_dicts(variant.attrs.get("server_side_encryption_configuration"))
    if not blocks: return False, False
    protected = uncertain = False
    for block in blocks:
        for rule in _as_dicts(block.get("rule")):
            for default in _as_dicts(rule.get("apply_server_side_encryption_by_default")):
                raw = default.get("sse_algorithm")
                if raw is None: continue
                result = graph.resolve_value(variant, raw)
                if result.unresolved or len(result.values) != 1: uncertain = True
                elif str(result.values[0]).strip(): protected = True
    if protected and not uncertain: return True, False
    graph.note_unknown(variant, "inline server_side_encryption_configuration unresolved")
    return False, True

def _bucket_rule(graph: _Graph, meta: RuleMeta, out: list[Finding], config_type: str, protection: Callable[[_Graph, NodeRecord], tuple[bool, bool]], why: str, inline: Callable[[_Graph, NodeRecord], tuple[bool, bool]] | None = None) -> None:
    pairs = [(b, [l for l, _ in graph.instance_nodes(b)]) for b in graph.resources("aws_s3_bucket")]
    buckets = {b.id: (b, labels) for b, labels in pairs if labels}
    confirmed: set[tuple[str, str]] = set(); possible: set[tuple[str, str]] = set()
    reasons: dict[tuple[str, str], str] = {}
    for config in graph.resources(config_type):
        protects, protect_possible = protection(graph, config)
        if not protects and not protect_possible: continue
        definite, maybe = _bucket_config_bindings(graph, config, buckets)
        if protects: confirmed |= definite; possible |= maybe; reasons.update({k: f"{config.id} may apply to this bucket (its bucket reference {safe_inline(config.attrs.get('bucket'), 80)} is unresolved)" for k in maybe})
        else: possible |= definite | maybe; reasons.update({k: f"{config.id} has a value that did not resolve" for k in definite | maybe})
    for bid, (bucket, labels) in buckets.items():
        for label, variant in graph.instance_nodes(bucket):
            key = (bid, label)
            if inline is not None and label in labels:
                safe, unsure = inline(graph, variant)
                if safe: confirmed.add(key)
                elif unsure: possible.add(key); reasons[key] = "inline server_side_encryption_configuration unresolved"
            if key not in confirmed:
                address = _instance_address(bucket.id, label)
                out.append(_finding(meta, address, [Hop(address, bucket.file, bucket.start_line, why)], possible=key in possible, reason=reasons.get(key, "")))


def _rule_hrd001(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    _bucket_rule(
        graph,
        meta,
        out,
        "aws_s3_bucket_public_access_block",
        _pab_protection,
        "S3 bucket lacks a public access block with all four flags true",
    )




def _choice_true(value: Any) -> bool:
    if value is True:
        return True
    return isinstance(value, str) and value.strip().lower() == "true"


def _uncertain_result(result: values.Resolution) -> bool:
    return result.unresolved or len(result.values) != 1


def _attr_reason(attr: str, result: values.Resolution, raw: Any) -> str:
    """Why an attribute is only possible: the unresolved expression it names, or that it has several values."""
    if result.unresolved:
        return f"{attr}: {result.describe(raw)}"
    return f"{attr} has several possible values"


def _uncertain_suffix(result: values.Resolution, reason: str) -> str:
    if not _uncertain_result(result):
        return ""
    return _worst_case_suffix(reason)


def _rule_hrd002(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for rds in graph.nodes:
        if rds.kind != "resource" or rds.type not in RDS_TYPES:
            continue
        if "storage_encrypted" not in rds.attrs:
            out.append(
                _finding(
                    meta,
                    rds.id,
                    [_hop(rds, "storage_encrypted is false or missing")],
                )
            )
            continue
        result = graph.resolve_value(rds, rds.attrs["storage_encrypted"])
        uncertain = _uncertain_result(result)
        risky = result.unresolved or any(
            not _choice_true(choice) for choice in result.values
        )
        if not risky and not uncertain:
            continue
        if uncertain:
            graph.note_unknown(rds, "storage_encrypted unresolved")
        reason = _attr_reason("storage_encrypted", result, rds.attrs["storage_encrypted"])
        why = "storage_encrypted is false or missing" + _uncertain_suffix(result, reason)
        out.append(
            _finding(
                meta,
                rds.id,
                [
                    _hop(
                        rds,
                        why,
                        graph.line_for_attr(rds, "storage_encrypted"),
                    )
                ],
                possible=uncertain,
                reason=reason if uncertain else "",
            )
        )


def _rule_hrd003(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in graph.nodes:
        if node.kind != "resource" or "publicly_accessible" not in node.attrs:
            continue
        result = graph.resolve_value(
            node, node.attrs["publicly_accessible"]
        )
        uncertain = _uncertain_result(result)
        risky = result.unresolved or any(
            _choice_true(choice) for choice in result.values
        )
        if not risky and not uncertain:
            continue
        if uncertain:
            graph.note_unknown(node, "publicly_accessible unresolved")
        reason = _attr_reason("publicly_accessible", result, node.attrs["publicly_accessible"])
        why = "publicly_accessible = true"
        if uncertain:
            why = "publicly_accessible may be true" + _uncertain_suffix(result, reason)
        out.append(
            _finding(
                meta,
                node.id,
                [
                    _hop(
                        node,
                        why,
                        graph.line_for_attr(node, "publicly_accessible"),
                    )
                ],
                possible=uncertain,
                reason=reason if uncertain else "",
            )
        )


def _imds_option_state(graph: _Graph, node: NodeRecord, option: dict[str, Any]) -> tuple[str, bool, bool]:
    endpoint = option.get("http_endpoint")
    state = "enabled"
    if endpoint is not None:
        result = graph.resolve_value(node, endpoint)
        state = "unknown" if result.unresolved or len(result.values) != 1 else str(result.values[0]).strip().lower()
    tokens = option.get("http_tokens")
    required = uncertain = False
    if tokens is not None:
        result = graph.resolve_value(node, tokens)
        if result.unresolved or len(result.values) != 1: uncertain = True
        else: required = str(result.values[0]).strip().lower() == "required"
    return state, required, uncertain

def _imds_status(graph: _Graph, node: NodeRecord) -> tuple[bool, bool]:
    options = _as_dicts(node.attrs.get("metadata_options"))
    if not options: return False, False
    states = [_imds_option_state(graph, node, o) for o in options]
    if all(r for _, r, _ in states): return True, False
    return False, any(e == "unknown" or u for e, _, u in states)

def _template_imds_states(graph: _Graph, node: NodeRecord) -> tuple[bool, bool]:
    states: list[tuple[bool, bool]] = []
    unresolved = False
    for block in _as_dicts(node.attrs.get("launch_template")):
        for attr in ("id", "name"):
            raw = block.get(attr)
            if raw is None: continue
            targets = [t for t in graph.resolved_refs(node, raw) if t.type == "aws_launch_template"]
            if not targets: unresolved = True
            for t in targets:
                variants = graph.instance_nodes(t)
                if not variants: unresolved = True
                states += [_imds_status(graph, v) for _, v in variants]
    if not states:
        return False, unresolved
    return all(s for s, _ in states), unresolved or any(u for _, u in states)

def _instance_imds_status(graph: _Graph, node: NodeRecord, variant: NodeRecord) -> tuple[bool, bool]:
    safe, uncertain = _imds_status(graph, variant)
    if safe or _as_dicts(variant.attrs.get("metadata_options")): return safe, uncertain
    safe, template_uncertain = _template_imds_states(graph, variant)
    return (True, False) if safe and not template_uncertain else (False, uncertain or template_uncertain)

def _hrd004_node_state(graph: _Graph, node: NodeRecord) -> tuple[bool, bool]:
    confirmed = possible = False
    for _label, variant in graph.instance_nodes(node):
        safe, uncertain = _instance_imds_status(graph, node, variant) if node.type == "aws_instance" else _imds_status(graph, variant)
        if not safe: confirmed = confirmed or not uncertain; possible = possible or uncertain
    return confirmed, possible

def _hrd004_reason(graph: _Graph, node: NodeRecord) -> str:
    """The first metadata_options attribute that did not resolve, else the launch template that is not resolved."""
    for _label, variant in graph.instance_nodes(node):
        for option in _as_dicts(variant.attrs.get("metadata_options")):
            for attr in ("http_endpoint", "http_tokens"):
                raw = option.get(attr)
                result = graph.resolve_value(variant, raw) if raw is not None else None
                if result is not None and _uncertain_result(result):
                    return _attr_reason(f"metadata_options.{attr}", result, raw)
    return "the launch_template this instance uses does not resolve to a launch template in this code"


def _rule_hrd004(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in graph.resources("aws_instance") + graph.resources("aws_launch_template"):
        confirmed, possible = _hrd004_node_state(graph, node)
        if not confirmed and not possible: continue
        possible = possible and not confirmed
        if possible: graph.note_unknown(node, "metadata_options unresolved")
        reason = _hrd004_reason(graph, node) if possible else ""
        why = "metadata_options.http_tokens is not required" + (_worst_case_suffix(reason) if possible else "")
        out.append(_finding(meta, node.id, [_hop(node, why, graph.line_for_attr(node, "metadata_options"))], possible=possible, reason=reason))


def _tls_policy_allowed(
    policy: str, patterns: tuple[re.Pattern[str], ...]
) -> bool:
    return any(pattern.match(policy) for pattern in patterns)


def _protocol_requires_tls(result: values.Resolution) -> bool:
    if result.unresolved:
        return True
    return any(
        isinstance(choice, str) and choice.upper() in ("HTTPS", "TLS")
        for choice in result.values
    )


def _check_lb_listener(
    graph: _Graph, node: NodeRecord, meta: RuleMeta, out: list[Finding]
) -> None:
    raw_policy = node.attrs.get("ssl_policy")
    if raw_policy is None:
        _check_missing_lb_policy(graph, node, meta, out)
        return
    result = graph.resolve_value(node, raw_policy)
    unsafe = [
        choice
        for choice in result.values
        if isinstance(choice, str)
        and not _tls_policy_allowed(choice, TLS_POLICY_PATTERNS)
    ]
    uncertain = _uncertain_result(result)
    reason = _attr_reason("ssl_policy", result, raw_policy) if uncertain else ""
    if unsafe:
        policy = unsafe[0]
        why = f"ssl_policy {policy} is outside the TLS 1.2+ allowlist"
        if uncertain:
            why += _uncertain_suffix(result, reason)
    elif uncertain:
        why = (
            "ssl_policy could not be verified as TLS 1.2+"
            + _uncertain_suffix(result, reason)
        )
    else:
        return
    if uncertain:
        graph.note_unknown(node, "ssl_policy unresolved")
    out.append(
        _finding(
            meta,
            node.id,
            [
                _hop(
                    node,
                    why,
                    graph.line_for_attr(node, "ssl_policy"),
                )
            ],
            possible=uncertain,
            reason=reason,
        )
    )


def _check_missing_lb_policy(
    graph: _Graph, node: NodeRecord, meta: RuleMeta, out: list[Finding]
) -> None:
    result = graph.resolve_value(node, node.attrs.get("protocol"))
    if not _protocol_requires_tls(result):
        return
    uncertain = _uncertain_result(result)
    why = "HTTPS/TLS listener has no ssl_policy"
    reason = _attr_reason("protocol", result, node.attrs.get("protocol")) if uncertain else ""
    if uncertain:
        why += _uncertain_suffix(result, reason)
        graph.note_unknown(node, "protocol unresolved")
    out.append(
        _finding(
            meta,
            node.id,
            [_hop(node, why, graph.line_for_attr(node, "ssl_policy"))],
            possible=uncertain,
            reason=reason,
        )
    )


def _cloudfront_policy(node: NodeRecord) -> Any:
    for block_name in (
        "viewer_certificate",
        "default_cache_behavior",
        "ordered_cache_behavior",
        "origin",
        "origin_group",
        "cache_behavior",
    ):
        for block in _as_dicts(node.attrs.get(block_name)):
            candidate = block.get("minimum_protocol_version")
            if isinstance(candidate, (str, values.Resolution)):
                return candidate
    return None


def _check_cloudfront(
    graph: _Graph, node: NodeRecord, meta: RuleMeta, out: list[Finding]
) -> None:
    raw_policy = _cloudfront_policy(node)
    if raw_policy is None:
        return
    result = graph.resolve_value(node, raw_policy)
    uncertain = _uncertain_result(result)
    unsafe = [
        policy
        for policy in result.values
        if isinstance(policy, str)
        and not _tls_policy_allowed(policy, CLOUDFRONT_TLS_PATTERNS)
    ]
    if not unsafe and not uncertain:
        return
    if uncertain:
        graph.note_unknown(node, "ssl policy unresolved")
    reason = _attr_reason("minimum_protocol_version", result, raw_policy) if uncertain else ""
    if unsafe:
        why = (
            f"CloudFront minimum_protocol_version {unsafe[0]} is below TLS 1.2"
            + _uncertain_suffix(result, reason)
        )
    else:
        why = (
            "CloudFront minimum_protocol_version unresolved"
            + _uncertain_suffix(result, reason)
        )
    out.append(
        _finding(
            meta,
            node.id,
            [
                _hop(
                    node,
                    why,
                    graph.line_for_attr(node, "viewer_certificate"),
                )
            ],
            possible=uncertain,
            reason=reason,
        )
    )


def _rule_hrd005(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    checked: set[str] = set()
    for node in graph.nodes:
        if node.kind != "resource":
            continue
        if node.type == "aws_lb_listener":
            if node.id in checked:
                continue
            variant_out: list[Finding] = []
            for _label, variant in graph.instance_nodes(node):
                _check_lb_listener(graph, variant, meta, variant_out)
            if variant_out:
                out.append(variant_out[0])
                checked.add(node.id)
        elif node.type in CLOUDFRONT_TYPES:
            _check_cloudfront(graph, node, meta, out)


def _rule_hrd006(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    _bucket_rule(
        graph,
        meta,
        out,
        "aws_s3_bucket_server_side_encryption_configuration",
        _sse_protection,
        "S3 bucket has no explicit SSE config (AWS default SSE-S3 applies to new objects since 2023-01)",
        _inline_sse,
    )


def _wafv2_header_names(graph: _Graph, node: NodeRecord) -> tuple[set[str], bool]:
    names: set[str] = set(); uncertain = False
    for field in _as_dicts(node.attrs.get("redacted_fields")):
        for header in _as_dicts(field.get("single_header")):
            raw = header.get("name")
            if raw is None: continue
            result = graph.resolve_value(node, raw)
            if result.unresolved or len(result.values) != 1: uncertain = True
            else: names.add(str(result.values[0]).strip().lower())
    return names, uncertain


def _waf_destination_text(graph: _Graph, variant: NodeRecord, dests: Any) -> str:
    if dests is None:
        return "an unknown destination (destination unresolved)"
    result = graph.resolve_value(variant, dests)
    flat: list[str] = []
    def add(v: Any) -> None:
        if isinstance(v, (list, tuple)):
            for item in v: add(item)
        elif isinstance(v, (str, int, float)) and not isinstance(v, bool) and str(v).strip(): flat.append(str(v))
    for v in result.values: add(v)
    if result.unresolved or not flat:
        return ", ".join(flat + ["an unresolved destination (destination unresolved)"])
    return ", ".join(flat)


def _rule_hrd009(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in graph.resources("aws_wafv2_web_acl_logging_configuration"):
        for _label, variant in graph.instance_nodes(node):
            names, uncertain = _wafv2_header_names(graph, variant)
            missing = [h for h in ("authorization", "cookie") if h not in names]
            if not missing: continue
            dests = variant.attrs.get("log_destination_configs")
            dest = _waf_destination_text(graph, variant, dests)
            why = f"WAF logging to {dest} does not redact header(s): missing {', '.join(missing)}"
            reason = "redacted_fields has a value that did not resolve (the redaction list is unknown)"
            if uncertain: why += _worst_case_suffix(reason); graph.note_unknown(variant, "redacted_fields unresolved")
            out.append(_finding(meta, node.id, [_hop(variant, why)], possible=uncertain, reason=reason if uncertain else ""))


def _root_node(graph: _Graph) -> NodeRecord | None:
    roots = [n for n in graph.nodes if n.module_path == ""] or graph.nodes
    for kind in ("resource", "data", "module", "variable", "output"):
        candidates = sorted(
            (n for n in roots if n.kind == kind),
            key=lambda n: (n.file, n.start_line, n.id),
        )
        if candidates:
            return candidates[0]
    return roots[0] if roots else None


def _rule_hrd007(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    if graph.resources("aws_cloudtrail"):
        return
    root = _root_node(graph)
    if root is None:
        return
    out.append(
        _finding(meta, root.id, [_hop(root, "no aws_cloudtrail in the root module")])
    )


def _kms_action_matches(statement: iam.Statement) -> bool:
    if statement.actions_unknown:
        return True
    if any(
        action == "*" or action.lower().startswith("kms:")
        for action in statement.actions
    ):
        return True
    if statement.not_actions or statement.not_actions_unknown:
        return not _not_actions_cover_all(statement.not_actions)
    return False


def _hrd008_matches(statement: iam.Statement) -> bool:
    if not _statement_may_allow(statement):
        return False
    if not _kms_action_matches(statement):
        return False
    confirmed, possible = _principal_public_state(statement)
    return confirmed or possible


def _rule_hrd008(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for key in graph.resources("aws_kms_key"):
        for statement in graph.statements(key.id):
            if not _hrd008_matches(statement):
                continue
            _, public_possible = _principal_public_state(statement)
            possible = bool(
                statement.possible or statement.effect_unknown or public_possible
            )
            out.append(
                _finding(
                    meta,
                    key.id,
                    [
                        Hop(
                            key.id,
                            statement.file,
                            statement.line,
                            _statement_why(
                                statement,
                                "KMS key policy grants kms action to "
                                + (
                                    _account_principal_text(statement)
                                    if _account_principal_only(statement) else "principal *"
                                )
                                + _condition_evidence(statement),
                            ),
                        )
                    ],
                    possible=possible,
                    reason=_first_reason(statement, "the principal is not resolved" if public_possible else "") if possible else "",
                    title=(
                        "KMS key policy grants a kms action to an account principal whose account id is unresolved"
                        if _account_principal_only(statement) else ""
                    ),
                )
            )


# --- risky aws CLI rules ------------------------------------------------


def _cli_calls(graph: _Graph) -> list[NodeRecord]:
    return [node for node in graph.nodes if node.kind == "cli_call"]


def _cli_args(node: NodeRecord) -> list[str]:
    raw = node.attrs.get("args", [])
    if not isinstance(raw, list):
        return []
    return [str(item) for item in raw]


def _cli_service_op(node: NodeRecord) -> tuple[str, str]:
    return str(node.attrs.get("service", "")), str(
        node.attrs.get("operation", "")
    )


def _open_cidrs(args: list[str]) -> list[str]:
    found: list[str] = []
    for arg in args:
        for match in CLI_OPEN_CIDR_RE.finditer(arg):
            value = match.group(0)
            if value not in found:
                found.append(value)
    return found


def _cli_ip_permission_cidrs(node: NodeRecord) -> list[str]:
    raw = node.attrs.get("ip_permissions")
    if not isinstance(raw, list):
        return []
    found: list[str] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        cidrs = entry.get("cidrs")
        if not isinstance(cidrs, list):
            continue
        for cidr in cidrs:
            for match in CLI_OPEN_CIDR_RE.finditer(str(cidr)):
                value = match.group(0)
                if value not in found:
                    found.append(value)
    return found


def _rule_cli001(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in _cli_calls(graph):
        service, operation = _cli_service_op(node)
        if (service, operation) != ("ec2", "authorize-security-group-ingress"):
            continue
        cidrs = _open_cidrs(_cli_args(node))
        for cidr in _cli_ip_permission_cidrs(node):
            if cidr not in cidrs:
                cidrs.append(cidr)
        if not cidrs:
            continue
        why = f"authorize-security-group-ingress allows {', '.join(cidrs)}"
        out.append(_finding(meta, node.id, [_hop(node, why)]))


def _cli_acl(args: list[str]) -> str | None:
    for index, arg in enumerate(args):
        if arg == "--acl" and index + 1 < len(args):
            return args[index + 1]
        if arg.startswith("--acl="):
            return arg.split("=", 1)[1]
    return None


def _cli002_reason(service: str, operation: str, args: list[str]) -> str:
    if service == "s3api" and operation in ("put-bucket-policy", "put-bucket-acl"):
        return f"{operation} exposes bucket access policy"
    if service == "s3" and operation in ("cp", "sync"):
        acl = _cli_acl(args)
        if acl in PUBLIC_ACLS:
            return f"s3 {operation} grants --acl {acl}"
    return ""


def _rule_cli002(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in _cli_calls(graph):
        service, operation = _cli_service_op(node)
        reason = _cli002_reason(service, operation, _cli_args(node))
        if not reason:
            continue
        out.append(_finding(meta, node.id, [_hop(node, reason)]))


def _cli003_reason(operation: str, args: list[str]) -> str:
    if operation in ("attach-role-policy", "attach-user-policy"):
        if any("AdministratorAccess" in arg for arg in args):
            return f"{operation} attaches AdministratorAccess"
        return ""
    if operation in ("put-role-policy", "put-user-policy"):
        return f"{operation} writes an inline policy out of band"
    return ""


def _rule_cli003(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in _cli_calls(graph):
        service, operation = _cli_service_op(node)
        if service != "iam":
            continue
        reason = _cli003_reason(operation, _cli_args(node))
        if not reason:
            continue
        out.append(_finding(meta, node.id, [_hop(node, reason)]))


def _rule_cli004(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in _cli_calls(graph):
        if _cli_service_op(node) != ("iam", "create-access-key"):
            continue
        out.append(
            _finding(
                meta,
                node.id,
                [_hop(node, "create-access-key creates long-lived credentials")],
            )
        )


def _rule_cli005(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    dangerous = {
        ("kms", "disable-key"),
        ("kms", "schedule-key-deletion"),
        ("s3api", "delete-public-access-block"),
    }
    for node in _cli_calls(graph):
        service, operation = _cli_service_op(node)
        if (service, operation) not in dangerous:
            continue
        out.append(
            _finding(
                meta,
                node.id,
                [_hop(node, f"{service} {operation} weakens protection")],
            )
        )


def _invoked_resources(graph: _Graph, node: NodeRecord) -> list[NodeRecord]:
    out: list[NodeRecord] = []
    for dst in graph.invokes.get(node.id, []):
        target = graph.by_id.get(dst)
        if target is None or target.kind != "resource":
            continue
        if all(existing.id != target.id for existing in out):
            out.append(target)
    return out


def _rule_cli006(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in _cli_calls(graph):
        service, operation = _cli_service_op(node)
        if not operation.startswith(CLI_MUTATING_PREFIXES):
            continue
        targets = _invoked_resources(graph, node)
        if not targets:
            continue
        path = [
            _hop(
                node,
                f"{service} {operation} mutates a Terraform-managed resource",
            )
        ]
        path.extend(
            _hop(target, f"managed by Terraform as {target.type}")
            for target in targets
        )
        out.append(_finding(meta, node.id, path))


def _rule_exp008(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    from infragraph_slicer import access

    for t in access.federated_trusts(graph):
        if t.kind == "saml" or t.sub_state == access.SUB_SCOPED:
            continue
        what = ("has no sub condition, so any identity the provider issues a token for can assume the role"
                if t.sub_state == access.SUB_MISSING else
                "has a sub condition that could not be resolved, so it is not shown to pin a subject"
                if t.sub_state == access.SUB_UNRESOLVED else
                f"has a wildcard sub condition ({safe_inline(', '.join(t.subs[:3]), 120)}), so any subject it matches can assume the role")
        role = graph.by_id[t.role]
        path = [
            Hop(role.id, t.file, t.line, f"trust policy of {safe_inline(role.id, 120)} for OIDC provider {safe_inline(t.provider, 120)} {what}"),
            _hop(role, f"role {safe_inline(role.name or role.id, 120)} is assumable through {safe_inline(t.provider, 120)} without a pinned subject"),
        ]
        reasons = [r for r in (
            f"the federated principal in the trust statement at {safe_inline(t.file, 120)}:{t.line} does not resolve" if t.possible else "",
            f"the sub condition in the trust statement at {safe_inline(t.file, 120)}:{t.line} does not resolve" if t.sub_state == access.SUB_UNRESOLVED else "",
        ) if r]
        out.append(_finding(meta, role.id, path, possible=bool(reasons), reason="; ".join(reasons)))


def _rule_acc001(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    from infragraph_slicer import access

    for res in access.escalation_results(graph):
        path = [Hop(h.node, h.file, h.line, h.why) for h in res.path]
        finding = _finding(meta, res.identity.id, path, possible=res.possible, reason=res.reason)
        finding.settle = list(res.settle)
        sim = access.identity_simulate_cmd(res.holder or res.identity, [*res.entry.requires, *res.entry.actions])
        if res.gaps or res.workloads or sim:
            finding.access = {"gaps": list(res.gaps), "workloads": list(res.workloads), "workloads_omitted": res.workloads_omitted}
            if sim:
                finding.access["simulate_cmd"] = [safe_inline(a, 300) for a in sim]
                if res.condition_keys:
                    finding.access["condition_keys"] = [safe_inline(k, 200) for k in res.condition_keys]
        out.append(finding)


def _rule_acc002(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    from infragraph_slicer import access

    for res in access.acc002_results(graph):
        path = [Hop(h.node, h.file, h.line, h.why) for h in res.path]
        finding = _finding(meta, res.workload.id, path, possible=res.possible, reason=res.reason)
        finding.settle = list(res.settle)
        finding.access = res.payload
        out.append(finding)


_RULES = {
    "EXP001": _rule_exp001,
    "EXP002": _rule_exp002,
    "EXP003": _rule_exp003,
    "EXP004": _rule_exp004,
    "EXP005": _rule_exp005,
    "EXP006": _rule_exp006,
    "EXP007": _rule_exp007,
    "EXP008": _rule_exp008,
    "HRD001": _rule_hrd001,
    "HRD002": _rule_hrd002,
    "HRD003": _rule_hrd003,
    "HRD004": _rule_hrd004,
    "HRD005": _rule_hrd005,
    "HRD006": _rule_hrd006,
    "HRD007": _rule_hrd007,
    "HRD008": _rule_hrd008,
    "HRD009": _rule_hrd009,
    "CLI001": _rule_cli001,
    "CLI002": _rule_cli002,
    "CLI003": _rule_cli003,
    "CLI004": _rule_cli004,
    "CLI005": _rule_cli005,
    "CLI006": _rule_cli006,
    "ACC001": _rule_acc001,
    "ACC002": _rule_acc002,
}


def _annotate_sources(graph: _Graph, findings: list[Finding]) -> list[Finding]:
    for finding in findings:
        annotated: list[Hop] = []
        for hop in finding.path:
            note = graph.source_note(hop.node)
            if note and "resolved from" not in hop.why:
                hop = Hop(hop.node, hop.file, hop.line, f"{hop.why} ({note})")
            annotated.append(hop)
        finding.path = annotated
    return findings


def _scope_site(graph: _Graph, finding: Finding) -> tuple[str, int]:
    """File and line that place a finding in an environment. A resource inside a module is deployed where the
    outermost module call sits (the stack or root that instantiates it), not where the shared module's files live."""
    if not finding.path:
        return "", 0
    hop = finding.path[0]
    node = graph.by_id.get(hop.node)
    seen: set[str] = set()
    while node is not None and node.module_path and node.module_path not in seen:
        seen.add(node.module_path)
        call = graph.by_id.get(node.module_path)
        if call is None:
            break
        node = call
    if node is not None and node.kind == "module" and not node.module_path and node.file:
        return node.file, node.start_line
    return hop.file, hop.line


def _module_src(graph: _Graph, finding: Finding) -> str:
    """source@ref of the module holding the finding's last hop (its statement), for grouping in compact views."""
    if not finding.path:
        return ""
    node = graph.by_id.get(finding.path[-1].node)
    call = graph.by_id.get(node.module_path) if node is not None and node.module_path else node
    if call is None or call.kind != "module":
        return ""
    meta = call.attrs.get("__stack__")
    if isinstance(meta, dict):
        src = str(meta.get("source_normalized") or meta.get("source") or "")
        ref = meta.get("ref")
    else:
        src = str(call.attrs.get("source") or "")
        ref = call.attrs.get("version")
    return safe_inline(f"{src}@{ref}" if src and ref else src, 200)


def _note_unknown_stacks(graph: _Graph) -> None:
    """A Terragrunt stack whose terraform.source is UNRESOLVED has no module graph: say so in the coverage."""
    for node in graph.nodes:
        meta = node.attrs.get("__stack__") if node.kind == "module" and not node.module_path else None
        if isinstance(meta, dict) and meta.get("source_kind") == "unresolved":
            graph.note_unknown(node, "terraform.source is UNRESOLVED; the stack's module is unknown, so none of its findings can be evaluated")


def _mark_uncertain_repeats(graph: _Graph, findings: list[Finding]) -> set[int]:
    """Mark findings touching uncertain/truncated repeats 'possible'; return ids of those built on truncated sets."""
    uncertain: dict[str, str] = {}
    truncated: set[str] = set()
    for node in graph.nodes:
        cut = graph.resolver.module_truncation(node.module_path) or graph.resolver.stack_possible(node)
        if cut and node.kind in ("resource", "data", "module"):
            truncated.add(node.id)  # substitute checkout / generate-able file: possible, and no mitigation proof
        if node.kind == "resource" and values.has_static_repeat(node):
            expansion = values.expand_instances(node, graph.resolver)
            if expansion.unresolved or expansion.possible:
                uncertain[node.id] = expansion.possible or "repeat expansion unresolved or truncated"
            if expansion.truncated: truncated.add(node.id)
    for node_id in truncated:
        uncertain.setdefault(node_id, "repeat expansion unresolved or truncated")
    unproven: set[int] = set()
    for finding in findings:
        hit = finding.anchor if finding.anchor in uncertain else next((h.node for h in finding.path if h.node in uncertain), "")
        if hit:
            finding.set_possible(uncertain[hit])
        if finding.anchor in truncated or any(h.node in truncated for h in finding.path):
            unproven.add(id(finding))
    return unproven


def _apply_verdicts(graph: _Graph, findings: list[Finding], unproven: set[int] | None = None) -> None:
    for finding in findings:
        if unproven and id(finding) in unproven:
            continue  # a proof over the listed instances cannot cover the omitted ones
        mitigation = verdict.mitigate(graph, finding)
        if mitigation is not None:
            evidence = graph.by_id.get(mitigation.node)
            if evidence is not None and graph.resolver.stack_possible(evidence):
                continue  # the proof rests on a file a generate block may rewrite: it proves nothing
            finding.status = "mitigated"
            finding.mitigation = mitigation


def _filter_min_severity(
    findings: list[Finding], min_severity: str | None
) -> list[Finding]:
    if min_severity is None:
        return findings
    threshold = SEVERITY_RANK[min_severity]
    return [f for f in findings if SEVERITY_RANK[f.severity] >= threshold]


def evaluate(
    conn: sqlite3.Connection,
    spec_path: str | Path | None = None,
    min_severity: str | None = None,
    owned_accounts: Iterable[str] | None = None,
    prod_accounts: Iterable[str] | None = None,
) -> ExposureResult:
    payload = _read_spec_payload(spec_path)
    spec = load_default_spec()
    if payload is not None:
        _merge_entries(spec, payload)
    accounts = _spec_owned_accounts(payload)
    if owned_accounts is not None:
        accounts |= {
            str(account).strip()
            for account in owned_accounts
            if str(account).strip()
        }
    progress.phase("exposure: load resources")
    graph = _Graph(conn, accounts)
    findings: list[Finding] = []
    active = [(rid, rule, spec.get(rid)) for rid, rule in _RULES.items()]
    active = [(rid, rule, meta) for rid, rule, meta in active if meta is not None and meta.enabled]
    progress.phase("exposure: rules", f"{len(active)} rules over {len(graph.nodes)} resources")
    for index, (rule_id, rule, meta) in enumerate(active, 1):
        progress.step("exposure: rules", index - 1, len(active), rule_id)
        rule(graph, meta, findings)
    progress.step("exposure: rules", len(active), len(active), f"{len(findings)} findings")
    progress.phase("exposure: verdicts")
    _note_unknown_stacks(graph)
    unproven = _mark_uncertain_repeats(graph, findings)
    if store.incomplete_codes(conn):  # files were left out: no finding is certain, no proof is complete
        for finding in findings:
            finding.set_possible("some files were left out of the scan")
            unproven.add(id(finding))
    _apply_verdicts(graph, findings, unproven)
    omitted: dict[str, int] = {}
    findings = _filter_min_severity(findings, min_severity)
    findings = _annotate_sources(graph, findings)
    _annotate_inferred_account(graph, findings)
    from infragraph_slicer import coverage

    _annotate_stack_account(graph, findings, coverage)
    for finding in findings:
        finding.module_src = _module_src(graph, finding)
        settle_mod.complete(finding)
    named = {str(a).strip() for a in prod_accounts or () if str(a).strip()}
    for finding in findings:
        site = _scope_site(graph, finding)
        target = (finding.access or {}).get("target_account")
        finding.scope, finding.scope_evidence = infer_scope(
            site[0], site[1], target if isinstance(target, str) else None, named,
            account_required=finding.access is not None and "target_account" in finding.access)
    findings.sort(
        key=lambda f: (
            f.anchor,
            f.rule_id,
            f.path[0].file if f.path else "",
            f.path[0].line if f.path else 0,
        )
    )
    return ExposureResult(
        findings=findings,
        unknown_values=graph.unknowns,
        policy_diagnostics=graph.policy_diagnostics,
        omitted=omitted,
        question_accounts=_question_accounts(graph, findings),
        accounts=coverage.stack_account_rows(graph),
    )


def _question_accounts(graph: _Graph, findings: list[Finding]) -> dict[str, str]:
    """The stack account of each finding anchor when the stack decides it (never a path-convention inference)."""
    from . import coverage

    out: dict[str, str] = {}
    for finding in findings:
        if finding.anchor in out:
            continue
        node = graph.by_id.get(finding.anchor)
        if node is None:
            continue
        found = coverage.stack_account_of(graph, node.module_path)
        if found is None:
            continue
        fact = found[1]
        value = fact.get("value")
        if isinstance(value, str) and value and not fact.get("inferred"):
            out[finding.anchor] = value
    return out


_ACCOUNT_REASON = re.compile(r"account|get_aws_account_id|caller_identity", re.I)


def _annotate_stack_account(graph: _Graph, findings: list[Finding], coverage_mod: Any) -> None:
    for finding in findings:
        node = graph.by_id.get(finding.anchor)
        module_path = (node.module_path or node.id) if node is not None else finding.anchor
        found = coverage_mod.stack_account_of(graph, module_path)
        if found is None:
            continue
        sid, fact = found
        value = fact.get("value")
        if isinstance(value, str) and value:
            finding.account = value
            finding.account_evidence = coverage_mod.account_evidence(graph, sid, fact)


def _annotate_inferred_account(graph: _Graph, findings: list[Finding]) -> None:
    """A possible finding about an account that is unresolved, in a stack whose account is known only from its path,
    names that path: the convention is shown, but it never decides the account."""
    for finding in findings:
        if finding.confidence != "possible" or "account inferred from path" in finding.possible_reason:
            continue
        if not _ACCOUNT_REASON.search(finding.possible_reason):
            continue
        bound = graph._stack_account(finding.anchor)  # pyright: ignore[reportPrivateUsage]
        if bound is not None and bound[1]:
            finding.possible_reason += f"; account inferred from path {bound[2]} (a path convention never decides the account)"


def _finding_group_key(finding: Finding) -> tuple[Any, ...]:
    prefix = tuple(
        (hop.node, hop.file, hop.line, hop.why) for hop in finding.path[:-1]
    )
    return (
        finding.rule_id,
        finding.severity,
        finding.confidence,
        finding.possible_reason,
        finding.title,
        finding.remediation,
        prefix,
    )


def _account_note(finding: Finding) -> str:
    if not finding.account:
        return ""
    evidence = f" ({safe_inline(finding.account_evidence)})" if finding.account_evidence else ""
    return f"[account: {safe_inline(finding.account)}{evidence}]"


def _render_member_line(finding: Finding) -> str:
    note = _account_note(finding)
    suffix = f" {note}" if note else ""
    if not finding.path:
        return f"- `{safe_inline(finding.anchor)}` (anchor: no path){suffix}"
    sink = finding.path[-1]
    anchor = (
        f" (anchor: `{safe_inline(finding.anchor)}`)"
        if finding.anchor != sink.node
        else ""
    )
    return (
        f"- `{safe_inline(sink.node)}` "
        f"{safe_inline(sink.file)}:{sink.line} — "
        f"{safe_inline(sink.why)}{anchor}{suffix}"
    )


def _render_legends(findings: list[Finding]) -> list[str]:
    seen: set[tuple[str, str, str, str]] = set()
    lines: list[str] = []
    for finding in findings:
        key = (
            finding.rule_id,
            finding.severity,
            finding.title,
            finding.remediation,
        )
        if key in seen:
            continue
        seen.add(key)
        lines.append(
            f"- {safe_inline(finding.rule_id)} "
            f"[{safe_inline(finding.severity)}] "
            f"{safe_inline(finding.title)} — "
            f"{safe_inline(finding.remediation)}"
        )
    return lines


def _hop_key(hop: Hop) -> tuple[str, str, int, str]:
    return (hop.node, hop.file, hop.line, hop.why)


def _member_key(finding: Finding) -> tuple[Any, ...]:
    sink = _hop_key(finding.path[-1]) if finding.path else None
    return (len(finding.path), sink, finding.anchor)


def _merge_groups(
    groups: dict[tuple[Any, ...], list[Finding]],
) -> list[tuple[list[Hop], list[Finding]]]:
    merged: dict[tuple[Any, ...], tuple[list[Hop], list[Finding]]] = {}
    for members in groups.values():
        first = members[0]
        if len(first.path) < 2:
            key: tuple[Any, ...] = (
                False,
                *_finding_group_key(first),
            )
            merged.setdefault(key, ([], members))
            continue
        shared = tuple(_hop_key(hop) for hop in first.path[1:-1])
        key = (
            True,
            first.rule_id,
            first.severity,
            first.confidence,
            first.possible_reason,
            first.title,
            first.remediation,
            shared,
            tuple(_member_key(finding) for finding in members),
        )
        entry = merged.get(key)
        if entry is None:
            merged[key] = ([first.path[0]], members)
        elif first.path[0] not in entry[0]:
            entry[0].append(first.path[0])
    return list(merged.values())


def _render_group(causes: list[Hop], members: list[Finding]) -> list[str]:
    first = members[0]
    merged = len(causes) > 1
    confidence = (
        f" (possible: {safe_inline(first.possible_reason)})"
        if first.confidence == "possible"
        else ""
    )
    causes_note = f" ({len(causes)} causes)" if merged else ""
    lines = [
        f"### {safe_inline(first.rule_id)} "
        f"[{safe_inline(first.severity)}] "
        f"x{len(members)}{causes_note}{confidence}",
        "",
    ]
    if merged:
        lines.append("- via any of:")
        for hop in causes:
            lines.append(
                f"  - `{safe_inline(hop.node)}` "
                f"{safe_inline(hop.file)}:{hop.line} — {safe_inline(hop.why)}"
            )
        shared = first.path[1:-1]
    else:
        shared = first.path[:-1]
    for hop in shared:
        lines.append(
            f"- via: `{safe_inline(hop.node)}` "
            f"{safe_inline(hop.file)}:{hop.line} — {safe_inline(hop.why)}"
        )
    lines.extend(_render_member_line(finding) for finding in members)
    if first.confidence == "possible":
        lines.append(f"- {settle_mod.group_line(members)}")
    lines.append("")
    return lines


def render_markdown(result: ExposureResult) -> str:
    lines = ["# Exposure", ""]
    active = result.active_findings()
    mitigated = result.mitigated_findings()
    if not active:
        lines.extend(["No findings.", ""])
    if mitigated:
        lines.extend(
            [
                f"{len(mitigated)} mitigated finding(s) hidden; see --format json",
                "",
            ]
        )
    groups: dict[tuple[Any, ...], list[Finding]] = {}
    for finding in active:
        groups.setdefault(_finding_group_key(finding), []).append(finding)
    if groups:
        lines.extend(["## Rules", ""])
        lines.extend(_render_legends(active))
        lines.append("")
        for causes, members in _merge_groups(groups):
            lines.extend(_render_group(causes, members))
    if result.unknown_values:
        lines.extend(["## Coverage", ""])
        for unknown in result.unknown_values:
            lines.append(
                f"- unknown: `{safe_inline(unknown['node'])}` "
                f"{safe_inline(unknown['file'])}:{unknown['line']} — "
                f"{safe_inline(unknown['why'])}"
            )
        lines.append("")
    if result.policy_diagnostics:
        lines.extend(["## Policy diagnostics", ""])
        for diag in result.policy_diagnostics:
            lines.append(
                f"- {safe_inline(diag.code)} {safe_inline(diag.file)}:"
                f"{diag.line} — {safe_inline(diag.message)}"
            )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_json(result: ExposureResult) -> str:
    return safe_json_dumps(result.to_dict(), indent=2, sort_keys=True) + "\n"


def _sarif_level(severity: str) -> str:
    if severity == "high":
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def _sarif_location(hop: Hop) -> dict[str, Any]:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": hop.file},
            "region": {"startLine": max(1, hop.line)},
        },
        "message": {"text": hop.why},
    }


def _sarif_rule(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.rule_id,
        "name": finding.rule_id,
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.title},
        "help": {"text": finding.remediation},
        "defaultConfiguration": {"level": _sarif_level(finding.severity)},
    }


def _sarif_result(finding: Finding) -> dict[str, Any] | None:
    if not finding.path:
        return None
    first = finding.path[0]
    related = [
        {
            "id": index + 1,
            "physicalLocation": {
                "artifactLocation": {"uri": hop.file},
                "region": {"startLine": max(1, hop.line)},
            },
            "message": {"text": f"{hop.node}: {hop.why}"},
        }
        for index, hop in enumerate(finding.path[1:])
    ]
    payload: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "level": _sarif_level(finding.severity),
        "message": {"text": finding.title},
        "locations": [_sarif_location(first)],
        "relatedLocations": related,
        "properties": {
            "anchor": finding.anchor,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "status": finding.status,
        },
    }
    if finding.status == "mitigated":
        justification = (
            finding.mitigation.why
            if finding.mitigation is not None
            else finding.title
        )
        payload["suppressions"] = [
            {"kind": "inSource", "justification": justification}
        ]
    return payload


def render_sarif(result: ExposureResult) -> str:
    rules: dict[str, dict[str, Any]] = {}
    for finding in result.findings:
        rules.setdefault(finding.rule_id, _sarif_rule(finding))
    results = [
        item
        for finding in result.findings
        if (item := _sarif_result(finding)) is not None
    ]
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "infragraph-slicer",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    if result.omitted:
        payload["runs"][0]["properties"] = {
            "omitted": dict(result.omitted), "omitted_possible": result.omitted_possible,
            "omitted_cmd": result.omitted_cmd,
        }
    return safe_json_dumps(payload, indent=2, sort_keys=True) + "\n"


def render_exposure(
    result: ExposureResult, fmt: str = "markdown", expand: str | None = None, scope: str | None = None,
) -> str:
    if fmt == "markdown":
        from infragraph_slicer.exposure_view import render_compact

        return render_compact(result, expand, scope)
    if fmt == "jsonl":
        from infragraph_slicer.exposure_view import render_jsonl

        return render_jsonl(result)
    if fmt == "questions":
        from infragraph_slicer.exposure_view import render_questions

        return render_questions(result, scope)
    if fmt == "json":
        return render_json(result)
    if fmt == "sarif":
        return render_sarif(result)
    raise ValueError(f"unsupported exposure format: {fmt}")


def has_finding_at_or_above(result: ExposureResult, fail_on: str) -> bool:
    if fail_on == "none" or fail_on not in SEVERITY_RANK:
        return False
    threshold = SEVERITY_RANK[fail_on]
    return any(
        SEVERITY_RANK[finding.severity] >= threshold
        for finding in result.active_findings()
    )
