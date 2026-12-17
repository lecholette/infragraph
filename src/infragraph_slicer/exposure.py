"""Exposure and hardening checks over the indexed infrastructure graph."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from importlib import resources
from pathlib import Path
from typing import Any, Mapping

from infragraph_slicer import iam, netcheck, plan_ingest, store, values
from infragraph_slicer.iam import restricting_conditions
from infragraph_slicer.netcheck import IngressRule
from infragraph_slicer.refs import extract_refs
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
ACCOUNT_SEGMENT_RE = re.compile(r"^arn:[^:]+:[^:]+:[^:]*:(\d{12}):")
ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
INT_RE = re.compile(r"^-?\d+$")
IN_STACK_SCOPE_MARK = "__infragraph_in_stack_scope__"
IN_STACK_ARN_PREFIX = "__infragraph_in_stack_arn__"
ARN_ACCOUNT_FIELD_RE = re.compile(r"^arn:[^:]+:[^:]+:[^:]*:([^:]*):")
VAR_REF_RE = re.compile(r"^var\.([A-Za-z_][A-Za-z0-9_-]*)(?:\.(?:id|bucket|arn))?$")
ALL_TRUST_PRINCIPALS = [("*", "*")]
SOURCE_SCOPE_ATTRS = {"aws:sourcearn": "source_arn", "aws:sourceaccount": "source_account"}
MODULE_PREFIX = r"(?:module\.[A-Za-z_][A-Za-z0-9_-]*\.)*"
RESOURCE_ARN_REF_RE = re.compile(
    rf"^{MODULE_PREFIX}aws_[A-Za-z0-9_]+\.[A-Za-z_][A-Za-z0-9_-]*"
    r"(?:\[\d+\]|\[\"[^\"]*\"\])?\.arn$"
)
CALLER_IDENTITY_REF_RE = re.compile(
    rf"^{MODULE_PREFIX}data\.aws_caller_identity\.[A-Za-z_][A-Za-z0-9_-]*\.account_id$"
)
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "anchor": self.anchor,
            "path": [hop.to_dict() for hop in self.path],
            "remediation": self.remediation,
            "contributing_rules": list(self.contributing_rules),
            "confidence": self.confidence,
        }


@dataclass
class ExposureResult:
    findings: list[Finding] = field(default_factory=list)
    unknown_values: list[dict[str, Any]] = field(default_factory=list)
    policy_diagnostics: list[DiagnosticRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        coverage: dict[str, Any] = {}
        if self.unknown_values:
            coverage["unknown_values"] = self.unknown_values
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
        return {
            "findings": [finding.to_dict() for finding in self.findings],
            "coverage": coverage,
        }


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


class _Graph:
    def __init__(
        self, conn: sqlite3.Connection, accounts: Iterable[str] | None = None
    ) -> None:
        self.nodes: list[NodeRecord] = [
            _to_record(_Node.from_row(row)) for row in store.load_nodes(conn)
        ]
        self.by_id: dict[str, NodeRecord] = {node.id: node for node in self.nodes}
        self.unknowns: list[dict[str, Any]] = []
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
        self._apply_plan_data(conn)
        self.resolver = values.ValueResolver(self.by_id, _load_root_tfvars(conn))
        self._prune_zero_instances()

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
        self, iter_name: str, result: values.Resolution
    ) -> tuple[list[dict[str, Any]], str]:
        if result.unresolved:
            env = {
                iter_name: values.unknown_iter_env("for_each", result.reason)["each"]
            }
            return [env], "value unresolved"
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
        iter_envs, possible = self._dynamic_envs(iter_name, result)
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
        if entry not in self.unknowns:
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

    def _arn_ref(self, node: NodeRecord, raw: Any) -> str:
        inner = _single_reference_text(raw)
        if not inner or not re.search(r"(?:\.arn|_arn)(?:\[[^\]]*\])?$", inner): return ""
        targets = self.resolved_refs(node, raw)
        return IN_STACK_ARN_PREFIX + targets[0].id if len(targets) == 1 else ""

    def _same_account_arn(self, value: Any) -> bool:
        text = str(value).strip()
        if text.startswith((IN_STACK_ARN_PREFIX, IN_STACK_SCOPE_MARK)): return True
        if "AccountArn(" in text and "data.aws_caller_identity." in text: return True
        if isinstance(value, (values.AccountArn, values.AccountIdHole)):
            return value.source.startswith("data.aws_caller_identity.")
        if ACCOUNT_ID_RE.match(text): return text in self.accounts
        match = ARN_ACCOUNT_FIELD_RE.match(text)
        return bool(match and match.group(1) in self.accounts and "*" not in match.group(1) and "?" not in match.group(1))

    def _deny_principal_state(self, statement: iam.Statement, requester: list[tuple[str, str]] | None) -> str:
        if requester is None: return "yes"
        if statement.not_principals or statement.not_principal_arns or statement.not_principals_unknown:
            return self._not_principal_state(statement, requester)
        if statement.principals_unknown or statement.account_arns: return "maybe"
        if not statement.principals or not requester: return "no"
        return "yes" if _requester_matches(statement.principals, requester) else "no"

    def _not_principal_state(self, statement: iam.Statement, requester: list[tuple[str, str]]) -> str:
        if statement.not_principals_unknown: return "maybe"
        if not (statement.not_principals or statement.not_principal_arns): return "no"
        if any(pt not in ("AWS", "*") or not self._same_account_arn(pid) for pt, pid in statement.not_principals): return "no"
        if not all(self._same_account_arn(arn) for arn in statement.not_principal_arns): return "no"
        if _principal_allows_public(requester): return "yes"
        return "yes" if not any(p in set(statement.not_principals) for p in requester) else "no"

    def deny_covers(self, statement: iam.Statement, principal: list[tuple[str, str]] | None, actions: list[str], resource: str | None) -> tuple[bool, bool]:
        if statement.effect_unknown: return False, True
        if statement.effect != "Deny": return False, False
        states = [self._deny_principal_state(statement, principal), _deny_action_state(statement, actions), _deny_resource_state(statement, resource), _deny_condition_state(statement, resource is None)]
        if "no" in states: return False, False
        if all(state == "yes" for state in states) and not statement.possible: return True, False
        return False, True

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
        resolved = {
            name: self._resolve_text_field(source, raws, label, statement.line, env)
            for name, (label, raws) in fields.items()
        }
        principals, arns, p_unk, p_pos, p_why = self._resolve_principals(
            source, statement.principals, statement.line, env
        )
        not_principals, not_arns, np_unk, np_pos, np_why = self._resolve_principals(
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
            "effect_unknown": e_unk,
            "conditions_unknown": c_unk,
            "unresolved_reason": next((r for r in reasons if r), ""),
            "possible": any(flags),
        }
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
    ) -> tuple[list[str], bool, bool, str]:
        out: list[str] = []
        unknown = False
        possible = False
        reason = ""
        for raw in raw_items:
            if self._lambda_scoped_resource(source, raw, field_name):
                out.append(IN_STACK_SCOPE_MARK)
                continue
            result = self.resolve_value(source, raw, env)
            if result.unresolved:
                unknown = True
                reason = reason or result.reason
                continue
            possible = possible or len(result.values) > 1
            for item in result.values:
                if not self._append_text_values(out, item):
                    unknown = True
                    reason = reason or "malformed policy value"
        if unknown:
            self.note_unknown(
                source,
                f"policy {field_name} value unresolved ({reason}); "
                "possible exposure",
                line,
            )
        return out, unknown, possible, reason

    def _lambda_scoped_resource(
        self, source: NodeRecord, raw: Any, field_name: str
    ) -> bool:
        return (
            field_name == "resource" and source.type == "aws_lambda_permission"
            and self.in_stack_scope_ref(source, raw, "source_arn")
        )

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
    ) -> tuple[list[tuple[str, str]], list[Any], bool, bool, str]:
        principals: list[tuple[str, str]] = []
        account_arns: list[Any] = []
        unknown = possible = False
        reason = ""
        for ptype, pid in pairs:
            out, arns, unk, pos, why = self._principal_pair(
                source, ptype, pid, env
            )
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
        return principals, account_arns, unknown, possible, reason

    def _principal_pair(
        self, source: NodeRecord, ptype: str, pid: str,
        env: dict[str, Any] | None = None,
    ) -> tuple[list[tuple[str, str]], list[Any], bool, bool, str]:
        marker = self._arn_ref(source, pid)
        if marker:
            return [("AWS", marker)], [], False, False, ""
        type_result = self.resolve_value(source, ptype, env)
        id_result = self.resolve_value(source, pid, env)
        if type_result.unresolved or id_result.unresolved:
            return [], [], True, False, id_result.reason or type_result.reason
        possible = len(type_result.values) > 1 or len(id_result.values) > 1
        out, arns, unknown = self._principal_values(type_result, id_result)
        return out, arns, unknown, possible, (
            "unknown principal" if unknown else ""
        )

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
            reason = result.reason
        self.note_unknown(
            source,
            f"policy effect value unresolved ({reason}); possible exposure",
            statement.line,
        )
        return statement.effect, True, not result.unresolved, reason

    def in_stack_scope_ref(self, node: NodeRecord, raw: Any, attr: str) -> bool:
        expr = _single_reference_text(raw)
        if attr == "source_account":
            return CALLER_IDENTITY_REF_RE.match(expr) is not None
        if attr != "source_arn" or not RESOURCE_ARN_REF_RE.match(expr):
            return False
        address = expr[: -len(".arn")].split("[", 1)[0]
        target = self.by_id.get(values.join_id(node.module_path, address))
        return bool(target and target.kind == "resource" and target.type.startswith("aws_"))

    def _mark_source_scopes(
        self, source: NodeRecord, node: Any, variable: str = ""
    ) -> Any:
        if isinstance(node, dict):
            return {
                key: self._mark_source_scopes(
                    source,
                    item,
                    str(key).lower() if str(key).lower() in SOURCE_SCOPE_ATTRS else variable,
                )
                for key, item in node.items()
            }
        if isinstance(node, list):
            return [self._mark_source_scopes(source, item, variable) for item in node]
        attr = SOURCE_SCOPE_ATTRS.get(variable)
        if attr is not None and self.in_stack_scope_ref(source, node, attr):
            return IN_STACK_SCOPE_MARK
        return node

    def _resolve_conditions(
        self, source: NodeRecord, conditions: dict[str, Any], line: int,
        env: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], bool, bool, str]:
        tree, unknown, possible, reason = self._resolve_condition_tree(
            source, self._mark_source_scopes(source, conditions), env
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
        marker = self._arn_ref(source, node)
        if marker:
            return marker, False, False, ""
        result = self.resolve_value(source, node, env)
        if result.unresolved:
            return None, True, False, result.reason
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

    def attached_policy_principals(
        self, source: NodeRecord
    ) -> list[NodeRecord]:
        if source.type != "aws_iam_policy":
            return []
        principals: list[NodeRecord] = []
        for attachment in self.nodes:
            if attachment.kind != "resource":
                continue
            if not self._attachment_specs(attachment):
                continue
            if not self._attachment_targets_policy(attachment, source):
                continue
            principals.extend(
                self._principal_specs(
                    attachment, self._attachment_specs(attachment)
                )
            )
        return _unique_nodes(principals)

    def _attachment_targets_policy(
        self, attachment: NodeRecord, policy: NodeRecord
    ) -> bool:
        policies = self.resolved_targets(attachment, ("policy_arn",))
        if policy.id in {p.id for p in policies}:
            return True
        return self._literal_identifies(
            attachment, ("policy_arn",), policy
        )

    def _literal_identifies(
        self,
        node: NodeRecord,
        attrs: tuple[str, ...],
        target: NodeRecord,
    ) -> bool:
        candidates = _literal_strings(
            [
                self.resolve_value(node, node.attrs[attr])
                for attr in attrs
                if attr in node.attrs
            ]
        )
        if not candidates:
            return False
        known = {target.id, target.name}
        for attr in ("name", "name_prefix", "arn", "id"):
            value = target.attrs.get(attr)
            if isinstance(value, str) and "${" not in value:
                known.add(value)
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

    def _policy_nodes_for_principal(self, principal: NodeRecord) -> list[NodeRecord]:
        out: list[NodeRecord] = []
        for node in self.nodes:
            if node.kind != "resource": continue
            if node.type in (ROLE_POLICY_TYPES | ROLE_ATTACHMENT_TYPES | USER_GROUP_POLICY_TYPES | USER_GROUP_ATTACHMENT_TYPES):
                if principal.id not in {o.id for o in self.direct_principals(node)}: continue
                if node.type in (ROLE_ATTACHMENT_TYPES | USER_GROUP_ATTACHMENT_TYPES): out.extend(self.resolved_targets(node, ("policy_arn",)))
                else: out.append(node)
            elif node.type == "aws_iam_policy" and principal.id in {p.id for p in self.attached_policy_principals(node)}: out.append(node)
        return _unique_nodes(out)

    def policy_statements(self, node: NodeRecord) -> list[iam.Statement]:
        return [s for _label, statements in self.instance_statement_sets(node) for s in statements]

    def boundary_policy(self, principal: NodeRecord) -> NodeRecord | None:
        if principal.type not in ("aws_iam_role", "aws_iam_user") or "permissions_boundary" not in principal.attrs: return None
        policies = [t for t in self.resolved_targets(principal, ("permissions_boundary",)) if t.type == "aws_iam_policy"]
        return policies[0] if len(policies) == 1 else None

    def boundary_statements(self, principal: NodeRecord) -> list[iam.Statement] | None:
        policy = self.boundary_policy(principal)
        return self.policy_statements(policy) if policy is not None else None

    def effective_state(self, principal: NodeRecord, owner: NodeRecord, actions: list[str], resource: str) -> str:
        nodes = _unique_nodes(self._policy_nodes_for_principal(principal) + self._policy_nodes_for_principal(owner))
        denies = [s for node in nodes for s in self.policy_statements(node) if s.effect == "Deny" or s.effect_unknown]
        return _deny_statements_state(self, denies, actions, resource)

    def principal_states(self, principal: NodeRecord, actions: list[str], resource: str) -> list[str]:
        return [self.effective_state(principal, owner, actions, resource) for owner in self.owner_principals(principal)]

    def line_for_attr(self, node: NodeRecord, attr: str) -> int:
        path = Path(node.file)
        if self.root and not path.is_absolute():
            path = Path(self.root) / path
        try:
            with open(path, encoding="utf-8") as handle:
                lines = handle.read().splitlines()
        except OSError:
            return node.start_line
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
) -> Finding:
    return Finding(
        rule_id=meta.id,
        severity=severity if severity is not None else meta.severity,
        title=meta.title,
        anchor=anchor,
        path=path,
        remediation=meta.remediation,
        contributing_rules=list(contributing_rules or []),
        confidence="possible" if possible else "confirmed",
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


def _worst_case_suffix(reason: str) -> str:
    if not reason:
        return ""
    return " (possible: value unresolved)"


def _statement_why(statement: iam.Statement, base: str) -> str:
    if statement.unresolved_reason:
        return base + _worst_case_suffix(statement.unresolved_reason)
    if statement.possible:
        return base + _worst_case_suffix("possible")
    return base


def _ingress_summary(rule: IngressRule) -> str:
    if rule.cidrs:
        return ", ".join(rule.cidrs)
    return "possible internet ingress (CIDR unresolved)"


def _exp001_why(rule: IngressRule) -> str:
    why = f"security group ingress allows {_ingress_summary(rule)}"
    if not rule.instance:
        return why + _worst_case_suffix(
            rule.possible_reason or rule.unresolved_reason
        )
    source = f", resolved from {rule.value_source}" if rule.value_source else ""
    return (
        f"{why} (instance [{rule.instance}]{source})"
        + _worst_case_suffix(rule.possible_reason or rule.unresolved_reason)
    )


def _any_state(states: Iterable[str]) -> str:
    items = list(states); return "true" if "true" in items else "unknown" if "unknown" in items else "false"

def _all_state(states: Iterable[str]) -> str:
    items = list(states); return "unknown" if "unknown" in items else "false" if "false" in items else "true"

def _bool_state(graph: _Graph, node: NodeRecord, raw: Any, default: bool) -> str:
    if raw is None: return "true" if default else "false"
    result = graph.resolve_value(node, raw)
    if result.unresolved: return "unknown"
    truths = {_choice_true(value) for value in result.values}
    return "true" if truths == {True} else "false" if truths == {False} else "unknown"

def _resolved_typed(graph: _Graph, node: NodeRecord, raw: Any, node_type: str) -> list[NodeRecord]:
    return [] if raw is None else [t for t in graph.resolved_refs(node, raw) if t.type == node_type]

def _refs_to(graph: _Graph, node: NodeRecord, attr: str, target: NodeRecord) -> bool:
    return node.attrs.get(attr) is not None and any(t.id == target.id for t in graph.resolved_refs(node, node.attrs[attr]))
def _any_unresolved(graph: _Graph, nodes: list[NodeRecord], attr: str) -> bool:
    return any(n.attrs.get(attr) is not None and not graph.resolved_refs(n, n.attrs[attr]) for n in nodes)

def _sink_subnets(graph: _Graph, sink: NodeRecord) -> tuple[list[NodeRecord], bool]:
    raws: list[Any] = [sink.attrs["subnet_id"]] if sink.attrs.get("subnet_id") is not None else []
    for name in ("network_interface", "network_interfaces"):
        raws += [b["subnet_id"] for b in _as_dicts(sink.attrs.get(name)) if b.get("subnet_id") is not None]
    subnets: list[NodeRecord] = []; unknown = not raws
    for raw in raws:
        targets = _resolved_typed(graph, sink, raw, "aws_subnet")
        if not targets: unknown = True
        _append_unique(subnets, targets)
    return subnets, unknown

def _eni_ids_from_sink(graph: _Graph, sink: NodeRecord) -> tuple[set[str], bool]:
    ids, unknown = set(), False
    for block in _as_dicts(sink.attrs.get("network_interface")):
        raw = block.get("network_interface_id")
        targets = [t for t in graph.resolved_refs(sink, raw) if t.type == "aws_network_interface"] if raw is not None else []
        unknown = unknown or (raw is not None and not targets)
        ids.update(t.id for t in targets)
    return ids, unknown
def _eni_ids_from_attachments(graph: _Graph, sink: NodeRecord) -> tuple[set[str], bool]:
    ids, unknown = set(), False
    for attach in graph.resources("aws_network_interface_attachment"):
        raw_instance = attach.attrs.get("instance_id")
        targets = graph.resolved_refs(attach, raw_instance) if raw_instance is not None else []
        if raw_instance is not None and not targets: unknown = True
        if not any(t.id == sink.id for t in targets): continue
        raw_eni = attach.attrs.get("network_interface_id")
        enis = [t for t in graph.resolved_refs(attach, raw_eni) if t.type == "aws_network_interface"] if raw_eni is not None else []
        unknown = unknown or not enis
        ids.update(t.id for t in enis)
    return ids, unknown
def _eip_matches_sink(graph: _Graph, node: NodeRecord, sink: NodeRecord, eni_ids: set[str]) -> tuple[bool, bool]:
    attrs = ("instance", "network_interface") if node.type == "aws_eip" else ("instance_id", "network_interface_id")
    matched = uncertain = False
    for attr in attrs:
        raw = node.attrs.get(attr)
        if raw is None: continue
        targets = graph.resolved_refs(node, raw)
        if not targets: uncertain = True; continue
        if any(t.id == sink.id or (t.type == "aws_network_interface" and t.id in eni_ids) for t in targets): matched = True
        elif any(t.type == "aws_network_interface" for t in targets): uncertain = True
    return matched, uncertain
def _eip_public_state(graph: _Graph, sink: NodeRecord) -> str:
    sink_ids, sink_unknown = _eni_ids_from_sink(graph, sink)
    attach_ids, attach_unknown = _eni_ids_from_attachments(graph, sink)
    eni_ids, unknown = sink_ids | attach_ids, sink_unknown or attach_unknown
    for node in graph.nodes:
        if node.kind != "resource" or node.type not in ("aws_eip", "aws_eip_association"): continue
        matched, uncertain = _eip_matches_sink(graph, node, sink, eni_ids)
        if matched: return "true"
        unknown = unknown or uncertain
    return "unknown" if unknown else "false"
def _ipv6_present(attr: str, value: Any) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0) if attr == "ipv6_address_count" else bool(value.strip()) if isinstance(value, str) else isinstance(value, list) and any(value)

def _instance_ipv6_states(graph: _Graph, sink: NodeRecord) -> list[str]:
    states: list[str] = []
    for attr in ("ipv6_address_count", "ipv6_addresses"):
        raw = sink.attrs.get(attr)
        if raw is None: continue
        result = graph.resolve_value(sink, raw)
        states.append("unknown" if result.unresolved or len(result.values) != 1 else "true" if _ipv6_present(attr, result.values[0]) else "false")
    return states
def _subnet_ipv6_states(graph: _Graph, subnet: NodeRecord) -> list[str]:
    return [_bool_state(graph, subnet, subnet.attrs[a], False) for a in ("assign_ipv6_address_on_creation", "ipv6_native") if subnet.attrs.get(a) is not None]
def _ipv6_state(graph: _Graph, sink: NodeRecord, subnets: list[NodeRecord], unknown: bool) -> str:
    states = _instance_ipv6_states(graph, sink)
    for subnet in subnets: states.extend(_subnet_ipv6_states(graph, subnet))
    if unknown or not subnets: states.append("unknown")
    return _any_state(states) if states else "false"
def _route_tables(graph: _Graph, assoc: NodeRecord) -> list[NodeRecord]:
    raw = assoc.attrs.get("route_table_id")
    return [] if raw is None else [t for t in graph.resolved_refs(assoc, raw) if t.type in ("aws_route_table", "aws_default_route_table")]

def _explicit_route_tables(graph: _Graph, subnet: NodeRecord) -> tuple[list[NodeRecord], bool]:
    tables: list[NodeRecord] = []; unknown = False
    for assoc in graph.resources("aws_route_table_association"):
        raw = assoc.attrs.get("subnet_id")
        if raw is None: continue
        targets = graph.resolved_refs(assoc, raw)
        if not targets: unknown = True; continue
        if not any(t.id == subnet.id for t in targets): continue
        rts = _route_tables(graph, assoc)
        if not rts: unknown = True
        tables.extend(rts)
    return tables, unknown

def _default_route_tables(graph: _Graph, subnet: NodeRecord) -> tuple[list[NodeRecord], bool]:
    vpcs = _resolved_typed(graph, subnet, subnet.attrs.get("vpc_id"), "aws_vpc")
    if not vpcs: return [], True
    tables: list[NodeRecord] = []; unknown = False
    for vpc in vpcs:
        mains = [a for a in graph.resources("aws_main_route_table_association") if _refs_to(graph, a, "vpc_id", vpc)]
        if mains:
            for assoc in mains:
                rts = _route_tables(graph, assoc)
                if not rts: unknown = True
                tables.extend(rts)
            continue
        defaults = [t for t in graph.resources("aws_default_route_table") if _refs_to(graph, t, "vpc_id", vpc)]
        if defaults: tables.extend(defaults); continue
        direct = _resolved_typed(graph, vpc, vpc.attrs.get("default_route_table_id"), "aws_route_table")
        if not direct: unknown = True
        tables.extend(direct)
    return tables, unknown

def _effective_route_tables(graph: _Graph, subnet: NodeRecord) -> tuple[list[NodeRecord], bool]:
    tables, unknown = _explicit_route_tables(graph, subnet)
    assoc_unknown = _any_unresolved(graph, graph.resources("aws_route_table_association"), "subnet_id")
    if tables or unknown: return _unique_nodes(tables), unknown or assoc_unknown
    tables, unknown = _default_route_tables(graph, subnet)
    main_unknown = _any_unresolved(graph, graph.resources("aws_main_route_table_association"), "vpc_id")
    return _unique_nodes(tables), unknown or assoc_unknown or main_unknown

def _parse_networks(raw_values: list[Any]) -> tuple[list[Any], bool]:
    networks, unknown = [], False
    for value in raw_values:
        try: networks.append(ipaddress.ip_network(str(value).strip(), strict=False))
        except ValueError: unknown = True
    return networks, unknown
def _vpc_cidr_raws(graph: _Graph, vpc: NodeRecord, ipv6: bool) -> list[Any]:
    cidr_attr = "ipv6_cidr_block" if ipv6 else "cidr_block"
    raws = [vpc.attrs[cidr_attr]] if vpc.attrs.get(cidr_attr) is not None else []
    if not ipv6: return raws
    return raws + [a.attrs["ipv6_cidr_block"] for a in graph.resources("aws_vpc_ipv6_cidr_block_association") if _refs_to(graph, a, "vpc_id", vpc) and a.attrs.get("ipv6_cidr_block") is not None]
def _resolved_network_list(graph: _Graph, node: NodeRecord, raws: list[Any]) -> tuple[list[Any], bool]:
    networks, unknown = [], False
    for raw in raws:
        result = graph.resolve_value(node, raw)
        if result.unresolved: unknown = True; continue
        parsed, bad = _parse_networks(list(result.values))
        networks.extend(parsed); unknown = unknown or bad
    return networks, unknown
def _route_owner_tables(graph: _Graph, owner: NodeRecord) -> list[NodeRecord]:
    if owner.type in ("aws_route_table", "aws_default_route_table"): return [owner]
    raw = owner.attrs.get("route_table_id")
    return [t for t in graph.resolved_refs(owner, raw) if t.type in ("aws_route_table", "aws_default_route_table")] if owner.type == "aws_route" and raw is not None else []
def _route_vpc_networks(graph: _Graph, owner: NodeRecord, ipv6: bool) -> tuple[list[Any], bool]:
    tables = _route_owner_tables(graph, owner)
    if not tables: return [], True
    networks, unknown = [], False
    for table in tables:
        raw = table.attrs.get("vpc_id")
        vpcs = [t for t in graph.resolved_refs(table, raw) if t.type == "aws_vpc"] if raw is not None else []
        if not vpcs: unknown = True; continue
        for vpc in vpcs:
            raws = _vpc_cidr_raws(graph, vpc, ipv6)
            vpc_networks, vpc_unknown = _resolved_network_list(graph, vpc, raws) if raws else ([], not ipv6)
            networks.extend(vpc_networks); unknown = unknown or vpc_unknown
    return networks, unknown
def _destination_state(value: Any, vpc_networks: list[Any], vpc_unknown: bool) -> str:
    try: network = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError: return "unknown"
    if any(network.version == v.version and network.subnet_of(v) for v in vpc_networks): return "false"
    return "unknown" if vpc_unknown else "true"
def _route_default_state(graph: _Graph, owner: NodeRecord, route: Mapping[str, Any], ipv6: bool) -> str:
    keys = ("destination_ipv6_cidr_block", "ipv6_cidr_block") if ipv6 else ("destination_cidr_block", "cidr_block")
    raw = next((route.get(k) for k in keys if route.get(k) is not None), None)
    if raw is None or route.get("gateway_id") is None: return "false"
    targets = graph.resolved_refs(owner, route["gateway_id"])
    if not targets: return "unknown"
    if not any(t.type == "aws_internet_gateway" for t in targets): return "false"
    result = graph.resolve_value(owner, raw)
    if result.unresolved: return "unknown"
    vpc_networks, vpc_unknown = _route_vpc_networks(graph, owner, ipv6)
    return _any_state([_destination_state(v, vpc_networks, vpc_unknown) for v in result.values])

def _route_table_state(graph: _Graph, table: NodeRecord, ipv6: bool) -> str:
    entries = [(table, r) for r in _as_dicts(table.attrs.get("route")) if isinstance(r, dict)] + [(n, n.attrs) for n in graph.resources("aws_route") if _refs_to(graph, n, "route_table_id", table)]
    state = _any_state([_route_default_state(graph, owner, route, ipv6) for owner, route in entries])
    if state == "true": return "true"
    return "unknown" if _any_unresolved(graph, graph.resources("aws_route"), "route_table_id") else state

def _sink_route_state(graph: _Graph, subnets: list[NodeRecord], unknown: bool, ipv6: bool) -> str:
    states = ["unknown"] if unknown or not subnets else []
    for subnet in subnets:
        tables, table_unknown = _effective_route_tables(graph, subnet)
        table_states = [_route_table_state(graph, t, ipv6) for t in tables]
        if table_unknown or not tables: table_states.append("unknown")
        states.append(_any_state(table_states))
    return _any_state(states) if states else "unknown"

def _instance_path_state(graph: _Graph, sink: NodeRecord) -> str:
    subnets, unknown = _sink_subnets(graph, sink)
    public = [_bool_state(graph, s, s.attrs.get("map_public_ip_on_launch"), False) for s in subnets]
    if unknown or not subnets: public.append("unknown")
    v4 = _any_state([
        _bool_state(graph, sink, sink.attrs.get("associate_public_ip_address"), False),
        _eip_public_state(graph, sink), _any_state(public),
    ])
    v6 = _ipv6_state(graph, sink, subnets, unknown)
    return _any_state([
        _all_state([v4, _sink_route_state(graph, subnets, unknown, False)]),
        _all_state([v6, _sink_route_state(graph, subnets, unknown, True)]),
    ])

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
        reach = "true" if sink.type != "aws_instance" else _any_state(_instance_path_state(graph, v) for _, v in graph.instance_nodes(sink))
        if reach == "false": continue
        sink_possible = reach == "unknown"
        if sink_possible: graph.note_unknown(sink, "internet reachability is not proven for internet ingress; possible exposure")
        for sg in _sink_security_groups(graph, sink):
            _emit_exp001_sg(graph, meta, out, sink, sg, by_sg.get(sg.id, []), sink_possible)


def _emit_exp001_sg(
    graph: _Graph,
    meta: RuleMeta,
    out: list[Finding],
    sink: NodeRecord,
    sg: NodeRecord,
    rules: list[IngressRule],
    sink_possible: bool = False,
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
            graph, meta, out, sink, sg, kind, group, sink_possible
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
    sink_possible: bool = False,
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
    sink_why = f"{sink.type} attaches security group {sg.id}" + (" (public route not proven)" if sink_possible else "")
    path.append(_hop(sink, sink_why))
    unique_addresses = list(dict.fromkeys(addresses))
    possible = sink_possible or any(_rule_possible(rule) for rule in ordered_rules)
    out.append(
        _finding(
            meta,
            sink.id,
            path,
            severity,
            unique_addresses,
            possible=possible,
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


def _principal_public_state(
    statement: iam.Statement,
) -> tuple[bool, bool]:
    if _principal_allows_public(statement.principals):
        return True, False
    if statement.principals_unknown:
        return False, True
    return False, False


def _requester_matches(principals: list[tuple[str, str]], requester: list[tuple[str, str]]) -> bool:
    if any(pair in (("*", "*"), ("AWS", "*")) for pair in principals): return True
    if _principal_allows_public(requester): return False
    pairs = set(principals)
    return all(pair in pairs for pair in requester)


def _action_covers(pattern: str, target: str) -> bool:
    p, t = pattern.strip().lower(), target.strip().lower()
    return p in ("*", "*:*") or p == t or (p.endswith("*") and t.startswith(p[:-1]))


def _resource_covers(pattern: str, target: str) -> bool:
    p, t = pattern.strip(), target.strip()
    if p == "*": return True
    if t == "*": return False
    return p == t or fnmatch.fnmatchcase(t, p)


def _deny_action_state(statement: iam.Statement, actions: list[str]) -> str:
    if statement.actions_unknown or statement.not_actions_unknown: return "maybe"
    if statement.actions:
        ok = all(any(_action_covers(a, t) for a in statement.actions) for t in actions)
        return "yes" if ok else "no"
    if statement.not_actions:
        if any("*" in t for t in actions): return "maybe"
        excluded = any(_action_pattern_matches(na, t) for na in statement.not_actions for t in actions)
        return "no" if excluded else "yes"
    return "no"


def _deny_resource_state(statement: iam.Statement, resource: str | None) -> str:
    if resource is None: return "yes"
    if statement.resources_unknown or statement.not_resources_unknown: return "maybe"
    if statement.resources:
        return "yes" if any(_resource_covers(r, resource) for r in statement.resources) else "no"
    if statement.not_resources:
        if resource == "*" or "*" in resource: return "maybe"
        excluded = any(fnmatch.fnmatchcase(resource, nr.strip()) for nr in statement.not_resources)
        return "no" if excluded else "yes"
    return "no"


def _deny_condition_state(statement: iam.Statement, trust: bool) -> str:
    if statement.conditions_unknown: return "maybe"
    if not statement.conditions: return "yes"
    if trust:
        entries = iam.normalized_conditions(statement)
        if len(entries) != 1: return "maybe"
        variable, operator, values = entries[0]
        if variable == "sts:externalid" and _base_condition_operator(operator) == "stringnotequals" and iam.non_wildcard_values(values): return "yes"
    return "maybe"


def _allow_resource_state(statement: iam.Statement, resource: str) -> str:
    if statement.resources_unknown or statement.not_resources_unknown: return "maybe"
    if statement.resources:
        ok = any(r.strip() == "*" for r in statement.resources) if resource == "*" else any(_resource_covers(r, resource) for r in statement.resources)
        return "yes" if ok else "no"
    if statement.not_resources:
        if resource == "*": return "no"
        return "no" if any(fnmatch.fnmatchcase(resource, nr.strip()) for nr in statement.not_resources) else "yes"
    return "no"


def _allow_conditions_state(statement: iam.Statement) -> str:
    if statement.conditions_unknown: return "maybe"
    return "maybe" if statement.conditions else "yes"


def _risky_actions(statement: iam.Statement) -> list[str]:
    if statement.actions_unknown or statement.not_actions or statement.not_actions_unknown: return ["*"]
    if statement.actions:
        wild = [a for a in statement.actions if _is_wildcard_action(a)]
        return wild or list(statement.actions)
    return ["*"]


def _principal_arn_entry_state(graph: _Graph, operator: str, values: list[str]) -> str:
    op = operator.strip().lower()
    base = _base_condition_operator(op)
    if base not in ("stringequals", "arnequals", "arnlike") or op != base: return "maybe"
    return "safe" if values and all(graph._same_account_arn(v) for v in values) else "no"


def _principal_arn_state(graph: _Graph, statement: iam.Statement) -> str:
    state = "none"
    for variable, operator, values in iam.normalized_conditions(statement):
        if variable != "aws:principalarn": continue
        entry = _principal_arn_entry_state(graph, operator, values)
        if entry == "safe": return "safe"
        if entry == "maybe" or state == "none": state = entry
    return "maybe" if statement.conditions_unknown and state != "no" else state


def _boundary_action_state(statement: iam.Statement, patterns: list[str]) -> str:
    if statement.actions_unknown or statement.not_actions_unknown: return "maybe"
    if not statement.actions: return "maybe" if statement.not_actions else "no"
    for pattern in patterns:
        for allowed in statement.actions:
            if _action_covers(allowed, pattern) or (_action_covers(pattern, allowed) and _is_wildcard_action(allowed)): return "yes"
    return "no"


def _boundary_allow_state(statement: iam.Statement, patterns: list[str], resource: str) -> str:
    if statement.effect == "Deny": return "no"
    if statement.effect != "Allow" and not statement.effect_unknown: return "no"
    states = [_allow_conditions_state(statement), _boundary_action_state(statement, patterns), _allow_resource_state(statement, resource)]
    if "no" in states: return "no"
    return "maybe" if "maybe" in states or statement.effect_unknown or statement.possible else "yes"


def _boundary_state(statements: list[iam.Statement], patterns: list[str], resource: str) -> str:
    allows = [_boundary_allow_state(s, patterns, resource) for s in statements if s.effect != "Deny"]
    if "yes" in allows: return "yes"
    return "maybe" if "maybe" in allows else "no"


def _deny_statements_state(graph: _Graph, statements: list[iam.Statement], actions: list[str], resource: str) -> str:
    possible = False
    for statement in statements:
        confirmed, maybe = graph.deny_covers(statement, None, actions, resource)
        if confirmed: return "no"
        possible = possible or maybe
    return "maybe" if possible else "yes"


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


def _concrete_account_value(value: str) -> bool:
    return bool(ACCOUNT_ID_RE.match(value.strip()))


def _concrete_arn_account_value(value: str) -> bool:
    return ACCOUNT_SEGMENT_RE.match(value.strip()) is not None


def _base_condition_operator(operator: str) -> str:
    op = operator.strip().lower()
    if op.startswith(("foranyvalue:", "forallvalues:")):
        op = op.split(":", 1)[1]
    return op[:-len("ifexists")] if op.endswith("ifexists") else op


CONCRETE_SCOPE_OPERATORS = frozenset(
    {"stringequals", "stringlike", "arnequals", "arnlike"}
)


def _scope_condition_matches(
    operator: str, values: list[str], checker: Callable[[str], bool]
) -> bool:
    base = _base_condition_operator(operator)
    return (
        base in CONCRETE_SCOPE_OPERATORS
        and iam.non_wildcard_values(values)
        and all(
            value == IN_STACK_SCOPE_MARK or checker(value)
            for value in values
        )
    )


def _concrete_source_scope(statement: iam.Statement) -> tuple[bool, bool]:
    if statement.conditions_unknown:
        return False, False
    checkers = {
        "aws:sourceaccount": _concrete_account_value,
        "aws:sourcearn": _concrete_arn_account_value,
    }
    concrete = possible = False
    for variable, operator, values in iam.normalized_conditions(statement):
        if variable not in checkers:
            continue
        if not _scope_condition_matches(operator, values, checkers[variable]):
            continue
        if operator.strip().lower() == _base_condition_operator(operator):
            concrete = True
        else:
            possible = True
    return concrete, possible and not concrete


def _service_principal_exposure(statement: iam.Statement) -> tuple[bool, bool]:
    if not _has_service_principal(statement):
        return False, False
    concrete, uncertain = _concrete_source_scope(statement)
    if concrete:
        return False, False
    if uncertain or statement.conditions_unknown:
        return True, True
    for variable, _operator, _values in iam.restricting_conditions(statement):
        if variable not in ("aws:sourcearn", "aws:sourceaccount"):
            return False, False
    return True, False


def _exp002_match(statement: iam.Statement) -> bool:
    if not _statement_may_allow(statement):
        return False
    if _service_principal_exposure(statement)[0]:
        return True
    if [
        entry for entry in iam.restricting_conditions(statement)
        if entry[0] != "aws:principalarn"
    ]:
        return False
    confirmed_public, possible_public = _principal_public_state(statement)
    return bool(confirmed_public or possible_public)


def _lambda_scoped(graph: _Graph, node: NodeRecord) -> tuple[bool, bool]:
    uncertain = False
    for attr, checker in (
        ("source_account", _concrete_account_value),
        ("source_arn", _concrete_arn_account_value),
    ):
        if attr not in node.attrs:
            continue
        if graph.in_stack_scope_ref(node, node.attrs[attr], attr):
            return True, False
        result = graph.resolve_value(node, node.attrs[attr])
        if result.unresolved:
            uncertain = True
            continue
        strings = [str(item) for item in result.values]
        if strings and all(checker(item) for item in strings):
            return True, False
    return False, uncertain


def _lambda_permission_state(
    graph: _Graph, node: NodeRecord, statement: iam.Statement
) -> tuple[bool, bool]:
    if not _statement_may_allow(statement):
        return False, False
    confirmed_public, possible_public = _principal_public_state(statement)
    if confirmed_public:
        return True, possible_public
    if not _has_service_principal(statement):
        return False, bool(possible_public or statement.principals_unknown)
    scoped, uncertain = _lambda_scoped(graph, node)
    if scoped:
        return False, False
    return True, bool(uncertain or statement.principals_unknown)


def _rule_exp002_lambda(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in graph.resources("aws_lambda_permission"):
        for statement in graph.statements(node.id):
            public, possible_public = _lambda_permission_state(graph, node, statement)
            if not public:
                continue
            why = _statement_why(statement, "Lambda permission allows public invocation")
            path = [Hop(node.id, statement.file, statement.line, why)]
            possible = bool(statement.possible or statement.effect_unknown or possible_public)
            out.append(_finding(meta, node.id, path, possible=possible))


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


def _exp002_deny_state(
    graph: _Graph, statements: list[iam.Statement],
    allow: iam.Statement,
) -> str:
    requester = (
        [("*", "*")] if _principal_allows_public(allow.principals)
        else allow.principals
    )
    actions = _allow_actions(allow)
    resources = _allow_resources(allow)
    possible = False
    for deny in statements:
        if deny is allow or not (
            deny.effect == "Deny" or deny.effect_unknown
        ):
            continue
        checks = [
            graph.deny_covers(deny, requester, actions, resource)
            for resource in resources
        ]
        if all(confirmed for confirmed, _maybe in checks):
            return "covered"
        possible = possible or any(
            confirmed or maybe for confirmed, maybe in checks
        )
    return "maybe" if possible else "none"


def _exp002_statement_state(
    graph: _Graph, statements: list[iam.Statement],
    statement: iam.Statement,
) -> tuple[bool, bool]:
    arn_state = "none"
    if _principal_allows_public(statement.principals):
        arn_state = _principal_arn_state(graph, statement)
        if arn_state == "safe":
            return False, False
    guard = _exp002_deny_state(graph, statements, statement)
    if guard == "covered":
        return False, False
    return True, arn_state == "maybe" or guard == "maybe"


def _rule_exp002(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    _rule_exp002_lambda(graph, meta, out)
    for node in graph.nodes:
        if node.type not in SENSITIVE_POLICY_TYPES:
            continue
        for label, statements in graph.instance_statement_sets(node):
            for statement in statements:
                _emit_exp002(graph, meta, out, node, statements, statement, label)


def _emit_exp002(
    graph: _Graph, meta: RuleMeta, out: list[Finding], node: NodeRecord,
    statements: list[iam.Statement], statement: iam.Statement, label: str,
) -> None:
    if not _exp002_match(statement):
        return
    emit, guard_possible = _exp002_statement_state(
        graph, statements, statement
    )
    if not emit:
        return
    _, possible_public = _principal_public_state(statement)
    service, service_possible = _service_principal_exposure(statement)
    targets = _rule_targets(graph, statement)
    why = (
        "Allow to Service principal without concrete "
        "aws:SourceArn/aws:SourceAccount scoping"
        if service and not _principal_allows_public(statement.principals)
        else "Allow with public Principal and no Condition"
    )
    path = [
        Hop(
            node.id, statement.file, statement.line,
            _statement_why(statement, why),
        )
    ]
    path.extend(
        _hop(target, f"resource policy targets {target.type}")
        for target in targets
    )
    anchor = targets[0].id if targets else node.id
    if label:
        anchor = _instance_address(anchor, label)
    possible = any((
        statement.possible, statement.effect_unknown, possible_public,
        service_possible, guard_possible,
    ))
    out.append(_finding(meta, anchor, path, possible=possible))


def _trust_condition_safe(statement: iam.Statement) -> bool:
    if statement.conditions_unknown:
        return False
    for variable, operator, values in iam.normalized_conditions(statement):
        if variable not in ("sts:externalid", "aws:principalorgid"):
            continue
        if operator.lower() != "stringequals":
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
    graph: _Graph, statement: iam.Statement
) -> tuple[list[str], bool]:
    foreign: list[str] = []
    possible = False
    for ptype, pid in statement.principals:
        if ptype not in ("AWS", "*"):
            continue
        account = _principal_account(pid)
        if account is None:
            continue
        if not graph.accounts or account not in graph.accounts:
            foreign.append(pid)
    for account_arn in statement.account_arns:
        foreign.append(account_arn.display())
        possible = True
    return foreign, possible


def _action_pattern_matches(pattern: str, target: str) -> bool:
    import fnmatch

    return fnmatch.fnmatchcase(target.lower(), pattern.strip().lower())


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


def _role_perm_effective(graph: _Graph, role: NodeRecord, perm: iam.Statement) -> bool:
    boundary = graph.boundary_statements(role)
    if boundary is None:
        return True
    actions = _allow_actions(perm)
    denies = [
        statement for statement in boundary
        if statement.effect == "Deny" or statement.effect_unknown
    ]
    for resource in _allow_resources(perm):
        allowed = _boundary_state(boundary, actions, resource)
        denied = _deny_statements_state(graph, denies, actions, resource)
        if allowed != "no" and denied != "no":
            return True
    return False


def _role_permission_hops(graph: _Graph, role: NodeRecord) -> list[Hop]:
    hops: list[Hop] = []
    for policy_node in graph.role_policy_nodes(role):
        for perm in graph.statements(policy_node.id):
            if not _role_perm_effective(graph, role, perm):
                continue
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


def _exp003_deny_state(
    graph: _Graph, statements: list[iam.Statement], allow: iam.Statement
) -> str:
    requester = allow.principals or [("AWS", "*")]
    possible = False
    for deny in statements:
        if deny is allow or not (
            deny.effect == "Deny" or deny.effect_unknown
        ):
            continue
        confirmed, maybe = graph.deny_covers(
            deny, requester, ["sts:AssumeRole"], None
        )
        if confirmed:
            return "covered"
        possible = possible or maybe
    return "maybe" if possible else "none"


def _rule_exp003(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for role in graph.resources("aws_iam_role"):
        for label, statements in graph.instance_statement_sets(role):
            for statement in statements:
                _emit_exp003(graph, meta, out, role, statements, statement, label)


def _emit_exp003(
    graph: _Graph, meta: RuleMeta, out: list[Finding], role: NodeRecord,
    statements: list[iam.Statement], statement: iam.Statement, label: str,
) -> None:
    allows, allows_possible = _trust_allows_assume(statement)
    if not allows or _trust_condition_safe(statement):
        return
    foreign, foreign_possible = _foreign_principals(graph, statement)
    if not foreign:
        return
    guard = _exp003_deny_state(graph, statements, statement)
    if guard == "covered":
        return
    path = [
        Hop(
            role.id, statement.file, statement.line,
            _statement_why(
                statement,
                f"trust policy allows AssumeRole from {', '.join(foreign)}",
            ),
        ),
        _hop(role, f"role {role.name} trusts a foreign account"),
    ]
    path.extend(_role_permission_hops(graph, role))
    anchor = _instance_address(role.id, label) if label else role.id
    out.append(
        _finding(
            meta, anchor, path,
            possible=bool(
                allows_possible or foreign_possible or statement.possible
                or guard == "maybe"
            ),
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
            if iam.restricting_conditions(statement):
                continue
            path = [
                Hop(
                    role.id,
                    statement.file,
                    statement.line,
                    _statement_why(
                        statement,
                        "trust policy allows AssumeRole from any AWS principal",
                    ),
                ),
                _hop(role, f"role {role.name} is assumable by any AWS principal"),
            ]
            out.append(
                _finding(
                    meta,
                    role.id,
                    path,
                    possible=bool(
                        allows_possible
                        or possible_public
                        or statement.possible
                    ),
                )
            )


def _rule_exp007(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    rules = netcheck.ingress_rules(graph)
    _note_unresolved_cidrs(graph, rules)
    unresolved = [rule for rule in rules if not rule.sg_resolved]
    ranked = _ranked_ingress_groups(unresolved)
    for key in sorted(ranked, key=lambda item: (item[0], item[2], item[3])):
        rule, kind, cidrs, _rule_count = ranked[key]
        joined = ", ".join(cidrs) if cidrs else "possible internet"
        why = (
            f"security group {rule.sg} allows {kind} ingress "
            f"from {joined}"
            + _worst_case_suffix(
                rule.possible_reason or rule.unresolved_reason
            )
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


def _principal_effective_state(
    graph: _Graph, principal: NodeRecord,
    actions: list[str], resource: str,
) -> str:
    states = graph.principal_states(principal, actions, resource)
    if "yes" in states:
        return "yes"
    return "maybe" if "maybe" in states else "no"


def _owner_boundary_policy(graph: _Graph, owner: NodeRecord, actions: list[str], resource: str) -> NodeRecord | None:
    policy = graph.boundary_policy(owner)
    if policy is None: return None
    statements = graph.policy_statements(policy)
    denies = [s for s in statements if s.effect == "Deny" or s.effect_unknown]
    if _boundary_state(statements, actions, resource) != "no" and _deny_statements_state(graph, denies, actions, resource) != "no":
        return None
    return policy
def _boundary_limit_hops(graph: _Graph, principals: list[NodeRecord], actions: list[str], resource: str) -> list[Hop]:
    if not principals: return []
    policies: dict[str, NodeRecord] = {}
    for principal in principals:
        owners = graph.owner_principals(principal)
        if not owners: return []
        for owner in owners:
            policy = _owner_boundary_policy(graph, owner, actions, resource)
            if policy is None: return []
            policies[policy.id] = policy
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
        out.append(_finding(meta, anchor, [first], possible=possible))
        return
    actions = _risky_actions(statement)
    boundary_hops = _boundary_limit_hops(graph, principals, actions, "*")
    for principal in principals:
        state = _principal_effective_state(graph, principal, actions, "*")
        if state == "no":
            continue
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
        out.append(
            _finding(
                meta, anchor, path,
                possible=possible or state == "maybe",
            )
        )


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


def _exp005_effective(
    graph: _Graph, principals: list[NodeRecord], possible: bool
) -> tuple[bool, bool]:
    if not principals:
        return possible, True
    states = [
        _principal_effective_state(graph, principal, ["iam:PassRole"], "*")
        for principal in principals
    ]
    if "yes" not in states and "maybe" not in states:
        return possible, False
    return possible or "maybe" in states, True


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
    possible, emit = _exp005_effective(graph, principals, possible)
    if not emit:
        return
    hop = Hop(
        node.id, statement.file, statement.line,
        _statement_why(statement, "Allow iam:PassRole on Resource '*'"),
    )
    path = [hop]
    path.extend(_boundary_limit_hops(graph, principals, ["iam:PassRole"], "*"))
    anchor = _instance_address(node.id, label) if label else node.id
    out.append(_finding(meta, anchor, path, possible=possible))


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

def _bucket_rule(graph: _Graph, meta: RuleMeta, out: list[Finding], config_type: str, protection: Callable[[_Graph, NodeRecord], tuple[bool, bool]], why: str) -> None:
    pairs = [(b, [l for l, _ in graph.instance_nodes(b)]) for b in graph.resources("aws_s3_bucket")]
    buckets = {b.id: (b, labels) for b, labels in pairs if labels}
    confirmed: set[tuple[str, str]] = set(); possible: set[tuple[str, str]] = set()
    for config in graph.resources(config_type):
        protects, protect_possible = protection(graph, config)
        if not protects and not protect_possible: continue
        definite, maybe = _bucket_config_bindings(graph, config, buckets)
        if protects: confirmed |= definite; possible |= maybe
        else: possible |= definite | maybe
    for bid, (bucket, labels) in buckets.items():
        for label in labels:
            key = (bid, label)
            if key not in confirmed:
                address = _instance_address(bucket.id, label)
                out.append(_finding(meta, address, [Hop(address, bucket.file, bucket.start_line, why)], possible=key in possible))


def _rule_hrd001(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    _bucket_rule(
        graph,
        meta,
        out,
        "aws_s3_bucket_public_access_block",
        _pab_protection,
        "S3 bucket lacks a public access block with all four flags true",
    )


WORST_CASE_NOTE = " (possible: value unresolved)"


def _choice_true(value: Any) -> bool:
    if value is True:
        return True
    return isinstance(value, str) and value.strip().lower() == "true"


def _uncertain_result(result: values.Resolution) -> bool:
    return result.unresolved or len(result.values) != 1


def _uncertain_suffix(result: values.Resolution) -> str:
    if not _uncertain_result(result):
        return ""
    return _worst_case_suffix(result.reason or "possible")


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
        why = "storage_encrypted is false or missing" + _uncertain_suffix(result)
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
        why = "publicly_accessible = true"
        if uncertain:
            why = "publicly_accessible may be true" + _uncertain_suffix(result)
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
    if all(e == "disabled" for e, _, _ in states) or all(r for _, r, _ in states): return True, False
    return False, any(e == "unknown" or u for e, _, u in states)

def _template_imds_states(graph: _Graph, node: NodeRecord) -> tuple[bool, bool]:
    states: list[tuple[bool, bool]] = []
    for block in _as_dicts(node.attrs.get("launch_template")):
        for attr in ("id", "name"):
            raw = block.get(attr)
            if raw is None: continue
            for t in graph.resolved_refs(node, raw):
                if t.type == "aws_launch_template":
                    states += [_imds_status(graph, v) for _, v in graph.instance_nodes(t)]
    return (True, False) if any(s for s, _ in states) else (False, any(u for _, u in states))

def _instance_imds_status(graph: _Graph, node: NodeRecord, variant: NodeRecord) -> tuple[bool, bool]:
    safe, uncertain = _imds_status(graph, variant)
    if safe or _as_dicts(variant.attrs.get("metadata_options")): return safe, uncertain
    safe, template_uncertain = _template_imds_states(graph, variant)
    return (True, False) if safe else (False, uncertain or template_uncertain)

def _hrd004_node_state(graph: _Graph, node: NodeRecord) -> tuple[bool, bool]:
    confirmed = possible = False
    for _label, variant in graph.instance_nodes(node):
        safe, uncertain = _instance_imds_status(graph, node, variant) if node.type == "aws_instance" else _imds_status(graph, variant)
        if not safe: confirmed = confirmed or not uncertain; possible = possible or uncertain
    return confirmed, possible

def _rule_hrd004(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in graph.resources("aws_instance") + graph.resources("aws_launch_template"):
        confirmed, possible = _hrd004_node_state(graph, node)
        if not confirmed and not possible: continue
        possible = possible and not confirmed
        if possible: graph.note_unknown(node, "metadata_options unresolved")
        why = "metadata_options.http_tokens is not required" + (WORST_CASE_NOTE if possible else "")
        out.append(_finding(meta, node.id, [_hop(node, why, graph.line_for_attr(node, "metadata_options"))], possible=possible))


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
    if unsafe:
        policy = unsafe[0]
        why = f"ssl_policy {policy} is outside the TLS 1.2+ allowlist"
        if uncertain:
            why += _uncertain_suffix(result)
    elif uncertain:
        why = (
            "ssl_policy could not be verified as TLS 1.2+"
            + _uncertain_suffix(result)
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
    if uncertain:
        why += _uncertain_suffix(result)
        graph.note_unknown(node, "protocol unresolved")
    out.append(
        _finding(
            meta,
            node.id,
            [_hop(node, why, graph.line_for_attr(node, "ssl_policy"))],
            possible=uncertain,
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
    if unsafe:
        why = (
            f"CloudFront minimum_protocol_version {unsafe[0]} is below TLS 1.2"
            + _uncertain_suffix(result)
        )
    else:
        why = (
            "CloudFront minimum_protocol_version unresolved"
            + _uncertain_suffix(result)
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
        "S3 bucket has no server-side encryption configuration",
    )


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
    if restricting_conditions(statement):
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
                                "KMS key policy grants kms action to principal *",
                            ),
                        )
                    ],
                    possible=possible,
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


_RULES = {
    "EXP001": _rule_exp001,
    "EXP002": _rule_exp002,
    "EXP003": _rule_exp003,
    "EXP004": _rule_exp004,
    "EXP005": _rule_exp005,
    "EXP006": _rule_exp006,
    "EXP007": _rule_exp007,
    "HRD001": _rule_hrd001,
    "HRD002": _rule_hrd002,
    "HRD003": _rule_hrd003,
    "HRD004": _rule_hrd004,
    "HRD005": _rule_hrd005,
    "HRD006": _rule_hrd006,
    "HRD007": _rule_hrd007,
    "HRD008": _rule_hrd008,
    "CLI001": _rule_cli001,
    "CLI002": _rule_cli002,
    "CLI003": _rule_cli003,
    "CLI004": _rule_cli004,
    "CLI005": _rule_cli005,
    "CLI006": _rule_cli006,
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


def _mark_uncertain_repeats(graph: _Graph, findings: list[Finding]) -> None:
    uncertain: set[str] = set()
    for node in graph.nodes:
        if node.kind == "resource" and values.has_static_repeat(node):
            expansion = values.expand_instances(node, graph.resolver)
            if expansion.unresolved or expansion.possible: uncertain.add(node.id)
    for finding in findings:
        if finding.anchor in uncertain or any(h.node in uncertain for h in finding.path):
            finding.confidence = "possible"

def evaluate(
    conn: sqlite3.Connection,
    spec_path: str | Path | None = None,
    min_severity: str | None = None,
    owned_accounts: Iterable[str] | None = None,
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
    graph = _Graph(conn, accounts)
    findings: list[Finding] = []
    for rule_id, rule in _RULES.items():
        meta = spec.get(rule_id)
        if meta is None or not meta.enabled:
            continue
        rule(graph, meta, findings)
    _mark_uncertain_repeats(graph, findings)
    if min_severity is not None:
        threshold = SEVERITY_RANK[min_severity]
        findings = [
            f for f in findings if SEVERITY_RANK[f.severity] >= threshold
        ]
    findings = _annotate_sources(graph, findings)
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
    )


def _finding_group_key(finding: Finding) -> tuple[Any, ...]:
    prefix = tuple(
        (hop.node, hop.file, hop.line, hop.why) for hop in finding.path[:-1]
    )
    return (
        finding.rule_id,
        finding.severity,
        finding.confidence,
        finding.title,
        finding.remediation,
        prefix,
    )


def _render_member_line(finding: Finding) -> str:
    if not finding.path:
        return f"- `{safe_inline(finding.anchor)}` (anchor: no path)"
    sink = finding.path[-1]
    anchor = (
        f" (anchor: `{safe_inline(finding.anchor)}`)"
        if finding.anchor != sink.node
        else ""
    )
    return (
        f"- `{safe_inline(sink.node)}` "
        f"{safe_inline(sink.file)}:{sink.line} — "
        f"{safe_inline(sink.why)}{anchor}"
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
        " (possible: value unresolved)"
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
    lines.append("")
    return lines


def render_markdown(result: ExposureResult) -> str:
    lines = ["# Exposure", ""]
    if not result.findings:
        lines.extend(["No findings.", ""])
    groups: dict[tuple[Any, ...], list[Finding]] = {}
    for finding in result.findings:
        groups.setdefault(_finding_group_key(finding), []).append(finding)
    if groups:
        lines.extend(["## Rules", ""])
        lines.extend(_render_legends(result.findings))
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
    return {
        "ruleId": finding.rule_id,
        "level": _sarif_level(finding.severity),
        "message": {"text": finding.title},
        "locations": [_sarif_location(first)],
        "relatedLocations": related,
        "properties": {
            "anchor": finding.anchor,
            "severity": finding.severity,
            "confidence": finding.confidence,
        },
    }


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
    return safe_json_dumps(payload, indent=2, sort_keys=True) + "\n"


def render_exposure(result: ExposureResult, fmt: str = "markdown") -> str:
    if fmt == "markdown":
        return render_markdown(result)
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
        SEVERITY_RANK[finding.severity] >= threshold for finding in result.findings
    )
