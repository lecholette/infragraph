"""Exposure and hardening checks over the indexed infrastructure graph."""

from __future__ import annotations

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
ROLE_ATTACHMENT_TYPES = frozenset(
    {"aws_iam_role_policy_attachment", "aws_iam_policy_attachment"}
)
SG_TYPES = frozenset({"aws_security_group", "aws_default_security_group"})
CLOUDFRONT_TYPES = frozenset(
    {"aws_cloudfront_distribution", "aws_cloudfront_distribution_config"}
)
ARN_ACCOUNT_RE = re.compile(r"arn:[^:]+:iam::(\d{12}):")
ARN_LOOSE_ACCOUNT_RE = re.compile(r"arn:[^:]+:iam::([^:]*):")
ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
INT_RE = re.compile(r"^-?\d+$")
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "anchor": self.anchor,
            "path": [hop.to_dict() for hop in self.path],
            "remediation": self.remediation,
            "contributing_rules": list(self.contributing_rules),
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


MAX_STATIC_INSTANCES = 512


def _has_static_repeat(node: NodeRecord) -> bool:
    return "dynamic" in node.attrs or (
        "for_each" in node.attrs or "count" in node.attrs
    )


def _count_envs(value: Any) -> list[tuple[str, dict[str, Any]]]:
    if not isinstance(value, int) or isinstance(value, bool):
        return []
    return [
        (str(index), {"count": {"index": index}})
        for index in range(min(max(value, 0), MAX_STATIC_INSTANCES))
    ]


def _for_each_items(value: Any) -> list[tuple[Any, Any]]:
    if isinstance(value, dict):
        return list(value.items())
    if isinstance(value, list):
        return [(item, item) for item in value]
    return []


def _for_each_envs(value: Any) -> list[tuple[str, dict[str, Any]]]:
    return [
        (str(key), {"each": {"key": key, "value": item}})
        for key, item in _for_each_items(value)
    ]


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


def _scoped_worst_case(value: Any) -> str:
    if isinstance(value, str) and values.is_partially_unresolved(value):
        return value
    return "*"


def _policy_strings(value: Any) -> tuple[list[str], bool]:
    if not isinstance(value, list) and values.is_unresolved_value(value):
        return [_scoped_worst_case(value)], True
    items = value if isinstance(value, list) else [value]
    out: list[str] = []
    unresolved = False
    for item in items:
        if values.is_unresolved_value(item):
            unresolved = True
            out.append(_scoped_worst_case(item))
        else:
            out.append(item if isinstance(item, str) else str(item))
    return out, unresolved


def _principal_entries(
    resolved_type: Any, resolved_id: Any
) -> tuple[list[tuple[str, str]], bool]:
    type_unresolved = values.is_unresolved_value(resolved_type)
    type_text = (
        _scoped_worst_case(resolved_type)
        if type_unresolved
        else (resolved_type if isinstance(resolved_type, str) else str(resolved_type))
    )
    if type_unresolved and type_text == "*":
        return [("*", "*")], True
    if values.is_unresolved_value(resolved_id):
        return [(type_text, _scoped_worst_case(resolved_id))], True
    ids = resolved_id if isinstance(resolved_id, list) else [resolved_id]
    out: list[tuple[str, str]] = []
    unresolved = False
    for item in ids:
        if values.is_unresolved_value(item):
            unresolved = True
            out.append((type_text, _scoped_worst_case(item)))
        else:
            out.append(
                (type_text, item if isinstance(item, str) else str(item))
            )
    return out, unresolved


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
        self.resolver = values.ValueResolver(self.by_id)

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
    ) -> Any:
        return self.resolver.resolve(node, value, env)

    def resolve_value_with_reason(
        self, node: NodeRecord, value: Any, env: dict[str, Any] | None = None
    ) -> tuple[Any, str | None]:
        return self.resolver.resolve_with_reason(node, value, env)

    def resolve_choices(
        self, node: NodeRecord, value: Any, env: dict[str, Any] | None = None
    ) -> list[Any]:
        return self.resolver.resolve_choices(node, value, env)

    def instance_nodes(self, node: NodeRecord) -> list[tuple[str, NodeRecord]]:
        variants = self._instance_nodes.get(node.id)
        if variants:
            return variants
        if node.kind == "resource" and _has_static_repeat(node):
            return self._static_variants(node)
        return [("", node)]

    def _static_variants(self, node: NodeRecord) -> list[tuple[str, NodeRecord]]:
        cached = self._static_instances.get(node.id)
        if cached is not None:
            return cached
        envs = self._static_envs(node)
        variants = [
            (label, self._variant_node(node, env)) for label, env in envs
        ]
        self._static_instances[node.id] = variants
        return variants

    def _static_envs(self, node: NodeRecord) -> list[tuple[str, dict[str, Any]]]:
        if "for_each" in node.attrs:
            return _for_each_envs(
                self.resolve_value(node, node.attrs.get("for_each"))
            )
        if "count" in node.attrs:
            return _count_envs(
                self.resolve_value(node, node.attrs.get("count"))
            )
        return [("", {})]

    def _variant_node(
        self, node: NodeRecord, env: dict[str, Any]
    ) -> NodeRecord:
        dynamic_blocks = self._expand_dynamic(node, node.attrs, env)
        attrs: dict[str, Any] = {}
        for key, value in node.attrs.items():
            if key == "dynamic":
                continue
            attrs[key] = self.resolve_value(node, value, env)
        for key, blocks in dynamic_blocks.items():
            existing = _as_list(attrs.get(key))
            attrs[key] = existing + blocks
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
    ) -> dict[str, list[Any]]:
        expanded: dict[str, list[Any]] = {}
        for entry in _as_dicts(attrs.get("dynamic")):
            for label, spec in entry.items():
                if label.startswith("__") or not isinstance(spec, dict):
                    continue
                blocks = self._dynamic_items(node, label, spec, env)
                expanded.setdefault(label, []).extend(blocks)
        return expanded

    def _dynamic_items(
        self,
        node: NodeRecord,
        label: str,
        spec: dict[str, Any],
        env: dict[str, Any],
    ) -> list[Any]:
        iter_name = _iterator_name(spec.get("iterator"), label)
        contents = _as_dicts(spec.get("content"))
        raw_each = spec.get("for_each")
        each_items = _for_each_items(self.resolve_value(node, raw_each, env))
        blocks: list[Any] = []
        for key, value in each_items:
            iter_env = dict(env)
            iter_env[iter_name] = {"key": key, "value": value}
            for content in contents:
                blocks.append(self.resolve_value(node, content, iter_env))
        return blocks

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
        resolve = self.resolve_value

        def text_value(raw: str) -> str:
            resolved = resolve(source, raw)
            if values.is_unresolved_value(resolved):
                return _scoped_worst_case(resolved)
            return resolved if isinstance(resolved, str) else str(resolved)

        actions, action_reason = self._resolve_policy_values(
            source, statement.actions, "action", statement
        )
        not_actions, not_action_reason = self._resolve_policy_values(
            source, statement.not_actions, "not_action", statement
        )
        principals, principal_reason = self._resolve_policy_principals(
            source, statement.principals, statement
        )
        conditions = resolve(source, statement.conditions)
        reason = action_reason or not_action_reason or principal_reason
        return replace(
            statement,
            actions=actions,
            not_actions=not_actions,
            resources=[text_value(item) for item in statement.resources],
            not_resources=[text_value(item) for item in statement.not_resources],
            principals=principals,
            conditions=conditions if isinstance(conditions, dict) else {},
            unresolved_reason=reason,
        )

    def _resolve_policy_values(
        self,
        source: NodeRecord,
        raw_items: list[str],
        field_name: str,
        statement: iam.Statement,
    ) -> tuple[list[str], str]:
        out: list[str] = []
        reason = ""
        for raw in raw_items:
            resolved, item_reason = self.resolve_value_with_reason(source, raw)
            pieces, unresolved = _policy_strings(resolved)
            if unresolved:
                reason = reason or item_reason or "unknown value"
            out.extend(pieces)
        if reason:
            self.note_unknown(
                source,
                f"policy {field_name} value unresolved ({reason}); "
                "assumed worst case",
                statement.line,
            )
        return out, reason

    def _resolve_policy_principals(
        self,
        source: NodeRecord,
        raw_principals: list[tuple[str, str]],
        statement: iam.Statement,
    ) -> tuple[list[tuple[str, str]], str]:
        out: list[tuple[str, str]] = []
        reason = ""
        for ptype, pid in raw_principals:
            resolved_type, type_reason = self.resolve_value_with_reason(
                source, ptype
            )
            resolved_id, id_reason = self.resolve_value_with_reason(source, pid)
            entries, unresolved = _principal_entries(
                resolved_type, resolved_id
            )
            out.extend(entries)
            if unresolved:
                reason = reason or id_reason or type_reason or "unknown value"
        if reason:
            self.note_unknown(
                source,
                f"policy principal value unresolved ({reason}); "
                "assumed worst case",
                statement.line,
            )
        return out, reason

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

    def direct_roles(self, source: NodeRecord) -> list[NodeRecord]:
        if source.type not in ROLE_POLICY_TYPES | ROLE_ATTACHMENT_TYPES:
            return []
        targets = self.resolved_targets(source, ("role", "roles"))
        roles = [t for t in targets if t.type == "aws_iam_role"]
        if roles:
            return roles
        return [
            role
            for role in self.resources("aws_iam_role")
            if role.module_path == source.module_path
            and self._literal_identifies(source, ("role", "roles"), role)
        ]

    def attached_policy_roles(self, source: NodeRecord) -> list[NodeRecord]:
        if source.type != "aws_iam_policy":
            return []
        roles: list[NodeRecord] = []
        for attachment in self.nodes:
            if attachment.kind != "resource":
                continue
            if attachment.type not in ROLE_ATTACHMENT_TYPES:
                continue
            if not self._attachment_targets_policy(attachment, source):
                continue
            targets = self.resolved_targets(attachment, ("role", "roles"))
            matched = [t for t in targets if t.type == "aws_iam_role"]
            if not matched:
                matched = [
                    role
                    for role in self.resources("aws_iam_role")
                    if self._literal_identifies(
                        attachment, ("role", "roles"), role
                    )
                ]
            roles.extend(matched)
        return roles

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

    def roles_for_policy_node(self, source: NodeRecord) -> list[NodeRecord]:
        roles = self.direct_roles(source) + self.attached_policy_roles(source)
        return _unique_nodes(roles)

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
) -> Finding:
    return Finding(
        rule_id=meta.id,
        severity=severity if severity is not None else meta.severity,
        title=meta.title,
        anchor=anchor,
        path=path,
        remediation=meta.remediation,
        contributing_rules=list(contributing_rules or []),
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


def _group_kind(group: list[IngressRule]) -> str:
    cidrs = _group_cidrs(group)
    internet = netcheck.union_is_internet(cidrs) or any(
        rule.cls == "internet" for rule in group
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
    for block_name, attrs in SG_BLOCK_ATTRS:
        for block in _as_dicts(sink.attrs.get(block_name)):
            for attr in attrs:
                _append_unique(
                    attached, graph.resolved_refs(sink, block.get(attr))
                )
    if sink.type in LAUNCH_TEMPLATE_SINKS:
        for block in _as_dicts(sink.attrs.get("launch_template")):
            for attr in ("id", "name"):
                for target in graph.resolved_refs(sink, block.get(attr)):
                    if target.type == "aws_launch_template":
                        _append_unique(
                            attached,
                            _collect_sink_security_groups(graph, target, memo),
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
                "assumed worst case",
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
    return f" (value unresolved ({reason}); assumed worst case)"


def _statement_why(statement: iam.Statement, base: str) -> str:
    return base + _worst_case_suffix(statement.unresolved_reason)


def _exp001_why(rule: IngressRule) -> str:
    why = f"security group ingress allows {', '.join(rule.cidrs)}"
    if not rule.instance:
        return why + _worst_case_suffix(rule.unresolved_reason)
    source = f", resolved from {rule.value_source}" if rule.value_source else ""
    return (
        f"{why} (instance [{rule.instance}]{source})"
        + _worst_case_suffix(rule.unresolved_reason)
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
        _emit_exp001_group(graph, meta, out, sink, sg, kind, group)


def _rule_contributes(rule: IngressRule) -> bool:
    return rule.cls == "internet" or any(
        netcheck.is_broad_public(cidr) for cidr in rule.cidrs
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
    path.append(_hop(sink, f"{sink.type} attaches security group {sg.id}"))
    unique_addresses = list(dict.fromkeys(addresses))
    out.append(
        _finding(meta, sink.id, path, severity, unique_addresses)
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


def _rule_exp002(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in graph.nodes:
        if node.type not in SENSITIVE_POLICY_TYPES:
            continue
        for statement in graph.statements(node.id):
            if statement.effect != "Allow":
                continue
            if iam.restricting_conditions(statement):
                continue
            if not _principal_allows_public(statement.principals):
                continue
            targets = _rule_targets(graph, statement)
            path = [
                Hop(
                    node.id,
                    statement.file,
                    statement.line,
                    _statement_why(
                        statement,
                        "Allow with public Principal and no Condition",
                    ),
                )
            ]
            path.extend(
                _hop(target, f"resource policy targets {target.type}")
                for target in targets
            )
            anchor = targets[0].id if targets else node.id
            out.append(_finding(meta, anchor, path))


def _trust_condition_safe(statement: iam.Statement) -> bool:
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
    loose = ARN_LOOSE_ACCOUNT_RE.search(principal_id)
    if loose is not None and "${" in loose.group(1):
        return loose.group(1)
    stripped = principal_id.strip()
    if ACCOUNT_ID_RE.match(stripped):
        return stripped
    return None


def _foreign_principals(
    graph: _Graph, principals: list[tuple[str, str]]
) -> list[str]:
    foreign: list[str] = []
    for ptype, pid in principals:
        if ptype not in ("AWS", "*"):
            continue
        account = _principal_account(pid)
        if account is None:
            continue
        if not graph.accounts or account not in graph.accounts:
            foreign.append(pid)
    return foreign


def _trust_allows_assume(statement: iam.Statement) -> bool:
    if statement.effect != "Allow":
        return False
    return any(
        action.lower() == "sts:assumerole" or action == "*"
        for action in statement.actions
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
        for statement in graph.statements(role.id):
            if not _trust_allows_assume(statement):
                continue
            if _trust_condition_safe(statement):
                continue
            foreign = _foreign_principals(graph, statement.principals)
            if not foreign:
                continue
            path = [
                Hop(
                    role.id,
                    statement.file,
                    statement.line,
                    _statement_why(
                        statement,
                        "trust policy allows AssumeRole from "
                        f"{', '.join(foreign)}",
                    ),
                ),
                _hop(role, f"role {role.name} trusts a foreign account"),
            ]
            path.extend(_role_permission_hops(graph, role))
            out.append(_finding(meta, role.id, path))


def _rule_exp006(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for role in graph.resources("aws_iam_role"):
        for statement in graph.statements(role.id):
            if not _trust_allows_assume(statement):
                continue
            if not _principal_allows_public(statement.principals):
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
            out.append(_finding(meta, role.id, path))


def _rule_exp007(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    rules = netcheck.ingress_rules(graph)
    _note_unresolved_cidrs(graph, rules)
    unresolved = [rule for rule in rules if not rule.sg_resolved]
    ranked = _ranked_ingress_groups(unresolved)
    for key in sorted(ranked, key=lambda item: (item[0], item[2], item[3])):
        rule, kind, cidrs, _rule_count = ranked[key]
        why = (
            f"security group {rule.sg} allows {kind} ingress "
            f"from {', '.join(cidrs)}"
            + _worst_case_suffix(rule.unresolved_reason)
        )
        if kind == "internet":
            severity = max(
                (meta.severity, "high"), key=lambda name: SEVERITY_RANK[name]
            )
        else:
            severity = meta.severity
        hop = Hop(rule.source, rule.file, rule.line, why)
        out.append(_finding(meta, rule.source, [hop], severity))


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
    if action == "*":
        return True
    if ":" not in action:
        return action == service
    svc, verb = action.split(":", 1)
    return svc == service and verb == "*"


def _not_actions_cover_all(not_actions: list[str]) -> bool:
    return all(
        any(
            _not_action_covers_service(not_action, service)
            for not_action in not_actions
        )
        for service in EXP004_REQUIRED_SERVICES
    )


def _exp004_action_matches(statement: iam.Statement) -> bool:
    if any(_is_wildcard_action(action) for action in statement.actions):
        return True
    return bool(statement.not_actions) and not _not_actions_cover_all(
        statement.not_actions
    )


def _exp004_resource_matches(statement: iam.Statement) -> bool:
    return bool(statement.not_resources) or _is_wildcard_resource(
        statement.resources
    )


def _exp004_statement_matches(statement: iam.Statement) -> bool:
    if statement.effect != "Allow":
        return False
    return _exp004_action_matches(statement) and _exp004_resource_matches(statement)


def _exp004_path_statement(
    statement: iam.Statement, source_node: str
) -> Hop:
    if statement.not_actions and not any(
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
        if isinstance(value, str):
            if "${" not in value:
                out.append(value)
        elif isinstance(value, list):
            out.extend(_literal_strings(value))
    return out


def _exp004_anchor(node: NodeRecord, role: NodeRecord) -> str:
    return node.id if node.type == "aws_iam_policy" else role.id


def _rule_exp004(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in graph.nodes:
        if node.kind != "resource":
            continue
        if node.type not in (
            ROLE_POLICY_TYPES
            | ROLE_ATTACHMENT_TYPES
            | {"aws_iam_policy", "aws_iam_role"}
        ):
            continue
        _emit_exp004_node(graph, meta, out, node)


def _emit_exp004_node(
    graph: _Graph, meta: RuleMeta, out: list[Finding], node: NodeRecord
) -> None:
    roles = graph.roles_for_policy_node(node)
    for statement in graph.statements(node.id):
        if not _exp004_statement_matches(statement):
            continue
        first = _exp004_path_statement(statement, node.id)
        if not roles:
            out.append(_finding(meta, node.id, [first]))
            continue
        for role in roles:
            path = [first, _hop(role, f"policy attached to role {role.name}")]
            path.extend(
                _hop(compute, f"{compute.type} carries role {role.id}")
                for compute in graph.compute_for_role(role)
            )
            out.append(_finding(meta, _exp004_anchor(node, role), path))


def _rule_exp005(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in graph.nodes:
        if node.kind != "resource":
            continue
        for statement in graph.statements(node.id):
            if statement.effect != "Allow":
                continue
            if not any(a.lower() == "iam:passrole" for a in statement.actions):
                continue
            if not _is_wildcard_resource(statement.resources):
                continue
            hop = Hop(
                node.id,
                statement.file,
                statement.line,
                "Allow iam:PassRole on Resource '*'",
            )
            out.append(_finding(meta, node.id, [hop]))


# --- hardening rules ------------------------------------------------------


def _bucket_binding_matches(
    graph: _Graph, child: NodeRecord, bucket: NodeRecord
) -> bool:
    raw = child.attrs.get("bucket")
    refs = extract_refs(raw)
    qualified = {_qualify(ref, child.module_path) for ref in refs}
    bucket_ref = _qualify(f"aws_s3_bucket.{bucket.name}", bucket.module_path)
    accepted = {bucket.name, bucket.id, bucket_ref}
    return bucket_ref in qualified or str(raw) in accepted


def _access_block_protects(
    graph: _Graph, block: NodeRecord, bucket: NodeRecord
) -> bool:
    if not _bucket_binding_matches(graph, block, bucket):
        return False
    flags = [block.attrs.get(flag) for flag in PUBLIC_ACCESS_FLAGS]
    for flag in flags:
        if isinstance(flag, str) and "${" in flag:
            graph.note_unknown(block, "public access block flag unresolved")
    return all(flag is True for flag in flags)


def _bucket_rule(
    graph: _Graph,
    meta: RuleMeta,
    out: list[Finding],
    config_type: str,
    bound: Callable[[_Graph, NodeRecord, NodeRecord], bool],
    why: str,
) -> None:
    configs = graph.resources(config_type)
    for bucket in graph.resources("aws_s3_bucket"):
        if any(bound(graph, config, bucket) for config in configs):
            continue
        out.append(_finding(meta, bucket.id, [_hop(bucket, why)]))


def _rule_hrd001(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    _bucket_rule(
        graph,
        meta,
        out,
        "aws_s3_bucket_public_access_block",
        _access_block_protects,
        "S3 bucket lacks a public access block with all four flags true",
    )


WORST_CASE_NOTE = "(value unresolved; assumed worst case)"


def _choice_unresolved(value: Any) -> bool:
    if value is values.UNRESOLVED or value is None:
        return True
    return isinstance(value, str) and "${" in value


def _bool_choice_unresolved(value: Any) -> bool:
    if _choice_unresolved(value):
        return True
    if isinstance(value, str):
        return value.strip().lower() not in ("true", "false")
    return not isinstance(value, bool)


def _choice_true(value: Any) -> bool:
    if value is True:
        return True
    return isinstance(value, str) and value.strip().lower() == "true"


def _uncertain_choices(
    choices: list[Any], *, boolean: bool = False
) -> bool:
    probe = _bool_choice_unresolved if boolean else _choice_unresolved
    return (
        not choices
        or len(choices) > 1
        or any(probe(choice) for choice in choices)
    )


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
        choices = graph.resolve_choices(rds, rds.attrs["storage_encrypted"])
        risky = any(not _choice_true(choice) for choice in choices)
        uncertain = _uncertain_choices(choices)
        if not risky and not uncertain:
            continue
        if uncertain:
            graph.note_unknown(rds, "storage_encrypted unresolved")
        why = "storage_encrypted is false or missing"
        if uncertain:
            why = f"{why} {WORST_CASE_NOTE}"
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
            )
        )


def _rule_hrd003(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for node in graph.nodes:
        if node.kind != "resource" or "publicly_accessible" not in node.attrs:
            continue
        choices = graph.resolve_choices(
            node, node.attrs["publicly_accessible"]
        )
        risky = any(_choice_true(choice) for choice in choices)
        uncertain = _uncertain_choices(choices)
        if not risky and not uncertain:
            continue
        if uncertain:
            graph.note_unknown(node, "publicly_accessible unresolved")
        why = "publicly_accessible = true"
        if uncertain:
            why = f"publicly_accessible may be true {WORST_CASE_NOTE}"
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
            )
        )


def _http_tokens_required(node: NodeRecord, option: Mapping[str, Any]) -> bool:
    tokens = option.get("http_tokens")
    if isinstance(tokens, str) and "${" in tokens:
        return False
    return tokens == "required"


def _rule_hrd004(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    instances = graph.resources("aws_instance")
    templates = graph.resources("aws_launch_template")
    for node in instances + templates:
        options = _as_dicts(node.attrs.get("metadata_options"))
        if options and all(_http_tokens_required(node, o) for o in options):
            continue
        if any(
            isinstance(o.get("http_tokens"), str)
            and "${" in str(o.get("http_tokens"))
            for o in options
        ):
            graph.note_unknown(node, "metadata_options.http_tokens unresolved")
        out.append(
            _finding(
                meta,
                node.id,
                [
                    _hop(
                        node,
                        "metadata_options.http_tokens is not required",
                        graph.line_for_attr(node, "metadata_options"),
                    )
                ],
            )
        )


def _tls_policy_allowed(
    policy: str, patterns: tuple[re.Pattern[str], ...]
) -> bool:
    return any(pattern.match(policy) for pattern in patterns)


def _protocol_requires_tls(choices: list[Any]) -> bool:
    for choice in choices:
        if choice is values.UNRESOLVED or not isinstance(choice, str):
            return True
        if "${" in choice:
            return True
        if choice.upper() in ("HTTPS", "TLS"):
            return True
    return False


def _check_lb_listener(
    graph: _Graph, node: NodeRecord, meta: RuleMeta, out: list[Finding]
) -> None:
    raw_policy = node.attrs.get("ssl_policy")
    if raw_policy is None:
        _check_missing_lb_policy(graph, node, meta, out)
        return
    choices = graph.resolve_choices(node, raw_policy)
    unsafe = [
        choice
        for choice in choices
        if isinstance(choice, str)
        and not _choice_unresolved(choice)
        and not _tls_policy_allowed(choice, TLS_POLICY_PATTERNS)
    ]
    unresolved = any(_choice_unresolved(choice) for choice in choices)
    uncertain = unresolved or len(choices) > 1
    if unsafe:
        policy = unsafe[0]
        why = f"ssl_policy {policy} is outside the TLS 1.2+ allowlist"
        if uncertain:
            why = f"{why} {WORST_CASE_NOTE}"
    elif uncertain:
        why = f"ssl_policy could not be verified as TLS 1.2+ {WORST_CASE_NOTE}"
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
        )
    )


def _check_missing_lb_policy(
    graph: _Graph, node: NodeRecord, meta: RuleMeta, out: list[Finding]
) -> None:
    choices = graph.resolve_choices(node, node.attrs.get("protocol"))
    if not _protocol_requires_tls(choices):
        return
    uncertain = _uncertain_choices(choices) or any(
        not isinstance(choice, str) for choice in choices
    )
    why = "HTTPS/TLS listener has no ssl_policy"
    if uncertain:
        why = f"{why} {WORST_CASE_NOTE}"
        graph.note_unknown(node, "protocol unresolved")
    out.append(
        _finding(
            meta,
            node.id,
            [_hop(node, why, graph.line_for_attr(node, "ssl_policy"))],
        )
    )


def _cloudfront_policy(node: NodeRecord) -> str | None:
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
            if isinstance(candidate, str):
                return candidate
    return None


def _check_cloudfront(
    graph: _Graph, node: NodeRecord, meta: RuleMeta, out: list[Finding]
) -> None:
    policy = _cloudfront_policy(node)
    if policy is None:
        return
    if "${" in policy:
        graph.note_unknown(node, "ssl policy unresolved")
        return
    if _tls_policy_allowed(policy, CLOUDFRONT_TLS_PATTERNS):
        return
    out.append(
        _finding(
            meta,
            node.id,
            [
                _hop(
                    node,
                    f"CloudFront minimum_protocol_version {policy} is below TLS 1.2",
                    graph.line_for_attr(node, "viewer_certificate"),
                )
            ],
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
        _bucket_binding_matches,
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


def _kms_public_action(statement: iam.Statement) -> bool:
    return any(
        action == "*" or action.lower().startswith("kms:")
        for action in statement.actions
    )


def _rule_hrd008(graph: _Graph, meta: RuleMeta, out: list[Finding]) -> None:
    for key in graph.resources("aws_kms_key"):
        for statement in graph.statements(key.id):
            if statement.effect != "Allow":
                continue
            if restricting_conditions(statement):
                continue
            if not _kms_public_action(statement):
                continue
            if not _principal_allows_public(statement.principals):
                continue
            out.append(
                _finding(
                    meta,
                    key.id,
                    [
                        Hop(
                            key.id,
                            statement.file,
                            statement.line,
                            "KMS key policy grants kms action to principal *",
                        )
                    ],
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


def render_markdown(result: ExposureResult) -> str:
    lines = ["# Exposure", ""]
    if not result.findings:
        lines.extend(["No findings.", ""])
    for finding in result.findings:
        lines.extend(
            [
                f"## {safe_inline(finding.rule_id)} "
                f"[{safe_inline(finding.severity)}] {safe_inline(finding.title)}",
                "",
                f"- anchor: `{safe_inline(finding.anchor)}`",
                f"- remediation: {safe_inline(finding.remediation)}",
                "- path:",
            ]
        )
        for hop in finding.path:
            lines.append(
                f"  - `{safe_inline(hop.node)}` "
                f"{safe_inline(hop.file)}:{hop.line} — {safe_inline(hop.why)}"
            )
        lines.append("")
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
        "properties": {"anchor": finding.anchor, "severity": finding.severity},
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
