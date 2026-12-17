"""Typed mitigation verifier for exposure findings."""

from __future__ import annotations

from collections.abc import Callable
import re
from typing import Any

from infragraph_slicer import iam, values
from infragraph_slicer.store import NodeRecord


def _hop(node: NodeRecord, line: int, why: str) -> Any:
    from infragraph_slicer.exposure import Hop
    return Hop(node.id, node.file, max(1, line), why)


def _as_dicts(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [entry for item in value for entry in _as_dicts(item)]
    return []


def _literal(value: Any, expected: str) -> bool:
    return (isinstance(value, str) and "${" not in value
            and value.strip().lower() == expected)


def _literal_truth(value: Any) -> bool:
    return value is True or _literal(value, "true")


def _unresolved(statement: iam.Statement) -> bool:
    return any((
        statement.possible, statement.effect_unknown, statement.actions_unknown,
        statement.not_actions_unknown, statement.resources_unknown,
        statement.not_resources_unknown, statement.principals_unknown,
        statement.not_principals_unknown, statement.conditions_unknown,
    ))


def _wildcard_principal(s: iam.Statement) -> bool:
    return any(pt in ("*", "AWS") and pid == "*" for pt, pid in s.principals)


def _service_principal(s: iam.Statement) -> bool:
    return any(str(pt).strip().lower() == "service" for pt, _ in s.principals)


def _actions_literal(s: iam.Statement, matches: tuple[str, ...]) -> bool:
    if s.actions_unknown or s.not_actions or s.not_actions_unknown:
        return True
    return any(a.strip().lower() in matches for a in s.actions)


def _assume_allow(statement: iam.Statement) -> bool:
    return _actions_literal(statement, ("sts:assumerole", "*", "*:*"))


def _wildcard_action(statement: iam.Statement) -> bool:
    if (statement.actions_unknown or statement.not_actions
            or statement.not_actions_unknown):
        return True
    for action in statement.actions:
        lowered = action.strip().lower()
        if lowered in ("*", "*:*") or lowered.endswith(":*"):
            return True
    return False


def _wildcard_resource(s: iam.Statement) -> bool:
    if s.resources_unknown or s.not_resources or s.not_resources_unknown:
        return True
    return any(resource.strip() == "*" for resource in s.resources)


def _risky_exp004(statement: iam.Statement) -> bool:
    return _wildcard_action(statement) and _wildcard_resource(statement)


def _risky_exp005(statement: iam.Statement) -> bool:
    matches = ("*", "*:*", "iam:*", "iam:passrole")
    return _actions_literal(statement, matches) and _wildcard_resource(statement)


def _public_allow(statement: iam.Statement) -> bool:
    return (_wildcard_principal(statement) or _service_principal(statement)
            or statement.principals_unknown)


def _risky_principal_allow(statement: iam.Statement) -> bool:
    return _wildcard_principal(statement) or statement.principals_unknown


_RISKY_ALLOW: dict[str, Callable[[iam.Statement], bool]] = {
    "EXP002": _public_allow, "EXP003": _assume_allow, "EXP006": _assume_allow,
    "EXP004": _risky_exp004, "EXP005": _risky_exp005,
    "HRD008": _risky_principal_allow,
}


def _risky_allow(rule_id: str, statement: iam.Statement) -> bool:
    if not (statement.effect_unknown or statement.effect == "Allow"):
        return False
    check = _RISKY_ALLOW.get(rule_id)
    return check is not None and check(statement)


def _principal_covered(deny: iam.Statement, allow: iam.Statement) -> bool:
    if any((deny.not_principals, deny.not_principal_arns,
            deny.not_principals_unknown, deny.account_arns,
            deny.principals_unknown)):
        return False
    if not deny.principals:  # identity policy: both apply to the attached principal
        return not allow.principals and not allow.principals_unknown
    principals = set(deny.principals)
    if principals in ({("*", "*")}, {("AWS", "*")}):
        return True
    if allow.principals_unknown or not allow.principals:
        return False
    return principals == set(allow.principals)


def _risky_actions(rule_id: str, allow: iam.Statement) -> list[str] | None:
    if rule_id in ("EXP003", "EXP006"):
        return ["sts:AssumeRole"]
    if allow.actions_unknown or allow.not_actions or allow.not_actions_unknown:
        return None
    return list(allow.actions) or ["*"]


def _action_covered(action: str, patterns: list[str]) -> bool:
    lowered = action.strip().lower()
    if "*" in patterns or lowered in patterns:
        return True
    if lowered in ("*", "*:*") or ":" not in lowered:
        return False
    return f"{lowered.split(':', 1)[0]}:*" in patterns


def _actions_covered(rule_id: str, deny: iam.Statement, allow: iam.Statement) -> bool:
    if (deny.actions_unknown or deny.not_actions
            or deny.not_actions_unknown or not deny.actions):
        return False
    actions = _risky_actions(rule_id, allow)
    if not actions:
        return False
    patterns = [item.strip().lower() for item in deny.actions]
    return all(_action_covered(action, patterns) for action in actions)


def _resources_covered(
    rule_id: str, deny: iam.Statement, allow: iam.Statement
) -> bool:
    if any((deny.resources_unknown, deny.not_resources,
            deny.not_resources_unknown)):
        return False
    deny_resources = {item.strip() for item in deny.resources}
    if "*" in deny_resources:
        return True
    if any((allow.resources_unknown, allow.not_resources,
            allow.not_resources_unknown)):
        return False
    allow_resources = {item.strip() for item in allow.resources}
    if not deny_resources:
        return rule_id in ("EXP003", "EXP006") and not allow_resources
    if not allow_resources:
        return False
    return allow_resources <= deny_resources


def _deny_shape_ok(deny: iam.Statement) -> bool:
    if deny.effect_unknown or deny.effect != "Deny":
        return False
    if deny.conditions or deny.conditions_unknown:
        return False
    return not (deny.not_principals or deny.not_principal_arns
                or deny.not_actions or deny.not_resources)


def _covers(rule_id: str, deny: iam.Statement, allow: iam.Statement) -> bool:
    if deny is allow or _unresolved(deny) or not _deny_shape_ok(deny):
        return False
    if not _principal_covered(deny, allow):
        return False
    if not _actions_covered(rule_id, deny, allow):
        return False
    return _resources_covered(rule_id, deny, allow)


def _anchor_label(finding: Any, node: NodeRecord) -> str | None:
    if not finding.anchor.startswith(node.id + "["):
        return None
    label = finding.anchor[len(node.id):].strip("[]").strip()
    return label[1:-1] if label.startswith('"') and label.endswith('"') else label


def _finding_instance_sets(
    graph: Any, node: NodeRecord, finding: Any
) -> list[list[iam.Statement]]:
    sets = graph.instance_statement_sets(node)
    label = _anchor_label(finding, node)
    if label is None:
        return [statements for _label, statements in sets]
    selected = [statements for set_label, statements in sets
                if set_label == label]
    return selected or [statements for _label, statements in sets]


def _deny_for_allow(
    rule_id: str, statements: list[iam.Statement], allow: iam.Statement
) -> iam.Statement | None:
    return next(
        (statement for statement in statements
         if _covers(rule_id, statement, allow)),
        None,
    )


def _p2_deny_for_sets(graph: Any, node: NodeRecord, finding: Any) -> Any | None:
    rule_id = finding.rule_id
    chosen: iam.Statement | None = None
    for statements in _finding_instance_sets(graph, node, finding):
        allows = [s for s in statements if _risky_allow(rule_id, s)]
        if not allows:
            return None
        denies = [_deny_for_allow(rule_id, statements, allow) for allow in allows]
        if any(deny is None for deny in denies):
            return None
        chosen = chosen or next((deny for deny in denies if deny is not None), None)
    if chosen is None:
        return None
    source = graph.by_id.get(chosen.source_node) or node
    why = "unconditional same-document Deny covers the risky Allow"
    return _hop(source, chosen.line, why)


def _p2_same_document_deny(graph: Any, finding: Any) -> Any | None:
    if finding.rule_id not in _RISKY_ALLOW or not finding.path:
        return None
    node = graph.by_id.get(finding.path[0].node)
    if node is None:
        return None
    return _p2_deny_for_sets(graph, node, finding)


def _bucket_pab_target(graph: Any, finding: Any) -> tuple[NodeRecord, str] | None:
    if finding.rule_id != "EXP002" or not finding.path:
        return None
    policy = graph.by_id.get(finding.path[0].node)
    if policy is None or policy.type != "aws_s3_bucket_policy":
        return None
    # PAB only neutralises wildcard principals; service or unknown grants survive it.
    if not all(_wildcard_principal(s) and not _service_principal(s) and not s.principals_unknown
               for _label, stmts in graph.instance_statement_sets(policy)
               for s in stmts if _risky_allow("EXP002", s)):
        return None
    targets = [target for target in graph.resolved_targets(policy, ("bucket",))
               if target.type == "aws_s3_bucket"]
    if len(targets) != 1:
        return None
    bucket = targets[0]
    if finding.anchor.startswith(bucket.id + "["):
        label = finding.anchor[len(bucket.id):].strip("[]").strip().strip('"')
        return bucket, label
    return bucket, ""


def _pab_literal(config: NodeRecord) -> bool:
    return (_literal_truth(config.attrs.get("block_public_policy"))
            and _literal_truth(config.attrs.get("restrict_public_buckets")))


def _matching_pab(graph: Any, bucket: NodeRecord, label: str) -> NodeRecord | None:
    from infragraph_slicer.exposure import _bucket_config_bindings
    buckets = {bucket.id: (bucket, [name for name, _ in graph.instance_nodes(bucket)])}
    for config in graph.resources("aws_s3_bucket_public_access_block"):
        if not _pab_literal(config):
            continue
        definite, maybe = _bucket_config_bindings(graph, config, buckets)
        if definite == {(bucket.id, label)} and not maybe:
            return config
    return None


def _p3_bucket_pab(graph: Any, finding: Any) -> Any | None:
    target = _bucket_pab_target(graph, finding)
    if target is None:
        return None
    config = _matching_pab(graph, *target)
    if config is None:
        return None
    why = "bound public access block blocks public policies and restricts public buckets"
    return _hop(config, graph.line_for_attr(config, "block_public_policy"), why)


def _options_disabled(variant: NodeRecord, allow_missing: bool) -> bool:
    options = _as_dicts(variant.attrs.get("metadata_options"))
    if not options:
        return allow_missing
    return all(_literal(option.get("http_endpoint"), "disabled")
               for option in options)


def _template_disabled(graph: Any, template: NodeRecord) -> bool:
    variants = graph.instance_nodes(template)
    return bool(variants) and all(
        _options_disabled(variant, False) for _label, variant in variants)


def _literal_version(version: Any) -> bool:
    # Only $Latest is the version the template's current HCL describes.
    return version == "$Latest"


def _template_for_instance(graph: Any, variant: NodeRecord) -> NodeRecord | None:
    blocks = _as_dicts(variant.attrs.get("launch_template"))
    if len(blocks) != 1:
        return None
    block = blocks[0]
    if not _literal_version(block.get("version")):
        return None
    targets: dict[str, NodeRecord] = {}
    for attr in ("id", "name"):
        raw = block.get(attr)
        if raw is None:
            continue
        for target in graph.resolved_refs(variant, raw):
            if target.type == "aws_launch_template":
                targets[target.id] = target
    return next(iter(targets.values())) if len(targets) == 1 else None


def _variant_disabled(
    graph: Any, variant: NodeRecord
) -> tuple[bool, NodeRecord | None]:
    if _as_dicts(variant.attrs.get("metadata_options")):
        return _options_disabled(variant, False), None
    template = _template_for_instance(graph, variant)
    if template is None or not _template_disabled(graph, template):
        return False, None
    return True, template


def _instance_disabled(
    graph: Any, node: NodeRecord
) -> tuple[bool, NodeRecord | None]:
    variants = graph.instance_nodes(node)
    template_found: NodeRecord | None = None
    for _label, variant in variants:
        covered, template = _variant_disabled(graph, variant)
        if not covered:
            return False, None
        template_found = template or template_found
    return bool(variants), template_found


def _p4_imds_disabled(graph: Any, finding: Any) -> Any | None:
    if finding.rule_id != "HRD004":
        return None
    node = graph.by_id.get(finding.anchor)
    if node is None and finding.path:
        node = graph.by_id.get(finding.path[-1].node)
    if node is None or node.type not in ("aws_instance", "aws_launch_template"):
        return None
    if node.type == "aws_launch_template":
        if not _template_disabled(graph, node):
            return None
        target = node
    else:
        covered, template = _instance_disabled(graph, node)
        if not covered:
            return None
        target = template or node
    why = "metadata_options.http_endpoint is literally disabled"
    return _hop(target, graph.line_for_attr(target, "metadata_options"), why)


_P5_RULES = frozenset({"EXP002", "EXP006", "HRD008"})
_P5_OPERATORS = frozenset({"StringEquals", "ArnEquals"})
_P5_KEYS = frozenset({
    "aws:principalorgid", "aws:principalaccount", "aws:sourceaccount",
    "aws:sourceorgid", "aws:sourcevpce", "aws:sourcearn",
})
_P5_PATTERNS = {
    "aws:principalorgid": re.compile(r"o-[a-z0-9]{10,32}"),
    "aws:sourceorgid": re.compile(r"o-[a-z0-9]{10,32}"),
    "aws:principalaccount": re.compile(r"\d{12}"),
    "aws:sourceaccount": re.compile(r"\d{12}"),
    "aws:sourcevpce": re.compile(r"vpce-[0-9a-f]{8,17}"),
}
_P5_ACCOUNT = re.compile(r"\d{12}")


def _p5_entries(statement: iam.Statement) -> list[tuple[str, str, Any]]:
    entries: list[tuple[str, str, Any]] = []
    for outer, inner in statement.conditions.items():
        if not isinstance(inner, dict):
            continue
        outer_text = str(outer)
        if iam._base_operator(outer_text) in iam.KNOWN_CONDITION_OPERATORS:
            for key, value in inner.items():
                entries.append((outer_text, str(key), value))
        else:
            for operator, value in inner.items():
                entries.append((str(operator), outer_text, value))
    return entries


def _p5_literal_arn(value: Any) -> bool:
    if not isinstance(value, str) or any(ch in value for ch in ("${", "*", "?")):
        return False
    parts = value.split(":")
    return (len(parts) >= 6 and parts[0] == "arn"
            and _P5_ACCOUNT.fullmatch(parts[4]) is not None)


def _p5_pin_value(key: str, value: Any) -> str | None:
    if key == "aws:sourcearn" and isinstance(value, values.ManagedRef):
        return value.node_id if value.attr == "arn" else None
    if not isinstance(value, str):
        return None
    pattern = _P5_PATTERNS.get(key)
    if pattern is not None:
        return value if pattern.fullmatch(value) else None
    if key == "aws:sourcearn":
        return value if _p5_literal_arn(value) else None
    return None


def _p5_pin(statement: iam.Statement) -> tuple[str, str] | None:
    for operator, key, raw in _p5_entries(statement):
        if operator not in _P5_OPERATORS:
            continue
        lowered = key.strip().lower()
        if lowered not in _P5_KEYS:
            continue
        items = raw if isinstance(raw, list) else [raw]
        if not items:
            continue
        shown = [_p5_pin_value(lowered, item) for item in items]
        if any(value is None for value in shown):
            continue
        return key, ", ".join(value for value in shown if value is not None)
    return None


def _p5_statement_pin(statement: iam.Statement) -> tuple[str, str] | None:
    if any((statement.not_principals, statement.not_principal_arns,
            statement.not_principals_unknown, statement.principals_unknown)):
        return None
    return _p5_pin(statement)


def _p5_chosen(
    graph: Any, node: NodeRecord, finding: Any
) -> tuple[iam.Statement, str, str] | None:
    chosen: tuple[iam.Statement, str, str] | None = None
    for statements in _finding_instance_sets(graph, node, finding):
        for statement in statements:
            if not _risky_allow(finding.rule_id, statement):
                continue
            pin = _p5_statement_pin(statement)
            if pin is None:
                return None
            chosen = chosen or (statement, pin[0], pin[1])
    return chosen


def _p5_condition_pin(graph: Any, finding: Any) -> Any | None:
    if finding.rule_id not in _P5_RULES or not finding.path:
        return None
    node = graph.by_id.get(finding.path[0].node)
    if node is None:
        return None
    chosen = _p5_chosen(graph, node, finding)
    if chosen is None:
        return None
    statement, key, value = chosen
    source = graph.by_id.get(statement.source_node) or node
    return _hop(source, statement.line, f"Allow pinned by {key} to {value}")


def mitigate(graph: Any, finding: Any) -> Any | None:
    return (
        _p2_same_document_deny(graph, finding)
        or _p3_bucket_pab(graph, finding)
        or _p4_imds_disabled(graph, finding)
        or _p5_condition_pin(graph, finding)
    )
