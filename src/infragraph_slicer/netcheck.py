"""CIDR classification and normalized ingress-rule extraction."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any, Iterable, Literal, Protocol

from infragraph_slicer import values
from infragraph_slicer.refs import extract_refs
from infragraph_slicer.safe_text import safe_inline
from infragraph_slicer.store import NodeRecord

CidrClass = Literal["internet", "public", "private", "unknown"]
CLASS_ORDER: dict[str, int] = {
    "unknown": 0,
    "private": 1,
    "public": 2,
    "internet": 3,
}
SG_TYPES = frozenset({"aws_security_group", "aws_default_security_group"})
PRIVATE_V4_NETWORKS = tuple(
    ipaddress.IPv4Network(value)
    for value in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
    )
)
PRIVATE_V6_NETWORKS = tuple(
    ipaddress.IPv6Network(value)
    for value in ("fc00::/7", "fe80::/10", "::1/128")
)
INLINE_CIDR_ATTRS = ("cidr_blocks", "ipv6_cidr_blocks")
RULE_CIDR_ATTRS = ("cidr_ipv4", "cidr_ipv6")


class GraphLike(Protocol):
    nodes: list[NodeRecord]
    by_id: dict[str, NodeRecord]

    def resolved_targets(
        self, node: NodeRecord, attrs: tuple[str, ...]
    ) -> list[NodeRecord]: ...

    def line_for_attr(self, node: NodeRecord, attr: str) -> int: ...

    def resolve_value(
        self, node: NodeRecord, value: Any, env: dict[str, Any] | None = None
    ) -> values.Resolution: ...


@dataclass(frozen=True)
class IngressRule:
    sg: str
    source: str
    file: str
    line: int
    from_port: int | None
    to_port: int | None
    protocol: str
    cidrs: tuple[str, ...]
    cls: CidrClass
    value_source: str = ""
    sg_resolved: bool = True
    instance: str = ""
    sg_instance: str = ""
    unresolved_attr: str = ""
    unresolved_reason: str = ""
    unresolved_value: str = ""
    possible: bool = False
    possible_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "sg": self.sg,
            "sg_resolved": self.sg_resolved,
            "source": self.source,
            "file": self.file,
            "line": self.line,
            "from_port": self.from_port,
            "to_port": self.to_port,
            "protocol": self.protocol,
            "cidrs": list(self.cidrs),
            "cls": self.cls,
            "value_source": self.value_source,
        }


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


def _port(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def _parse_network(
    value: Any,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or "${" in text:
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _in_private_space(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> bool:
    if isinstance(network, ipaddress.IPv4Network):
        return any(network.subnet_of(net) for net in PRIVATE_V4_NETWORKS)
    return any(network.subnet_of(net) for net in PRIVATE_V6_NETWORKS)


def classify_cidr(value: Any) -> CidrClass:
    network = _parse_network(value)
    if network is None:
        return "unknown"
    if network.prefixlen <= 1:
        return "internet"
    if _in_private_space(network):
        return "private"
    return "public"


def _rule_class(cidrs: tuple[str, ...]) -> CidrClass:
    if not cidrs:
        return "unknown"
    classes: list[CidrClass] = [classify_cidr(cidr) for cidr in cidrs]
    return max(classes, key=lambda item: CLASS_ORDER[item])


def is_broad_public(value: Any, max_prefix: int = 16) -> bool:
    if classify_cidr(value) != "public":
        return False
    network = _parse_network(value)
    return network is not None and network.prefixlen <= max_prefix


def _resolve_value(
    graph: GraphLike,
    node: NodeRecord,
    value: Any,
    env: dict[str, Any] | None = None,
) -> values.Resolution:
    resolver = getattr(graph, "resolve_value", None)
    if not callable(resolver):
        return values.resolved(value)
    result = resolver(node, value, env)
    if isinstance(result, values.Resolution):
        return result
    return values.resolved(result)


def _resolve_single(
    graph: GraphLike, node: NodeRecord, value: Any
) -> Any:
    result = _resolve_value(graph, node, value)
    if result.unresolved or len(result.values) != 1:
        return None
    return result.values[0]


def _flatten_scalars(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple)):
        out: list[Any] = []
        for item in value:
            out.extend(_flatten_scalars(item))
        return out
    if isinstance(value, bool):
        return []
    if isinstance(value, (str, int, float)):
        return [value]
    return []


def _cidr_entries(
    graph: GraphLike,
    node: NodeRecord,
    container: dict[str, Any],
    attrs: tuple[str, ...],
) -> tuple[
    list[tuple[str, str]],
    tuple[str, str] | None,
    str,
]:
    entries: list[tuple[str, str]] = []
    unresolved: tuple[str, str] | None = None
    possible_reason = ""
    for attr in attrs:
        if attr not in container:
            continue
        result = _resolve_value(graph, node, container[attr])
        if result.unresolved:
            why = result.describe(container[attr])
            unresolved = unresolved or (attr, why)
            possible_reason = possible_reason or why
            continue
        if len(result.values) > 1:
            possible_reason = possible_reason or "multiple candidates"
        for candidate in result.values:
            for value in _flatten_scalars(candidate):
                entries.append((attr, str(value)))
    return entries, unresolved, possible_reason


def _ref_targets(graph: GraphLike, node: NodeRecord, value: Any) -> list[NodeRecord]:
    resolver = getattr(graph, "resolved_refs", None)
    if callable(resolver):
        result = resolver(node, value)
        if isinstance(result, list):
            return [item for item in result if isinstance(item, NodeRecord)]
    out: list[NodeRecord] = []
    for ref in extract_refs(value):
        target = graph.by_id.get(values.qualified_ref(ref, node.module_path))
        if target is not None and all(t.id != target.id for t in out):
            out.append(target)
    return out


def _prefix_entry_sources(
    graph: GraphLike, target: NodeRecord
) -> list[tuple[NodeRecord, Any]]:
    entries = _as_dicts(target.attrs.get("entry")) + _as_dicts(
        target.attrs.get("entries")
    )
    sources: list[tuple[NodeRecord, Any]] = [
        (target, entry.get("cidr") if isinstance(entry, dict) else entry)
        for entry in entries
    ]
    for node in graph.nodes:
        if node.kind != "resource":
            continue
        if node.type != "aws_ec2_managed_prefix_list_entry":
            continue
        targets = _ref_targets(graph, node, node.attrs.get("prefix_list_id"))
        if any(item.id == target.id for item in targets):
            sources.append((node, node.attrs.get("cidr")))
    return sources


def _prefix_list_cidrs(graph: GraphLike, target: NodeRecord) -> tuple[list[str], str]:
    cidrs: list[str] = []
    for node, raw in _prefix_entry_sources(graph, target):
        result = _resolve_value(graph, node, raw)
        if result.unresolved:
            return [], "prefix list entry unresolved"
        for candidate in result.values:
            cidrs.extend(str(value) for value in _flatten_scalars(candidate))
    return (cidrs, "") if cidrs else ([], "prefix list has no entries")


def _prefix_ref_outcome(
    graph: GraphLike, node: NodeRecord, item: Any
) -> tuple[list[str], bool, str]:
    targets = _ref_targets(graph, node, item)
    prefixes = [
        t for t in targets
        if t.kind == "resource" and t.type == "aws_ec2_managed_prefix_list"
    ]
    if not prefixes:
        why = (
            "prefix list is not managed in this stack" if targets
            else "prefix list reference unresolved"
        )
        return [], True, why
    cidrs: list[str] = []
    for target in prefixes:
        found, reason = _prefix_list_cidrs(graph, target)
        if reason:
            return [], True, f"{reason} ({target.id})"
        cidrs.extend(found)
    return cidrs, False, ""


def _prefix_outcome(
    graph: GraphLike, node: NodeRecord, item: Any
) -> tuple[list[str], bool, str]:
    if extract_refs(item):
        return _prefix_ref_outcome(graph, node, item)
    result = _resolve_value(graph, node, item)
    strings: list[str] = []
    if not result.unresolved:
        for candidate in result.values:
            strings.extend(str(value) for value in _flatten_scalars(candidate))
    if not strings:
        return [], True, f"prefix list {safe_inline(item, 80)} is unresolved"
    text = strings[0]
    kind = "not resolved in" if text.startswith("pl-") else "not managed in"
    return [], True, f"prefix list {text} is {kind} this stack"


def _prefix_items(
    graph: GraphLike, node: NodeRecord, container: dict[str, Any], attrs: tuple[str, ...]
) -> list[tuple[str, Any, list[str], bool, str]]:
    out: list[tuple[str, Any, list[str], bool, str]] = []
    for attr in attrs:
        if attr not in container:
            continue
        raw = container[attr]
        for item in _as_list(raw):
            cidrs, possible, reason = _prefix_outcome(graph, node, item)
            out.append((attr, raw, cidrs, possible, reason))
    return out


def _value_source(
    graph: GraphLike, node: NodeRecord, attrs: tuple[str, ...], instance: str = ""
) -> str:
    resolver = getattr(graph, "value_source_for_instance", None)
    if callable(resolver):
        return str(resolver(node, attrs, instance))
    resolver = getattr(graph, "value_source_for", None)
    if not callable(resolver):
        return ""
    return str(resolver(node, attrs))


def _node_variants(
    graph: GraphLike, node: NodeRecord
) -> list[tuple[str, NodeRecord]]:
    resolver = getattr(graph, "instance_nodes", None)
    if callable(resolver):
        raw = resolver(node)
        variants: list[tuple[str, NodeRecord]] = []
        if isinstance(raw, list):
            for item in raw:
                if (
                    isinstance(item, tuple)
                    and len(item) == 2
                    and isinstance(item[1], NodeRecord)
                ):
                    variants.append((str(item[0]), item[1]))
            if variants or not raw:
                return variants
    return [("", node)]


def _rule_best_attr(
    entries: list[tuple[str, str]],
    unresolved: tuple[str, str] | None,
) -> str:
    if not entries:
        return unresolved[0] if unresolved else ""
    return max(
        entries, key=lambda entry: CLASS_ORDER[classify_cidr(entry[1])]
    )[0]


def _rule_possible_reason(
    container: dict[str, Any],
    unresolved: tuple[str, str] | None,
    candidate_reason: str,
    possible_reason: str,
) -> str:
    marker = str(container.get("__ig_possible__", ""))
    if possible_reason:
        return possible_reason
    if marker:
        return marker
    if candidate_reason:
        return candidate_reason
    return unresolved[1] if unresolved else ""


def _apply_prefix_items(
    entries: list[tuple[str, str]],
    unresolved: tuple[str, str] | None,
    prefix_items: list[tuple[str, Any, list[str], bool, str]],
) -> tuple[tuple[str, str] | None, str]:
    prefix_reason = ""
    for attr, _raw, prefix_cidrs, possible, reason in prefix_items:
        if possible:
            prefix_reason = prefix_reason or reason
            unresolved = unresolved or (attr, reason)
        else:
            entries.extend((attr, cidr) for cidr in prefix_cidrs)
    return unresolved, prefix_reason


def _make_rule(
    graph: GraphLike,
    *,
    sg_id: str,
    node: NodeRecord,
    container: dict[str, Any],
    cidr_attrs: tuple[str, ...],
    from_port: Any,
    to_port: Any,
    protocol: Any,
    sg_resolved: bool = True,
    instance: str = "",
    sg_instance: str = "",
    possible_reason: str = "",
    prefix_attrs: tuple[str, ...] = (),
) -> IngressRule | None:
    entries, unresolved, candidate_reason = _cidr_entries(
        graph, node, container, cidr_attrs
    )
    prefix_items = _prefix_items(graph, node, container, prefix_attrs)
    if not entries and unresolved is None and not prefix_items:
        return None
    unresolved, prefix_reason = _apply_prefix_items(
        entries, unresolved, prefix_items
    )
    cidrs = tuple(entry[1] for entry in entries)
    resolved_port = _port(_resolve_single(graph, node, from_port))
    resolved_to_port = _port(_resolve_single(graph, node, to_port))
    resolved_protocol = _resolve_single(graph, node, protocol)
    reason = _rule_possible_reason(
        container,
        unresolved,
        candidate_reason,
        possible_reason or prefix_reason,
    )
    value_attrs = cidr_attrs + prefix_attrs
    return IngressRule(
        sg=sg_id,
        source=node.id,
        file=node.file,
        line=graph.line_for_attr(
            node, _rule_best_attr(entries, unresolved)
        ),
        from_port=resolved_port,
        to_port=resolved_to_port,
        protocol=str(resolved_protocol) if resolved_protocol is not None else "",
        cidrs=cidrs,
        cls=_rule_class(cidrs),
        value_source=_value_source(graph, node, value_attrs, instance),
        sg_resolved=sg_resolved,
        instance=instance,
        sg_instance=sg_instance,
        unresolved_attr=unresolved[0] if unresolved else "",
        unresolved_reason=str(unresolved[1]) if unresolved else "",
        unresolved_value=(
            str(container.get(unresolved[0], "")) if unresolved else ""
        ),
        possible=bool(reason),
        possible_reason=reason,
    )


def _inline_rules(graph: GraphLike, node: NodeRecord) -> list[IngressRule]:
    rules: list[IngressRule] = []
    for instance, variant in _node_variants(graph, node):
        containers = _as_dicts(variant.attrs.get("ingress"))
        for block in _as_dicts(variant.attrs.get("inline_rules")):
            containers += _as_dicts(block.get("ingress"))
        for container in containers:
            rule = _make_rule(
                graph,
                sg_id=node.id,
                node=variant,
                container=container,
                cidr_attrs=INLINE_CIDR_ATTRS,
                from_port=container.get("from_port"),
                to_port=container.get("to_port"),
                protocol=container.get(
                    "protocol", container.get("ip_protocol")
                ),
                instance=instance,
                sg_instance=instance,
                possible_reason=str(variant.attrs.get("__ig_possible__", "")),
                prefix_attrs=("prefix_list_ids",),
            )
            if rule is not None:
                rules.append(rule)
    return rules


def _target_sg_instance(
    graph: GraphLike,
    target: NodeRecord,
    variant: NodeRecord,
    rule_instance: str,
) -> str:
    variants = _node_variants(graph, target)
    if len(variants) <= 1:
        return ""
    labels = [label for label, _node in variants]
    raw = variant.attrs.get("security_group_id")
    if isinstance(raw, str):
        for label in labels:
            if f"[{label}]" in raw:
                return label
    if rule_instance in labels:
        return rule_instance
    return ""


def _standalone_rules_for(
    graph: GraphLike,
    node: NodeRecord,
    variant: NodeRecord,
    instance: str,
    cidr_attrs: tuple[str, ...],
    protocol_attrs: tuple[str, ...],
    prefix_attrs: tuple[str, ...] = (),
) -> list[IngressRule]:
    protocol = next(
        (variant.attrs[a] for a in protocol_attrs if a in variant.attrs), None
    )
    targets = graph.resolved_targets(variant, ("security_group_id",))
    keys: list[tuple[str, bool, str]] = [
        (target.id, True, _target_sg_instance(graph, target, variant, instance))
        for target in targets
        if target.kind == "resource" and target.type in SG_TYPES
    ]
    keys.extend(
        (f"data:{target.id}", False, "")
        for target in targets
        if target.kind == "data"
    )
    if not keys:
        result = _resolve_value(
            graph, variant, variant.attrs.get("security_group_id")
        )
        strings = [
            item
            for item in result.values
            if isinstance(item, str) and item
        ]
        if result.unresolved or not strings:
            keys = [(f"unresolved:{node.id}", False, "")]
        else:
            keys = [(f"external:{item}", False, "") for item in strings]
    rules: list[IngressRule] = []
    for sg_id, sg_resolved, sg_instance in keys:
        rule = _make_rule(
            graph,
            sg_id=sg_id,
            sg_resolved=sg_resolved,
            node=variant,
            container=variant.attrs,
            cidr_attrs=cidr_attrs,
            from_port=variant.attrs.get("from_port"),
            to_port=variant.attrs.get("to_port"),
            protocol=protocol,
            instance=instance,
            sg_instance=sg_instance,
            possible_reason=str(variant.attrs.get("__ig_possible__", "")),
            prefix_attrs=prefix_attrs,
        )
        if rule is not None:
            rules.append(rule)
    return rules


def _standalone_rules(
    graph: GraphLike,
    node: NodeRecord,
    cidr_attrs: tuple[str, ...],
    protocol_attrs: tuple[str, ...],
    prefix_attrs: tuple[str, ...] = (),
) -> list[IngressRule]:
    rules: list[IngressRule] = []
    for instance, variant in _node_variants(graph, node):
        rules.extend(
            _standalone_rules_for(
                graph,
                node,
                variant,
                instance,
                cidr_attrs,
                protocol_attrs,
                prefix_attrs,
            )
        )
    return rules


def _is_ingress_rule_resource(node: NodeRecord) -> bool:
    if node.type == "aws_vpc_security_group_ingress_rule":
        return True
    return (
        node.type == "aws_security_group_rule"
        and str(node.attrs.get("type", "")) == "ingress"
    )


def ingress_rules(graph: GraphLike) -> list[IngressRule]:
    rules: list[IngressRule] = []
    for node in graph.nodes:
        if node.kind != "resource":
            continue
        if node.type in SG_TYPES:
            rules.extend(_inline_rules(graph, node))
        elif _is_ingress_rule_resource(node):
            vpc_rule = node.type == "aws_vpc_security_group_ingress_rule"
            cidr_attrs = RULE_CIDR_ATTRS if vpc_rule else INLINE_CIDR_ATTRS
            prefix_attrs = (
                ("prefix_list_id",) if vpc_rule else ("prefix_list_ids",)
            )
            rules.extend(
                _standalone_rules(
                    graph,
                    node,
                    cidr_attrs,
                    ("ip_protocol", "protocol"),
                    prefix_attrs,
                )
            )
    return rules


def _family_networks(
    cidrs: Iterable[Any], version: int
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for value in cidrs:
        network = _parse_network(value)
        if network is not None and network.version == version:
            networks.append(network)
    return networks


def _collapse_covers_all(networks: list[Any]) -> bool:
    if not networks:
        return False
    collapsed = list(ipaddress.collapse_addresses(networks))
    return len(collapsed) == 1 and collapsed[0].prefixlen == 0


def union_is_internet(cidrs: Iterable[Any]) -> bool:
    values = list(cidrs)
    for version in (4, 6):
        if _collapse_covers_all(_family_networks(values, version)):
            return True
    return False
