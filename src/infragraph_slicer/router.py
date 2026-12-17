"""Map a natural-language task to candidate anchors and a recommended command."""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from infragraph_slicer import store, values
from infragraph_slicer.slicer import _Node
from infragraph_slicer.safe_text import safe_inline, safe_json_dumps

_WORD_RE = re.compile(r"[a-z0-9]+")

STOP_WORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "can",
        "does",
        "do",
        "for",
        "from",
        "i",
        "if",
        "in",
        "into",
        "is",
        "it",
        "my",
        "of",
        "on",
        "or",
        "our",
        "should",
        "that",
        "the",
        "this",
        "to",
        "we",
        "what",
        "who",
        "with",
    }
)

SYNONYMS: dict[str, tuple[str, ...]] = {
    "database": ("aws_db_instance", "aws_rds_cluster"),
    "db": ("aws_db_instance", "aws_rds_cluster"),
    "postgres": ("aws_db_instance", "aws_rds_cluster"),
    "mysql": ("aws_db_instance", "aws_rds_cluster"),
    "bucket": ("aws_s3_bucket*",),
    "s3": ("aws_s3_bucket*",),
    "firewall": ("aws_security_group",),
    "ingress": ("aws_security_group",),
    "port": ("aws_security_group",),
    "sg": ("aws_security_group",),
    "role": ("aws_iam_*",),
    "policy": ("aws_iam_*",),
    "permission": ("aws_iam_*",),
    "permissions": ("aws_iam_*",),
    "iam": ("aws_iam_*",),
    "assume": ("aws_iam_*",),
    "public": (
        "aws_security_group",
        "aws_s3_bucket_public_access_block",
        "aws_lb",
        "aws_internet_gateway",
    ),
    "internet": (
        "aws_security_group",
        "aws_s3_bucket_public_access_block",
        "aws_lb",
        "aws_internet_gateway",
    ),
    "exposed": (
        "aws_security_group",
        "aws_s3_bucket_public_access_block",
        "aws_lb",
        "aws_internet_gateway",
    ),
    "tls": ("aws_lb_listener", "aws_acm_certificate"),
    "ssl": ("aws_lb_listener", "aws_acm_certificate"),
    "https": ("aws_lb_listener", "aws_acm_certificate"),
    "cert": ("aws_lb_listener", "aws_acm_certificate"),
    "key": ("aws_kms_key",),
    "kms": ("aws_kms_key",),
    "encrypt": ("aws_kms_key",),
}

SECURITY_WORDS = (
    "expose",
    "public",
    "internet",
    "reach",
    "attack",
    "leak",
    "open",
    "wildcard",
    "least privilege",
    "harden",
    "secure",
    "vuln",
    "cve",
)

CHANGE_WORDS = (
    "change",
    "rename",
    "remove",
    "delete",
    "replace",
    "tighten",
    "upgrade",
)

SYNONYM_BOOST = 2.0


def _tokens(text: str) -> set[str]:
    out: set[str] = set()
    for word in _WORD_RE.findall(text.lower()):
        if word in STOP_WORDS:
            continue
        out.add(word)
        if len(word) > 3 and word.endswith("s"):
            out.add(word[:-1])
    return out


def _type_matches(node_type: str, pattern: str) -> bool:
    if pattern.endswith("*"):
        return node_type.startswith(pattern[:-1])
    return node_type == pattern


def _synonym_boost(node_type: str, keywords: set[str]) -> float:
    boost = 0.0
    for keyword in keywords:
        patterns = SYNONYMS.get(keyword, ())
        if any(_type_matches(node_type, pattern) for pattern in patterns):
            boost += SYNONYM_BOOST
    return boost


def _score_nodes(
    rows: list[dict[str, Any]], prompt_tokens: set[str]
) -> list[tuple[float, dict[str, Any]]]:
    keywords = {token for token in prompt_tokens if token in SYNONYMS}
    scored: list[tuple[float, dict[str, Any]]] = []
    for row in rows:
        node_tokens = _tokens(f"{row['id']} {row['type']} {row['name']}")
        score = float(len(prompt_tokens & node_tokens))
        score += _synonym_boost(str(row["type"]), keywords)
        if score > 0:
            scored.append((score, row))
    scored.sort(key=lambda item: (-item[0], str(item[1]["id"])))
    return scored


def _matched_words(prompt: str, words: tuple[str, ...]) -> list[str]:
    low = prompt.lower()
    tokens = set(_WORD_RE.findall(low))
    hits: list[str] = []
    for word in words:
        if " " in word:
            if word in low:
                hits.append(word)
        elif word in tokens:
            hits.append(word)
    return hits


def _anchor_payload(
    score: float,
    row: dict[str, Any],
    instances: list[str] | str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": str(row["id"]),
        "score": round(score, 2),
        "file": str(row["file"]),
        "line": int(row["start_line"]),
    }
    if instances is not None:
        payload["instances"] = instances
    return payload


def _node_record(row: dict[str, Any]) -> store.NodeRecord:
    node = _Node.from_row(row)
    return store.NodeRecord(
        id=node.id,
        kind=node.kind,
        type=node.type,
        name=node.name,
        module_path=node.module_path,
        file=node.file,
        start_line=node.start_line,
        end_line=node.end_line,
        attrs=node.attrs,
    )


def _anchor_instances(
    rows: list[dict[str, Any]], selected: list[dict[str, Any]]
) -> list[list[str] | str | None]:
    selected_records = [_node_record(row) for row in selected]
    if not any(
        "for_each" in record.attrs or "count" in record.attrs
        for record in selected_records
    ):
        return [None] * len(selected)
    records: dict[str, store.NodeRecord] = {}
    for row in rows:
        record = _node_record(row)
        records[record.id] = record
    resolver = values.ValueResolver(records)
    return [
        values.instance_labels(record, resolver) for record in selected_records
    ]


def route(conn: sqlite3.Connection, prompt: str, top_k: int = 5) -> dict[str, Any]:
    """Map a natural-language task to anchors and a recommended command."""
    rows = store.load_nodes(conn)
    prompt_tokens = _tokens(prompt)
    scored = _score_nodes(rows, prompt_tokens)
    selected = scored[:top_k]
    instances = _anchor_instances(rows, [row for _, row in selected])
    anchors = [
        _anchor_payload(score, row, instance)
        for (score, row), instance in zip(selected, instances)
    ]
    security_hits = _matched_words(prompt, SECURITY_WORDS)
    change_hits = _matched_words(prompt, CHANGE_WORDS)
    recommended, reason = _recommend(anchors, security_hits, change_hits)
    return {
        "anchors": anchors,
        "recommended_command": recommended,
        "reason": reason,
    }


def _recommend(
    anchors: list[dict[str, Any]],
    security_hits: list[str],
    change_hits: list[str],
) -> tuple[str, str]:
    top_id = str(anchors[0]["id"]) if anchors else ""
    if security_hits:
        reason = f"security words matched: {', '.join(security_hits)}"
        if top_id:
            reason += f"; top anchor {top_id}"
        return "exposure", reason
    if change_hits:
        reason = f"change words matched: {', '.join(change_hits)}"
        if top_id:
            reason += f"; top anchor {top_id}"
        return f"impact {top_id}".strip(), reason
    top_ids = [str(anchor["id"]) for anchor in anchors[:3]]
    reason = "top anchors: " + (", ".join(top_ids) if top_ids else "none")
    return ("slice " + " ".join(top_ids)).strip(), reason


def render_route_markdown(payload: dict[str, Any]) -> str:
    lines = [
        "# Route",
        "",
        f"- recommended_command: {safe_inline(payload['recommended_command'])}",
        f"- reason: {safe_inline(payload['reason'])}",
        "",
        "## Anchors",
        "",
    ]
    anchors = payload["anchors"]
    if not anchors:
        lines.append("- none")
    for anchor in anchors:
        suffix = ""
        if "instances" in anchor:
            text = values.instance_text(anchor["instances"])
            suffix = f" instances: {safe_inline(text)}"
        lines.append(
            f"- {safe_inline(anchor['id'])} (score {anchor['score']}) "
            f"{safe_inline(anchor['file'])}:{anchor['line']}{suffix}"
        )
    return "\n".join(lines) + "\n"


def render_route_json(payload: dict[str, Any]) -> str:
    return safe_json_dumps(payload, indent=2, sort_keys=True) + "\n"
