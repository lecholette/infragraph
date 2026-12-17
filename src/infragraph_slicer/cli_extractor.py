"""Extract aws CLI invocations from scripts and link them to resources."""

from __future__ import annotations

import json
import os
import re
import shlex
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from infragraph_slicer import confine, store
from infragraph_slicer.store import (
    DiagnosticRecord,
    EdgeRecord,
    FileRecord,
    NodeRecord,
)

REDACTED = "<redacted>"
ALLOWLIST_FLAGS = frozenset(
    {
        "--bucket",
        "--key",
        "--function-name",
        "--table-name",
        "--queue-name",
        "--queue-url",
        "--topic-arn",
        "--secret-id",
        "--role-name",
        "--role-arn",
        "--policy-arn",
        "--user-name",
        "--group-name",
        "--group-id",
        "--key-id",
        "--db-instance-identifier",
        "--db-cluster-identifier",
        "--cluster",
        "--service",
        "--stack-name",
        "--name",
        "--region",
        "--instance-ids",
        "--instance-id",
        "--vpc-id",
        "--subnet-id",
        "--type",
        "--template-file",
        "--zip-file",
        "--image-uri",
        "--protocol",
        "--port",
        "--cidr",
        "--cidr-ip",
        "--acl",
        "--policy-name",
    }
)
BOOLEAN_FLAGS = frozenset({"--dry-run", "--no-dry-run", "--force", "--recursive"})
POLICY_FLAGS = frozenset({"--policy", "--policy-document"})
IP_PERMISSIONS_FLAG = "--ip-permissions"
RECOGNIZED_FLAGS = (
    ALLOWLIST_FLAGS | BOOLEAN_FLAGS | POLICY_FLAGS | {IP_PERMISSIONS_FLAG}
)
INNER_SECRET_RE = re.compile(
    r"(secret|password|passwd|token|key|credential|auth|private)", re.IGNORECASE
)
KEY_VALUE_RE = re.compile(
    r'([A-Za-z0-9_.-]+)\s*=\s*("[^"]*"|\'[^\']*\'|[^,\s;&{}]+)'
)
SAFE_POSITIONAL_EXTENSIONS = frozenset(
    {
        ".zip",
        ".yml",
        ".yaml",
        ".json",
        ".tf",
        ".tfvars",
        ".sh",
        ".py",
        ".js",
        ".ts",
        ".html",
        ".css",
        ".txt",
        ".md",
        ".csv",
        ".xml",
        ".tar",
        ".gz",
        ".tgz",
        ".jar",
        ".war",
        ".pdf",
        ".png",
        ".jpg",
        ".jpeg",
        ".webp",
        ".pem",
        ".crt",
        ".cfg",
        ".conf",
        ".ini",
        ".toml",
    }
)
S3_URI_RE = re.compile(r"s3://([^/\s]+)")
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
SEPARATORS = frozenset({"&&", "||", ";", "|", "&", "(", ")", "`"})
SKIP_DIRS = frozenset({".terraform", ".infragraph", "__pycache__"})
SIMPLE_FLAG_TARGETS = (
    ("--bucket", "bucket", "aws_s3_bucket", "bucket"),
    ("--function-name", "function_name", "aws_lambda_function", "function_name"),
    ("--table-name", "table_name", "aws_dynamodb_table", "name"),
    ("--queue-name", "queue_name", "aws_sqs_queue", "name"),
    ("--secret-id", "secret_id", "aws_secretsmanager_secret", "name"),
    ("--role-name", "role_name", "aws_iam_role", "name"),
    ("--db-instance-identifier", "db_instance_identifier", "aws_db_instance", "identifier"),
)


@dataclass(frozen=True)
class _Flags:
    bucket: str | None = None
    function_name: str | None = None
    table_name: str | None = None
    queue_name: str | None = None
    queue_url: str | None = None
    topic_arn: str | None = None
    secret_id: str | None = None
    role_name: str | None = None
    role_arn: str | None = None
    db_instance_identifier: str | None = None
    group_id: str | None = None
    key_id: str | None = None

    def get(self, field: str) -> str | None:
        value = getattr(self, field)
        return value if isinstance(value, str) else None


def _mode_for(name: str) -> str:
    if name == "Dockerfile" or name.startswith("Dockerfile."):
        return "dockerfile"
    if name == "Makefile" or name.endswith(".mk"):
        return "make"
    if name.endswith((".yml", ".yaml")):
        return "yaml"
    return "shell"


def _logical_lines(text: str) -> list[tuple[int, int, str]]:
    raw = text.splitlines()
    out: list[tuple[int, int, str]] = []
    index = 0
    while index < len(raw):
        start = index + 1
        parts: list[str] = []
        while True:
            line = raw[index]
            stripped = line.rstrip()
            if stripped.endswith("\\"):
                parts.append(stripped[:-1])
                index += 1
                if index >= len(raw):
                    break
                continue
            parts.append(line)
            index += 1
            break
        end = min(index, len(raw))
        out.append((start, end, "".join(parts)))
    return out


def _preprocess_make(text: str) -> str:
    line = text.lstrip(" \t")
    while line[:1] in ("@", "-", "+"):
        line = line[1:]
    return line


def _preprocess_yaml(text: str) -> str:
    line = text.strip()
    while line.startswith("- "):
        line = line[2:].lstrip()
    match = re.match(r"^run\s*:\s*(.*)$", line)
    return match.group(1) if match is not None else line


def _preprocess(text: str, mode: str) -> str:
    if mode == "dockerfile":
        match = re.match(r"^\s*RUN\s+", text, re.IGNORECASE)
        return text[match.end() :] if match is not None else ""
    if mode == "make":
        return _preprocess_make(text)
    if mode == "yaml":
        return _preprocess_yaml(text)
    return text


def _tokenize(text: str) -> list[str]:
    lex = shlex.shlex(text, posix=True, punctuation_chars=";&|()`")
    lex.whitespace_split = True
    lex.commenters = "#"
    return list(lex)


def _is_boundary(previous: str | None) -> bool:
    if previous is None or previous in SEPARATORS or previous == "$":
        return True
    if previous in ("-", "sudo", "exec", "env"):
        return True
    if previous.endswith(":"):
        return True
    return bool(ENV_ASSIGN_RE.match(previous))


def _stop_token(token: str) -> bool:
    stripped = token.strip("`")
    return token in SEPARATORS or stripped in SEPARATORS or token == "$"


def _inner_secret_key(key: str) -> bool:
    return bool(INNER_SECRET_RE.search(key))


def _redact_json_values(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and _inner_secret_key(key):
                out[key] = REDACTED
            else:
                out[key] = _redact_json_values(item)
        return out
    if isinstance(value, list):
        return [_redact_json_values(item) for item in value]
    return value


def _redact_key_value_pairs(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        raw_value = match.group(2)
        if not _inner_secret_key(key):
            return match.group(0)
        if raw_value[:1] in ('"', "'") and len(raw_value) >= 2:
            quote = raw_value[0]
            return f"{key}={quote}{REDACTED}{quote}"
        return f"{key}={REDACTED}"

    return KEY_VALUE_RE.sub(_replace, text)


def _redact_inner(value: str) -> str:
    stripped = value.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
        except (ValueError, TypeError):
            parsed = None
        if parsed is not None:
            return json.dumps(
                _redact_json_values(parsed),
                sort_keys=True,
                separators=(",", ":"),
            )
    return _redact_key_value_pairs(value)


def _json_loads(value: str) -> Any:
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return None


def _as_items(value: Any) -> list[Any]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return value
    return []


def _extract_ip_permissions(value: str) -> list[dict[str, Any]]:
    parsed = _json_loads(value)
    out: list[dict[str, Any]] = []
    for item in _as_items(parsed):
        if not isinstance(item, dict):
            continue
        cidrs: list[str] = []
        for range_key, cidr_key in (
            ("IpRanges", "CidrIp"),
            ("Ipv6Ranges", "CidrIpv6"),
        ):
            for entry in _as_items(item.get(range_key)):
                if not isinstance(entry, dict):
                    continue
                cidr = entry.get(cidr_key)
                if isinstance(cidr, str) and cidr not in cidrs:
                    cidrs.append(cidr)
        out.append(
            {
                "from_port": item.get("FromPort"),
                "to_port": item.get("ToPort"),
                "cidrs": cidrs,
            }
        )
    return out


def _string_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _principal_summary(value: Any) -> Any:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return [_principal_summary(item) for item in value]
    if isinstance(value, dict):
        return {
            str(key): _principal_summary(item) for key, item in value.items()
        }
    return ""


def _summarize_policy(value: str) -> Any:
    stripped = value.strip()
    if stripped.startswith("file://"):
        return stripped
    parsed = _json_loads(stripped)
    if isinstance(parsed, dict):
        raw_statements: Any = parsed.get("Statement")
    elif isinstance(parsed, list):
        raw_statements = parsed
    else:
        raw_statements = []
    summaries: list[dict[str, Any]] = []
    for statement in _as_items(raw_statements):
        if not isinstance(statement, dict):
            continue
        effect = statement.get("Effect")
        summaries.append(
            {
                "effect": effect if isinstance(effect, str) else "",
                "actions": _string_list(statement.get("Action")),
                "resources": _string_list(statement.get("Resource")),
                "principals": _principal_summary(statement.get("Principal")),
            }
        )
    return summaries


def _looks_like_flag(token: str) -> bool:
    return len(token) > 1 and token.startswith("-") and not token[1].isdigit()


def _safe_positional(token: str) -> bool:
    if token.lower().startswith("s3://"):
        return True
    if "://" in token or any(ch.isspace() for ch in token):
        return False
    suffix = Path(token.rstrip("/")).suffix.lower()
    return suffix in SAFE_POSITIONAL_EXTENSIONS


def _boolean_render(name: str, token: str, eq: str, eq_value: str) -> str | None:
    if name not in BOOLEAN_FLAGS:
        return None
    if not eq:
        return token
    if eq_value.lower() in ("true", "false"):
        return token
    return f"{name}={REDACTED}"


def _flag_value(
    tokens: list[str], index: int, eq: str, eq_value: str
) -> tuple[str | None, int]:
    if eq:
        return eq_value, 1
    if index + 1 < len(tokens) and not _looks_like_flag(tokens[index + 1]):
        return tokens[index + 1], 2
    return None, 1


def _apply_structured(
    name: str, value: str, structured: dict[str, Any]
) -> str:
    if name == IP_PERMISSIONS_FLAG:
        entries = structured.setdefault("ip_permissions", [])
        if isinstance(entries, list):
            entries.extend(_extract_ip_permissions(value))
        return REDACTED
    summary = _summarize_policy(value)
    attr_key = name.lstrip("-").replace("-", "_")
    structured[attr_key] = summary
    if isinstance(summary, str) and summary.startswith("file://"):
        return summary
    return REDACTED


def _render_flag_value(
    name: str, value: str, structured: dict[str, Any]
) -> str:
    if name == IP_PERMISSIONS_FLAG or name in POLICY_FLAGS:
        return _apply_structured(name, value, structured)
    if name in ALLOWLIST_FLAGS:
        return _redact_inner(value)
    return REDACTED


def _emit_flag(out: list[str], name: str, eq: str, rendered: str) -> None:
    out.append(f"{name}={rendered}" if eq else name)
    if not eq:
        out.append(rendered)


def _redact_args(tokens: list[str]) -> tuple[list[str], dict[str, Any]]:
    out: list[str] = []
    structured: dict[str, Any] = {}
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if not _looks_like_flag(token):
            out.append(token if _safe_positional(token) else REDACTED)
            index += 1
            continue
        name, eq, eq_value = token.partition("=")
        boolean = _boolean_render(name, token, eq, eq_value)
        if boolean is not None:
            out.append(boolean)
            index += 1
            continue
        value, consumed = _flag_value(tokens, index, eq, eq_value)
        if value is None:
            out.append(token if name in RECOGNIZED_FLAGS else REDACTED)
            index += consumed
            continue
        rendered = _render_flag_value(name, value, structured)
        _emit_flag(out, name, eq, rendered)
        index += consumed
    return out, structured


def _clean_token(token: str) -> str:
    return token.strip("`")


def _collect_args(tokens: list[str], start: int) -> tuple[list[str], int]:
    cursor = start
    rest: list[str] = []
    while cursor < len(tokens) and not _stop_token(tokens[cursor]):
        rest.append(tokens[cursor])
        cursor += 1
    return rest, cursor


def _find_invocations(tokens: list[str]) -> list[tuple[str, str, list[str]]]:
    calls: list[tuple[str, str, list[str]]] = []
    index = 0
    while index < len(tokens):
        token = _clean_token(tokens[index])
        previous = _clean_token(tokens[index - 1]) if index > 0 else None
        if token != "aws" or not _is_boundary(previous):
            index += 1
            continue
        rest, cursor = _collect_args(tokens, index + 1)
        if len(rest) >= 2:
            raw_args = list(rest[2:])
            if raw_args and raw_args[-1].endswith("`"):
                raw_args[-1] = raw_args[-1].rstrip("`")
            calls.append(
                (_clean_token(rest[0]), _clean_token(rest[1]), raw_args)
            )
        index = cursor if cursor > index else index + 1
    return calls


def _call_node(
    rel: str,
    start_line: int,
    end_line: int,
    call: tuple[str, str, list[str]],
) -> NodeRecord:
    service, operation, raw_args = call
    redacted, structured = _redact_args(raw_args)
    attrs: dict[str, Any] = {
        "service": service,
        "operation": operation,
        "args": redacted,
    }
    attrs.update(structured)
    return NodeRecord(
        id=f"cli.{rel}:{start_line}",
        kind="cli_call",
        type="cli_call",
        name=f"{service} {operation}",
        module_path="",
        file=rel,
        start_line=start_line,
        end_line=end_line,
        attrs=attrs,
    )


def _scan_line(
    rel: str,
    start_line: int,
    end_line: int,
    text: str,
    mode: str,
    diagnostics: list[DiagnosticRecord],
    seen_ids: set[str],
) -> list[NodeRecord]:
    prepared = _preprocess(text, mode)
    if not prepared.strip():
        return []
    try:
        tokens = _tokenize(prepared)
    except ValueError as exc:
        diagnostics.append(
            DiagnosticRecord(rel, start_line, "CLI_PARSE_ERROR", str(exc))
        )
        return []
    nodes: list[NodeRecord] = []
    for call in _find_invocations(tokens):
        node_id = f"cli.{rel}:{start_line}"
        if node_id in seen_ids:
            continue
        seen_ids.add(node_id)
        nodes.append(_call_node(rel, start_line, end_line, call))
    return nodes


def parse_script_file(
    path: Path, rel_path: str
) -> tuple[list[NodeRecord], list[DiagnosticRecord]]:
    read = confine.read_sync(path)
    if read.data is None:
        return [], [DiagnosticRecord(rel_path, 0, read.code, read.message)]
    return parse_script_bytes(read.data, path, rel_path)


def parse_script_bytes(
    raw: bytes, path: Path, rel_path: str
) -> tuple[list[NodeRecord], list[DiagnosticRecord]]:
    text = raw.decode("utf-8", errors="replace")
    mode = _mode_for(path.name)
    diagnostics: list[DiagnosticRecord] = []
    nodes: list[NodeRecord] = []
    seen_ids: set[str] = set()
    for start, end, logical in _logical_lines(text):
        nodes.extend(
            _scan_line(rel_path, start, end, logical, mode, diagnostics, seen_ids)
        )
    return nodes, diagnostics


def find_script_files(root_path: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if not name.startswith(".") and name not in SKIP_DIRS
        )
        for name in sorted(filenames):
            if store.is_script_name(name):
                found.append(Path(dirpath) / name)
    return found


def sync_scripts(
    conn: sqlite3.Connection,
    root_path: Path,
    stored_sha: dict[str, str],
) -> tuple[set[str], int, int]:
    seen: set[str] = set()
    parsed = 0
    skipped = 0
    for path in find_script_files(root_path):
        rel = path.relative_to(root_path).as_posix()
        seen.add(rel)
        read = confine.read_sync(path)
        sha = read.digest()
        if read.data is None:
            ctx = confine.current()
            if ctx is not None:
                ctx.rejections[rel] = (read.code, read.message)
        if stored_sha.get(rel) == sha:
            skipped += 1
            continue
        if read.data is None:
            store.replace_file(conn, FileRecord(rel, sha, False, read.message), [], [], [])
        else:
            nodes, diags = parse_script_bytes(read.data, path, rel)
            store.replace_file(conn, FileRecord(rel, sha, True, None), nodes, [], diags)
        parsed += 1
    return seen, parsed, skipped


# --- linking ---------------------------------------------------------------


def _is_dynamic(token: str) -> bool:
    return "$" in token or "`" in token


def _parse_flags(args: list[str]) -> tuple[_Flags, list[str]]:
    raw: dict[str, str] = {}
    positionals: list[str] = []
    index = 0
    while index < len(args):
        token = args[index]
        if token.startswith("--"):
            name, eq, value = token.partition("=")
            if eq:
                raw[name] = value
            elif name in BOOLEAN_FLAGS:
                raw[name] = ""
            elif index + 1 < len(args) and not _looks_like_flag(args[index + 1]):
                raw[name] = args[index + 1]
                index += 1
            else:
                raw[name] = ""
        else:
            positionals.append(token)
        index += 1
    flags = _Flags(
        bucket=raw.get("--bucket"),
        function_name=raw.get("--function-name"),
        table_name=raw.get("--table-name"),
        queue_name=raw.get("--queue-name"),
        queue_url=raw.get("--queue-url"),
        topic_arn=raw.get("--topic-arn"),
        secret_id=raw.get("--secret-id"),
        role_name=raw.get("--role-name"),
        role_arn=raw.get("--role-arn"),
        db_instance_identifier=raw.get("--db-instance-identifier"),
        group_id=raw.get("--group-id"),
        key_id=raw.get("--key-id"),
    )
    return flags, positionals


def _match_attr(
    all_nodes: list[NodeRecord], resource_type: str, attr: str, literal: str
) -> list[NodeRecord]:
    out: list[NodeRecord] = []
    for node in all_nodes:
        if node.kind != "resource" or node.type != resource_type:
            continue
        value = node.attrs.get(attr)
        if isinstance(value, str) and value.strip('"') == literal:
            out.append(node)
    return out


def _contains_literal(value: Any, literal: str) -> bool:
    if isinstance(value, str):
        return value.strip('"') == literal
    if isinstance(value, list):
        return any(_contains_literal(item, literal) for item in value)
    if isinstance(value, dict):
        return any(_contains_literal(item, literal) for item in value.values())
    return False


def _match_security_group(
    all_nodes: list[NodeRecord], literal: str
) -> list[NodeRecord]:
    return [
        node
        for node in all_nodes
        if node.kind == "resource"
        and node.type == "aws_security_group"
        and (node.name == literal or _contains_literal(node.attrs, literal))
    ]


def _kms_candidates(node: NodeRecord) -> set[str]:
    candidates = {node.name}
    for key in ("key_id", "id", "arn", "alias"):
        value = node.attrs.get(key)
        if isinstance(value, str):
            candidates.add(value.strip('"'))
    return candidates


def _kms_matches(literal: str, candidates: set[str]) -> bool:
    if literal in candidates:
        return True
    if literal.startswith("alias/") and literal.split("/", 1)[1] in candidates:
        return True
    if literal.startswith("arn:"):
        tail = literal.rsplit(":", 1)[-1]
        return tail in candidates or tail.split("/")[-1] in candidates
    return False


def _match_kms(all_nodes: list[NodeRecord], literal: str) -> list[NodeRecord]:
    return [
        node
        for node in all_nodes
        if node.kind == "resource"
        and node.type == "aws_kms_key"
        and _kms_matches(literal, _kms_candidates(node))
    ]


def _last_path_segment(value: str) -> str:
    return value.rstrip("/").split("/")[-1]


def _last_arn_segment(value: str) -> str:
    return value.rsplit(":", 1)[-1] if ":" in value else value


def _role_arn_name(value: str) -> str:
    return _last_path_segment(value) if "/" in value else _last_arn_segment(value)


def _simple_flag_targets(
    all_nodes: list[NodeRecord], flags: _Flags
) -> list[tuple[str, NodeRecord]]:
    targets: list[tuple[str, NodeRecord]] = []
    for flag, field, resource_type, attr in SIMPLE_FLAG_TARGETS:
        literal = flags.get(field)
        if literal is None or not literal or _is_dynamic(literal):
            continue
        matched = _match_attr(all_nodes, resource_type, attr, literal)
        if not matched and flag == "--secret-id" and ":" in literal:
            matched = _match_attr(
                all_nodes, resource_type, attr, _last_arn_segment(literal)
            )
        targets.extend((flag, node) for node in matched)
    return targets


def _arn_flag_targets(
    all_nodes: list[NodeRecord], flags: _Flags
) -> list[tuple[str, NodeRecord]]:
    specs = (
        ("--queue-url", flags.queue_url, "aws_sqs_queue", _last_path_segment),
        ("--topic-arn", flags.topic_arn, "aws_sns_topic", _last_arn_segment),
        ("--role-arn", flags.role_arn, "aws_iam_role", _role_arn_name),
    )
    targets: list[tuple[str, NodeRecord]] = []
    for flag, literal, resource_type, extractor in specs:
        if literal is None or _is_dynamic(literal):
            continue
        name = extractor(literal)
        for node in _match_attr(all_nodes, resource_type, "name", name):
            targets.append((flag, node))
    return targets


def _group_targets(
    all_nodes: list[NodeRecord], flags: _Flags
) -> tuple[list[tuple[str, NodeRecord]], list[DiagnosticRecord]]:
    if flags.group_id is None or _is_dynamic(flags.group_id):
        return [], []
    matched = _match_security_group(all_nodes, flags.group_id)
    if matched:
        return [("--group-id", node) for node in matched], []
    diag = DiagnosticRecord(
        "",
        0,
        "CLI_UNRESOLVED_TARGET",
        f"--group-id {flags.group_id} not found in Terraform resources",
    )
    return [], [diag]


def _uri_targets(
    all_nodes: list[NodeRecord], positionals: list[str]
) -> list[tuple[str, NodeRecord]]:
    targets: list[tuple[str, NodeRecord]] = []
    for token in positionals:
        if _is_dynamic(token):
            continue
        for match in S3_URI_RE.finditer(token):
            bucket = match.group(1)
            for node in _match_attr(all_nodes, "aws_s3_bucket", "bucket", bucket):
                targets.append(("s3_uri", node))
    return targets


def _targets_for(
    all_nodes: list[NodeRecord], flags: _Flags, positionals: list[str]
) -> tuple[list[tuple[str, NodeRecord]], list[DiagnosticRecord]]:
    targets = _simple_flag_targets(all_nodes, flags)
    targets.extend(_arn_flag_targets(all_nodes, flags))
    group_targets, diags = _group_targets(all_nodes, flags)
    targets.extend(group_targets)
    if flags.key_id and not _is_dynamic(flags.key_id):
        targets.extend(
            ("--key-id", node) for node in _match_kms(all_nodes, flags.key_id)
        )
    targets.extend(_uri_targets(all_nodes, positionals))
    return targets, diags


def _dynamic_diagnostics(
    node: NodeRecord, args: list[str]
) -> list[DiagnosticRecord]:
    return [
        DiagnosticRecord(
            node.file,
            node.start_line,
            "CLI_DYNAMIC_ARG",
            f"{node.id}: {arg}",
        )
        for arg in args
        if _is_dynamic(arg)
    ]


def resolve_cli_edges(
    node: NodeRecord, all_nodes: list[NodeRecord]
) -> tuple[list[EdgeRecord], list[DiagnosticRecord]]:
    raw_args = node.attrs.get("args", [])
    args = [str(item) for item in raw_args] if isinstance(raw_args, list) else []
    diagnostics = _dynamic_diagnostics(node, args)
    flags, positionals = _parse_flags(args)
    targets, target_diags = _targets_for(all_nodes, flags, positionals)
    for diag in target_diags:
        diagnostics.append(
            DiagnosticRecord(node.file, node.start_line, diag.code, diag.message)
        )
    edges: list[EdgeRecord] = []
    seen: set[tuple[str, str]] = set()
    for attr, target in targets:
        key = (target.id, attr)
        if key in seen:
            continue
        seen.add(key)
        edges.append(
            EdgeRecord(node.id, target.id, "INVOKES", attr, node.file, node.start_line)
        )
    return edges, diagnostics
