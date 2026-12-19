"""IAM policy statement parsing for Terraform nodes."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from dataclasses import dataclass, field
from typing import Any

import hcl2
from lark.exceptions import LarkError

from infragraph_slicer.refs import extract_refs
from infragraph_slicer.store import DiagnosticRecord, NodeRecord
from infragraph_slicer.values import ManagedRef

SERIALIZATION_OPTIONS = hcl2.utils.SerializationOptions(strip_string_quotes=True)
ACCOUNT_RE = re.compile(r"\b\d{12}\b")
RESTRICTING_CONDITION_KEYS = frozenset(
    {
        "aws:sourceaccount",
        "aws:sourcearn",
        "aws:sourceowner",
        "aws:principalorgid",
        "aws:principalorgpaths",
        "aws:principalaccount",
        "aws:principalarn",
        "aws:sourcevpc",
        "aws:sourcevpce",
        "aws:sourceip",
        "aws:userid",
        "aws:username",
    }
)
RESTRICTING_CONDITION_OPERATORS = frozenset(
    {"stringequals", "stringlike", "arnequals", "arnlike", "ipaddress"}
)
KNOWN_CONDITION_OPERATORS = frozenset(
    {
        "stringequals",
        "stringnotequals",
        "stringequalsignorecase",
        "stringnotequalsignorecase",
        "stringlike",
        "stringnotlike",
        "numericequals",
        "numericnotequals",
        "numericlessthan",
        "numericlessthanequals",
        "numericgreaterthan",
        "numericgreaterthanequals",
        "dateequals",
        "datenotequals",
        "datelessthan",
        "datelessthanequals",
        "dategreaterthan",
        "dategreaterthanequals",
        "boolequals",
        "bool",
        "binaryequals",
        "null",
        "ipaddress",
        "notipaddress",
        "arnequals",
        "arnnotequals",
        "arnlike",
        "arnnotlike",
    }
)
PUBLIC_CIDRS = frozenset({"0.0.0.0/0", "::/0"})
WILDCARD_CHARS = frozenset({"*", "?"})
JSONENCODE_PREFIX = "${jsonencode("
JSONENCODE_SUFFIX = ")}"
HEREDOC_HEADER_RE = re.compile(
    r"\A<<(?P<trim>-?)(?P<marker>[A-Za-z][A-Za-z0-9._-]*)\r?\n"
)
INTERP_PLACEHOLDER = "__IG_INTERP_{}__"
PARSE_ERRORS = (
    json.JSONDecodeError,
    ValueError,
    TypeError,
    KeyError,
    AttributeError,
    IndexError,
    LarkError,
)

POLICY_ATTRS: dict[str, tuple[str, ...]] = {
    "aws_iam_role": ("assume_role_policy",),
    "aws_iam_role_policy": ("policy",),
    "aws_iam_user_policy": ("policy",),
    "aws_iam_group_policy": ("policy",),
    "aws_iam_policy": ("policy",),
    "aws_s3_bucket_policy": ("policy",),
    "aws_kms_key": ("policy",),
    "aws_sqs_queue_policy": ("policy",),
    "aws_sns_topic_policy": ("policy",),
    "aws_secretsmanager_secret_policy": ("policy",),
}


@dataclass
class Statement:
    effect: str
    actions: list[str]
    not_actions: list[str]
    resources: list[str]
    principals: list[tuple[str, str]]
    conditions: dict[str, Any]
    file: str
    line: int
    source_node: str = ""
    not_resources: list[str] = field(default_factory=list)
    not_principals: list[tuple[str, str]] = field(default_factory=list)
    not_principal_arns: list[Any] = field(default_factory=list)
    not_principals_unknown: bool = False
    resolved_nodes: list[str] = field(default_factory=list)
    unresolved_reason: str = ""
    actions_unknown: bool = False
    not_actions_unknown: bool = False
    resources_unknown: bool = False
    not_resources_unknown: bool = False
    principals_unknown: bool = False
    # AWS principals shaped arn:<partition>:iam::${...}:(root|role/..|user/..) whose account id did not resolve; the
    # statement stays principals_unknown. Opaque: some other principal did not resolve, so no account claim holds.
    principals_account_unresolved: list[str] = field(default_factory=list)
    principals_opaque: bool = False
    conditions_unknown: bool = False
    effect_unknown: bool = False
    possible: bool = False
    account_arns: list[Any] = field(default_factory=list)
    # Resource entries that are exactly `<identity or policy>.arn`: proven operands though their value is computed.
    ref_resources: list[str] = field(default_factory=list)
    ref_only_resources: bool = False  # resources_unknown is explained by ref_resources alone
    uncertain_beyond_refs: bool = False  # the statement is uncertain for any reason other than those references

    def holes(self) -> list[str]:
        """Fields of this resolved statement whose value is not known; empty only when every field is.

        A condition key that still carries an interpolation is a hole too: the key is kept as written, so which
        context key the condition tests is not established (exposure says the same of an OIDC `sub` key)."""
        flags = (
            ("effect", self.effect_unknown), ("actions", self.actions_unknown),
            ("not_actions", self.not_actions_unknown), ("resources", self.resources_unknown),
            ("not_resources", self.not_resources_unknown), ("principals", self.principals_unknown),
            ("not_principals", self.not_principals_unknown), ("conditions", self.conditions_unknown),
            ("condition keys", bool(self.interpolated_condition_keys())),
        )
        return [name for name, unknown in flags if unknown]

    def interpolated_condition_keys(self) -> list[str]:
        out: list[str] = []
        stack: list[Any] = [self.conditions]
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                out.extend(str(k) for k in item if "${" in str(k))
                stack.extend(item.values())
        return sorted(out)


@dataclass(frozen=True)
class PolicyReading:
    """A policy attribute read in full: every field of every statement resolved (no Statement.holes())."""

    statements: tuple[Statement, ...]


@dataclass
class IamContext:
    node_ids: set[str] = field(default_factory=set)
    diagnostics: list[DiagnosticRecord] | None = None
    file: str = ""
    line: int = 1
    source_node: str = ""


@dataclass(frozen=True)
class _RawStatement:
    effect: str = ""
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    not_resources: tuple[str, ...] = ()
    principals: tuple[tuple[str, str], ...] = ()
    not_principals: tuple[tuple[str, str], ...] = ()
    conditions: tuple[tuple[str, Any], ...] = ()


def make_context(
    node_ids: set[str],
    diagnostics: list[DiagnosticRecord] | None = None,
    file: str = "",
    line: int = 1,
    source_node: str = "",
) -> IamContext:
    return IamContext(
        node_ids=set(node_ids),
        diagnostics=diagnostics,
        file=file,
        line=line,
        source_node=source_node,
    )

REDACTED_MARK = "<redacted>"


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return [item for item in value if item is not None]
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


def _pick(mapping: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def _normalize_principals(value: Any) -> list[tuple[str, str]]:
    if isinstance(value, str):
        return [("*", "*") if value == "*" else ("AWS", value)]
    if isinstance(value, list):
        return [pair for item in value for pair in _normalize_principals(item)]
    if isinstance(value, dict):
        return [
            (str(ptype), pid)
            for ptype, ids in value.items()
            for pid in _as_list(ids)
        ]
    return []


def _conditions(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return {str(k): v for k, v in value.items()}
    if value is None:
        return {}
    return {"condition": value}


def _base_operator(operator: str) -> str:
    op = operator.strip().lower()
    for prefix in ("foranyvalue:", "forallvalues:"):
        if op.startswith(prefix):
            op = op[len(prefix) :]
    if op.endswith("ifexists"):
        op = op[: -len("ifexists")]
    return op


def _condition_values(value: Any) -> list[str]:
    if value is None or isinstance(value, ManagedRef):
        return []
    if isinstance(value, list):
        return [
            str(item) for item in value
            if item is not None and not isinstance(item, ManagedRef)
        ]
    return [str(value)]


def normalized_conditions(statement: Statement) -> list[tuple[str, str, list[str]]]:
    """Return (variable, operator, values) for both stored condition forms."""
    out: list[tuple[str, str, list[str]]] = []
    for outer, inner in statement.conditions.items():
        if not isinstance(inner, dict):
            continue
        outer_str = str(outer)
        if _base_operator(outer_str) in KNOWN_CONDITION_OPERATORS:
            for variable, value in inner.items():
                out.append(
                    (str(variable).lower(), outer_str, _condition_values(value))
                )
        else:
            for operator, value in inner.items():
                out.append(
                    (outer_str.lower(), str(operator), _condition_values(value))
                )
    return out


def _condition_value_is_wildcard(value: str) -> bool:
    stripped = value.strip()
    return not stripped or all(ch in WILDCARD_CHARS for ch in stripped)


def non_wildcard_values(values: list[str]) -> bool:
    return bool(values) and all(
        not _condition_value_is_wildcard(value) for value in values
    )


def _condition_values_restrict(variable: str, values: list[str]) -> bool:
    if not non_wildcard_values(values):
        return False
    if variable == "aws:sourceip" and any(
        value.strip() in PUBLIC_CIDRS for value in values
    ):
        return False
    return True


def restricting_conditions(
    statement: Statement,
) -> list[tuple[str, str, list[str]]]:
    if statement.conditions_unknown:
        return []
    out: list[tuple[str, str, list[str]]] = []
    for variable, operator, values in normalized_conditions(statement):
        if variable not in RESTRICTING_CONDITION_KEYS:
            continue
        if _base_operator(operator) not in RESTRICTING_CONDITION_OPERATORS:
            continue
        if not _condition_values_restrict(variable, values):
            continue
        out.append((variable, operator, values))
    return out


def _document_principals(
    block: dict[str, Any], key: str = "principals"
) -> tuple[tuple[str, str], ...]:
    out: list[tuple[str, str]] = []
    for principal in _as_dicts(block.get(key)):
        ptype = str(principal.get("type", "*"))
        for ident in _as_list(principal.get("identifiers")):
            out.append((ptype, ident))
    return tuple(out)


def _document_conditions(block: dict[str, Any]) -> tuple[tuple[str, Any], ...]:
    conditions: dict[str, Any] = {}
    for cond in _as_dicts(block.get("condition")):
        variable = str(cond.get("variable", ""))
        if not variable:
            continue
        test = str(cond.get("test", ""))
        conditions.setdefault(variable, {})[test] = _as_list(cond.get("values"))
    return tuple(conditions.items())


def _policy_document_raws(attrs: dict[str, Any]) -> list[_RawStatement]:
    return [
        _RawStatement(
            effect=str(block.get("effect") or "Allow"),
            actions=tuple(_as_list(block.get("actions"))),
            not_actions=tuple(_as_list(block.get("not_actions"))),
            resources=tuple(_as_list(block.get("resources"))),
            not_resources=tuple(_as_list(block.get("not_resources"))),
            principals=_document_principals(block),
            not_principals=_document_principals(block, "not_principals"),
            conditions=_document_conditions(block),
        )
        for block in _as_dicts(attrs.get("statement"))
    ]


def _raw_statement(mapping: dict[str, Any]) -> _RawStatement:
    return _RawStatement(
        effect=str(_pick(mapping, "Effect", "effect") or ""),
        actions=tuple(_as_list(_pick(mapping, "Action", "action"))),
        not_actions=tuple(_as_list(_pick(mapping, "NotAction", "not_action"))),
        resources=tuple(_as_list(_pick(mapping, "Resource", "resource"))),
        not_resources=tuple(_as_list(_pick(mapping, "NotResource", "not_resource"))),
        principals=tuple(_normalize_principals(_pick(mapping, "Principal", "principal"))),
        not_principals=tuple(
            _normalize_principals(_pick(mapping, "NotPrincipal", "not_principal"))
        ),
        conditions=tuple(_conditions(_pick(mapping, "Condition", "condition")).items()),
    )


def _normalize_doc(doc: Any) -> list[_RawStatement]:
    if isinstance(doc, dict):
        statements = _pick(doc, "Statement", "statement")
        return [_raw_statement(item) for item in _as_dicts(statements)]
    if isinstance(doc, list):
        return [_raw_statement(item) for item in _as_dicts(doc)]
    return []


@lru_cache(maxsize=1 << 15)
def _parse_inner_object(text: str) -> Any:
    """Pure in `text` (module policies repeat once per stack); callers only read the parsed tree."""
    loaded = hcl2.loads("x = " + text, serialization_options=SERIALIZATION_OPTIONS)
    if not isinstance(loaded, dict) or "x" not in loaded:
        raise ValueError("jsonencode object literal did not parse")
    return loaded["x"]


def _interp_end(text: str, start: int) -> int | None:
    depth = 1
    in_quote = False
    index = start
    while index < len(text):
        char = text[index]
        if in_quote:
            if char == "\\":
                index += 2
                continue
            if char == '"':
                in_quote = False
        elif char == '"':
            in_quote = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _dedent_lines(lines: list[str]) -> list[str]:
    indents = [
        len(line) - len(line.lstrip(" \t")) for line in lines if line.strip()
    ]
    margin = min(indents) if indents else 0
    return [
        line[margin:] if line.strip() else line for line in lines
    ]


def _heredoc_body(value: str) -> str | None:
    match = HEREDOC_HEADER_RE.match(value)
    if match is None:
        return None
    marker = match.group("marker")
    trim = match.group("trim") == "-"
    lines = value[match.end() :].splitlines()
    close = None
    for index in range(len(lines) - 1, -1, -1):
        if lines[index].strip() == marker:
            close = index
            break
    if close is None:
        return None
    body_lines = lines[:close]
    if trim:
        body_lines = _dedent_lines(body_lines)
    return "\n".join(body_lines)


def _replace_interpolations(body: str) -> tuple[str, list[str]]:
    pieces: list[str] = []
    exprs: list[str] = []
    in_string = False
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\" and in_string and index + 1 < len(body):
            pieces.append(body[index : index + 2])
            index += 2
            continue
        if char == '"':
            in_string = not in_string
            pieces.append(char)
            index += 1
            continue
        if body.startswith("${", index):
            end = _interp_end(body, index + 2)
            if end is not None:
                token = INTERP_PLACEHOLDER.format(len(exprs))
                exprs.append(body[index : end + 1])
                pieces.append(token if in_string else f'"{token}"')
                index = end + 1
                continue
        pieces.append(char)
        index += 1
    return "".join(pieces), exprs


def _restore_interpolations(value: Any, exprs: list[str]) -> Any:
    if isinstance(value, str):
        out = value
        for index, expr in enumerate(exprs):
            out = out.replace(INTERP_PLACEHOLDER.format(index), expr)
        return out
    if isinstance(value, list):
        return [_restore_interpolations(item, exprs) for item in value]
    if isinstance(value, dict):
        return {
            _restore_interpolations(key, exprs): _restore_interpolations(val, exprs)
            for key, val in value.items()
        }
    return value


def _parse_heredoc_json(value: str) -> Any:
    body = _heredoc_body(value)
    if body is None:
        raise ValueError("invalid heredoc policy")
    prepared, exprs = _replace_interpolations(body)
    return _restore_interpolations(json.loads(prepared), exprs)


def _parse_jsonencode_string(value: str) -> Any:
    stripped = value.strip()
    if stripped.startswith("<<"):
        return _parse_heredoc_json(stripped)
    if stripped.startswith(JSONENCODE_PREFIX) and stripped.endswith(JSONENCODE_SUFFIX):
        inner = stripped[len(JSONENCODE_PREFIX) : -len(JSONENCODE_SUFFIX)]
        return _parse_inner_object(inner)
    return json.loads(stripped)


def _parse_value(value: Any) -> list[_RawStatement]:
    if isinstance(value, (dict, list)):
        return _normalize_doc(value)
    if not isinstance(value, str):
        raise ValueError(f"unsupported policy value type: {type(value).__name__}")
    return _normalize_doc(_parse_jsonencode_string(value))


def _policy_doc_refs(value: Any) -> list[str]:
    return [
        ref
        for ref in extract_refs(value)
        if ref.startswith("data.aws_iam_policy_document.")
    ]


def _statement_from_raw(
    raw: _RawStatement, ctx: IamContext, file: str, line: int, source_node: str
) -> Statement:
    resources = list(raw.resources)
    not_resources = list(raw.not_resources)
    resolved = [
        ref for ref in extract_refs([resources, not_resources]) if ref in ctx.node_ids
    ]
    return Statement(
        effect=raw.effect,
        actions=list(raw.actions),
        not_actions=list(raw.not_actions),
        resources=resources,
        not_resources=not_resources,
        principals=list(raw.principals),
        not_principals=list(raw.not_principals),
        conditions=dict(raw.conditions),
        file=file,
        line=line,
        source_node=source_node,
        resolved_nodes=resolved,
    )


def _context_fields(ctx: Any) -> tuple[IamContext, str, int, str]:
    if isinstance(ctx, IamContext):
        return ctx, ctx.file, ctx.line, ctx.source_node
    state = IamContext()
    if isinstance(ctx, dict):
        state.node_ids = set(ctx.get("node_ids", set()))
        state.diagnostics = ctx.get("diagnostics")
        return (
            state,
            str(ctx.get("file", "")),
            int(ctx.get("line", ctx.get("start_line", 1)) or 1),
            str(ctx.get("source_node", ctx.get("id", ""))),
        )
    raw_ids = getattr(ctx, "node_ids", None)
    if raw_ids is not None:
        state.node_ids = set(raw_ids)
    state.diagnostics = getattr(ctx, "diagnostics", None)
    raw_line = getattr(ctx, "line", None)
    if raw_line is None:
        raw_line = getattr(ctx, "start_line", 1)
    source = getattr(ctx, "source_node", None)
    if source is None:
        source = getattr(ctx, "id", "")
    return (
        state,
        str(getattr(ctx, "file", "")),
        int(raw_line or 1),
        str(source),
    )


def parse_policy(value: Any, ctx: Any) -> list[Statement]:
    """Parse a policy value into normalized statements, never raising."""
    state, node_file, node_line, node_id = _context_fields(ctx)
    if isinstance(value, str) and value.startswith(REDACTED_MARK):
        # the policy text was withheld (it names or references a secret): the statement cannot be read, so it
        # stands as an unresolved allow from an unresolved principal, never as no statement at all
        refs = value[len(REDACTED_MARK):]
        mark = REDACTED_MARK + refs
        return [
            _statement_from_raw(
                _RawStatement(
                    effect="Allow", actions=(mark,), not_actions=(), resources=(mark,), not_resources=(),
                    principals=(("AWS", mark),), not_principals=(), conditions=(),
                ),
                state, node_file, node_line, node_id,
            )
        ]
    try:
        raws = _parse_value(value)
    except PARSE_ERRORS as exc:
        if state.diagnostics is not None:
            state.diagnostics.append(
                DiagnosticRecord(node_file, node_line, "POLICY_UNPARSED", str(exc)[:300])
            )
        return []
    return [
        _statement_from_raw(raw, state, node_file, node_line, node_id)
        for raw in raws
    ]


def _qualified(ref: str, module_path: str) -> str:
    return f"{module_path}.{ref}" if module_path else ref


def _lambda_principals(raw: Any) -> list[tuple[str, str]]:
    if isinstance(raw, str) and raw != "*" and raw.endswith(".amazonaws.com"):
        return [("Service", raw)]
    if isinstance(raw, str) and raw != "*" and raw.endswith(".amazonaws.com.cn"):
        return [("Service", raw)]
    return _normalize_principals(raw)


def _lambda_permission_statement(node: NodeRecord, ctx: IamContext) -> list[Statement]:
    if "principal" not in node.attrs:
        return []
    action = node.attrs.get("action")
    source_arns = _as_list(node.attrs.get("source_arn"))
    resources = source_arns if source_arns else ["*"]
    return [
        Statement(
            effect="Allow",
            actions=[str(action)] if action is not None else ["lambda:InvokeFunction"],
            not_actions=[],
            resources=resources,
            principals=_lambda_principals(node.attrs.get("principal", "*")),
            conditions={},
            file=node.file,
            line=node.start_line,
            source_node=node.id,
            resolved_nodes=[r for r in extract_refs(resources) if r in ctx.node_ids],
        )
    ]


def _referenced_doc_statements(
    node: NodeRecord,
    value: Any,
    ctx: IamContext,
    nodes_by_id: dict[str, NodeRecord],
) -> list[Statement] | None:
    out: list[Statement] = []
    resolved_any = False
    for ref in _policy_doc_refs(value):
        target = nodes_by_id.get(_qualified(ref, node.module_path))
        if target is None:
            continue
        resolved_any = True
        out.extend(
            _statement_from_raw(raw, ctx, target.file, target.start_line, target.id)
            for raw in _policy_document_raws(target.attrs)
        )
    return out if resolved_any else None


def statements_for_node(
    node: NodeRecord, ctx: IamContext, nodes_by_id: dict[str, NodeRecord]
) -> list[Statement]:
    """Collect statements attached to any policy-bearing attribute of a node."""
    if node.kind == "data" and node.type == "aws_iam_policy_document":
        return [
            _statement_from_raw(raw, ctx, node.file, node.start_line, node.id)
            for raw in _policy_document_raws(node.attrs)
        ]
    out: list[Statement] = []
    for attr in POLICY_ATTRS.get(node.type, ()):
        if attr not in node.attrs:
            continue
        value = node.attrs[attr]
        referenced = _referenced_doc_statements(node, value, ctx, nodes_by_id)
        out.extend(referenced if referenced is not None else parse_policy(value, node))
    if node.type == "aws_lambda_permission":
        out.extend(_lambda_permission_statement(node, ctx))
    return out


# The policy-document arguments the statement reader does not read: statements they add (or a repeat of the
# document) are not in what statements_for_node returns, so the parse is not the whole policy.
_DOCUMENT_PARTS_NOT_READ = (
    "source_policy_documents", "override_policy_documents", "source_json", "override_json",
    "dynamic", "count", "for_each",
)
_DOCUMENT_JSON_RE = re.compile(r"\$\{\s*(data\.aws_iam_policy_document\.[A-Za-z_][A-Za-z0-9_-]*)\.json\s*\}")


def _whole_document(doc: Any) -> bool:
    """Every statement of a parsed policy text is written out as an object (none comes from an expression)."""
    items = _pick(doc, "Statement", "statement") if isinstance(doc, dict) else doc
    if isinstance(items, dict):
        items = [items]
    return isinstance(items, list) and bool(items) and all(isinstance(item, dict) for item in items)


def _policy_document_not_whole(doc: NodeRecord) -> str:
    """'' for a policy document whose statement blocks are all there is to it, all of them literal blocks; else why."""
    parts = [key for key in _DOCUMENT_PARTS_NOT_READ if key in doc.attrs]
    if parts:
        return f"{doc.id} has {', '.join(parts)}, which the statement reader does not merge"
    blocks = doc.attrs.get("statement")
    items = blocks if isinstance(blocks, list) else [blocks]
    if not items or not all(isinstance(b, dict) and "dynamic" not in b for b in items):
        return f"a statement of {doc.id} is missing or dynamic"
    return ""


def not_one_document(node: NodeRecord, value: Any, nodes_by_id: dict[str, NodeRecord]) -> str:
    """'' when the statement reader sees the whole policy in `value` (an attribute or an inline_policy block of `node`);
    else why it does not. This is the one decision of whether a policy value is a single document: show/coverage
    (attribute_statements), drift and the emulator seeding read it. Exposure keeps reading every branch.

    Not whole: the value picks between documents or wraps one in an expression (only
    `data.aws_iam_policy_document.X.json` is taken whole); the document has parts the reader does not read
    (_DOCUMENT_PARTS_NOT_READ, dynamic blocks); a statement is built by an expression; there is no statement; or the
    text does not parse (a withheld, redacted text among them)."""
    if isinstance(value, str) and value.startswith(REDACTED_MARK):
        return "the policy text was withheld"
    refs = _policy_doc_refs(value)
    if refs:
        match = _DOCUMENT_JSON_RE.fullmatch(value.strip()) if isinstance(value, str) else None
        if match is None:
            names = sorted(set(refs))
            if isinstance(value, str) and "?" in value:  # a conditional: wording only, every branch is unresolved
                return (f"the value chooses between policy documents ({', '.join(names)})" if len(names) > 1
                        else f"the value chooses between {names[0]} and another value")
            if len(names) > 1:
                return f"the value combines policy documents ({', '.join(names)})"
            return f"the value wraps {names[0]} in an expression"
        target = nodes_by_id.get(_qualified(match.group(1), node.module_path))
        if target is None:
            return f"{match.group(1)} is not in the graph"
        return _policy_document_not_whole(target)
    try:
        doc = value if isinstance(value, (dict, list)) else _parse_jsonencode_string(value) if isinstance(value, str) else None
    except PARSE_ERRORS:
        return "the policy text does not parse"
    if not _whole_document(doc):
        return "a statement is built by an expression, or there is none"
    return ""


def attribute_statements(
    node: NodeRecord, attr: str, ctx: IamContext, nodes_by_id: dict[str, NodeRecord]
) -> list[Statement] | None:
    """The statements of one policy attribute, parsed as statements_for_node parses them, when they are the
    whole value of the attribute; None otherwise (not a policy attribute, or not_one_document says why not). A
    caller then falls back to its own reading; it never treats None as an empty policy."""
    if node.kind != "resource" or attr not in POLICY_ATTRS.get(node.type, ()) or attr not in node.attrs:
        return None
    value = node.attrs[attr]
    if not_one_document(node, value, nodes_by_id):
        return None
    if _policy_doc_refs(value):
        return _referenced_doc_statements(node, value, ctx, nodes_by_id)
    return parse_policy(value, node)


def all_account_ids(nodes: list[NodeRecord]) -> set[str]:
    ids: set[str] = set()
    for node in nodes:
        for match in ACCOUNT_RE.finditer(json.dumps(node.attrs, default=str)):
            ids.add(match.group(0))
    return ids
