"""Compute-then-persist sensitivity closure.

Sync parses and evaluates every file in memory first. This module then decides, over the whole
graph at once, which values can carry a secret, and returns attribute dictionaries with those
values already replaced by a marker. Only the scrubbed nodes are ever written to disk, so nothing
sensitive is persisted and nothing has to be redacted after the fact.

Sources of sensitivity:
  * variables and outputs declared `sensitive = true`
  * `sensitive(...)` calls
  * the key-name heuristic (password, token, secret, ...) as a secondary layer

Propagation runs to a fixed point in both directions where a value can carry the secret:
  * downstream: a local, output, resource attribute, module input, `for_each` or instance label
    derived from a secret is itself a secret (a module input bound to a variable that is secret in
    the caller makes the child variable secret too)
  * upstream: whatever feeds a sensitive child variable (the root variable, its default and tfvars
    value, a local, another module's output, a `for_each` whose key or value reaches the input)
    is the secret's origin and is secret too
References are extracted into graph edges from the parsed syntax before values are discarded, so
a scrubbed value keeps no text at all.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Any, Callable, cast

from infragraph_slicer import values
from infragraph_slicer.refs import extract_refs_with_meta
from infragraph_slicer.store import NodeRecord

META_KEYS = frozenset({"__is_block__", "__start_line__", "__end_line__"})
NON_INPUT_ATTRS = frozenset(
    {"source", "version", "providers", "count", "for_each", "depends_on", "__stack__"}
)
STACK_KEY = "__stack__"
REDACTED = "<redacted>"
SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|private_key|access_key|api_?key|passphrase|credential|(?:^|[_-])creds?(?:$|[_-])|connection_string|external_id|auth_(?:header|key)|(?:^|[_-])(?:pass|pwd)(?:$|[_-]))",
    re.IGNORECASE,
)
NON_SECRET_KEYS = frozenset({"http_tokens"})
_SENSITIVE_FN_RE = re.compile(r"(?<![A-Za-z0-9_])sensitive\s*\(")
_PLAIN_FLAG_RE = re.compile(r"^(?:\$\{)?\s*(?:true|false)\s*\}?$")
_DEP_OUTPUT_RE = re.compile(r"\bdependency\.([A-Za-z_][A-Za-z0-9_-]*)\.outputs\.([A-Za-z_][A-Za-z0-9_]*)")
# attributes of a module call that are not inputs to the called module
_MODULE_NON_FLOW = frozenset({"source", "version", "providers", "depends_on", "remote", "registry_source", STACK_KEY})
_NON_FLOW = frozenset({"depends_on", STACK_KEY})


def join_id(prefix: str, ident: str) -> str:
    return f"{prefix}.{ident}" if prefix else ident


def resolve_ref(ref: str, prefix: str, node_ids: set[str] | frozenset[str]) -> str | None:
    """The node id a reference extracted by refs.py names, seen from module path `prefix`."""
    candidate = join_id(prefix, ref)
    if ref.startswith("module."):
        parts = ref.split(".")
        if len(parts) == 3:
            candidate = join_id(prefix, f"module.{parts[1]}.output.{parts[2]}")
        elif len(parts) == 2:
            candidate = join_id(prefix, ref)
    return candidate if candidate in node_ids else None


def is_redacted(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(REDACTED)


def is_plain_flag(value: Any) -> bool:
    """A boolean is a switch, not a secret, whatever its attribute is called (numbers still redact)."""
    if isinstance(value, bool):
        return True
    return isinstance(value, str) and _PLAIN_FLAG_RE.match(value) is not None


def key_is_secret(key: Any, value: Any) -> bool:
    """The key-name heuristic (secondary layer): a secret-looking key whose value is not a switch."""
    return (
        isinstance(key, str)
        and key not in NON_SECRET_KEYS
        and SENSITIVE_KEY_RE.search(key) is not None
        and not is_plain_flag(value)
    )


def redact_keeping_refs(value: Any) -> str:
    """The marker for a redacted `value`; the references it holds survive as `${ref}` so bindings stay.

    Nothing literal from `value` is kept, so the marker can be stored and printed freely."""
    info = extract_refs_with_meta(value)
    parts = [f"${{{ref}}}" for ref in info.refs]
    if info.uses_each:
        parts.append("${each.key}")
    if info.uses_count:
        parts.append("${count.index}")
    return REDACTED + "".join(parts)


def _template_pieces(text: str) -> list[tuple[int, int]]:
    """(start, end) of every top-level `${...}` of `text`, end inclusive of the closing brace."""
    found: list[tuple[int, int]] = []
    index = 0
    while True:
        start = text.find("${", index)
        if start < 0:
            return found
        if start > 0 and text[start - 1] == "$":  # `$${` is an escaped literal, not an interpolation
            index = start + 2
            continue
        end = values._template_end(text, start)  # pyright: ignore[reportPrivateUsage]
        found.append((start, end))
        index = end + 1


def _reduce_nested(body: str, secret: Callable[[str], bool] | None) -> str:
    """An expression body with every string literal that holds an interpolation cut down to its interpolations.

    `jsonencode({a = "pre-${var.s}-post"})` becomes `jsonencode({a = "${var.s}"})`: the text around a nested
    template can be derived from the secret it interpolates, exactly as at the top level. When `secret` is
    given, a literal whose interpolations are all non-secret keeps its text."""
    out: list[str] = []
    i, n = 0, len(body)
    while i < n:
        if body[i] != '"':
            out.append(body[i])
            i += 1
            continue
        j = i + 1
        while j < n and body[j] != '"':
            if body[j] == "\\":
                j += 2
            elif body[j] in "$%" and body.startswith("{", j + 1):
                j = values._template_end(body, j) + 1  # pyright: ignore[reportPrivateUsage]
            else:
                j += 1
        literal = body[i + 1 : j]
        reduce = "${" in literal and (secret is None or any(secret(inner) for inner in expression_bodies(literal)))
        out.append('"' + (keep_references_only(literal, secret) if reduce else literal) + '"')
        i = j + 1
    return "".join(out)


def keep_references_only(text: str, secret: Callable[[str], bool] | None = None) -> str:
    """A string that references a secret, without the literal text spliced around its interpolations.

    `"${var.secret}-LITERAL"` keeps `${var.secret}`: once interpolated, the text beside a secret can be a
    value derived from it, so only the `${...}` expressions survive. Inside an expression the same rule
    applies to nested templates (`jsonencode`, `format`, `join` arguments); the references and the
    non-secret structure around them stay."""
    if "${" not in text:
        return text
    return "".join("${" + _reduce_nested(text[start + 2 : end], secret) + "}" for start, end in _template_pieces(text))


_KEY_TOKEN_RE = re.compile(r'(?:"([^"\\\n]*)"|([A-Za-z_][A-Za-z0-9_-]*))[ \t]*(?:=(?![=>])|:)')


def _string_end(body: str, i: int) -> int:
    """Index of the quote closing the string literal that opens at `body[i]` (templates and escapes skipped)."""
    j, n = i + 1, len(body)
    while j < n and body[j] != '"':
        if body[j] == "\\":
            j += 2
        elif body[j] in "$%" and body.startswith("{", j + 1):
            j = values._template_end(body, j) + 1  # pyright: ignore[reportPrivateUsage]
        else:
            j += 1
    return j


def _value_end(body: str, i: int) -> int:
    """Where the object-constructor value that starts at `body[i]` ends: the next `,`, newline or closer at depth 0."""
    depth, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == '"':
            i = _string_end(body, i) + 1
            continue
        if c in "{[(":
            depth += 1
        elif c in "}])":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and c in ",\n":
            return i
        i += 1
    return n


def _rewrite_body(body: str, secret_keys: bool, all_literals: bool) -> str:
    """An expression body with the literals a secret could hide in cut out.

    `secret_keys`: the value of every secret-named object-constructor key (`{password = "x"}`, `{"api_key" = "x"}`)
    becomes a marker. `all_literals`: every plain string literal (not an index selector) becomes a marker, for
    an expression that references a secret (`format("LIT %s", var.pw)`, `try(local.c.db_password, "LIT")`).
    Strings that hold interpolations are rewritten inside; their references stay."""
    out: list[str] = []
    i, n = 0, len(body)
    prev, newline = "", True
    while i < n:
        c = body[i]
        if c in " \t\r":
            out.append(c)
            i += 1
            continue
        if c == "\n":
            newline = True
            out.append(c)
            i += 1
            continue
        key = _KEY_TOKEN_RE.match(body, i) if (c == '"' or c.isalpha() or c == "_") and (prev in "{," or newline) else None
        if key is not None:
            name = key.group(1) if key.group(1) is not None else key.group(2)
            end = _value_end(body, key.end())
            value = body[key.end() : end]
            if secret_keys and name not in NON_SECRET_KEYS and SENSITIVE_KEY_RE.search(name) and not is_plain_flag(value.strip()):
                out.append(body[i : key.end()] + ' "' + redact_keeping_refs(value) + '"')
                i, prev, newline = end, '"', False
                continue
        if c == '"':
            j = _string_end(body, i)
            literal = body[i + 1 : j]
            if "${" in literal:
                text = _rewrite_template_text(literal, secret_keys, all_literals)
            elif all_literals and literal and prev != "[":
                text = REDACTED
            else:
                text = literal
            out.append('"' + text + '"')
            i, prev, newline = j + 1, '"', False
            continue
        out.append(c)
        prev, newline = c, False
        i += 1
    return "".join(out)


def _rewrite_template_text(text: str, secret_keys: bool, all_literals: bool) -> str:
    """`text` with the body of every top-level `${...}` rewritten by `_rewrite_body`."""
    out: list[str] = []
    last = 0
    for start, end in _template_pieces(text):
        out.append(text[last:start])
        out.append("${" + _rewrite_body(text[start + 2 : end], secret_keys, all_literals) + "}")
        last = end + 1
    out.append(text[last:])
    return "".join(out)


def redact_secret_keyed_literals(text: str) -> str:
    """`text` with the value of every secret-named object key inside its expressions cut to a marker."""
    return _rewrite_template_text(text, True, False) if "${" in text else text


def _strings(value: Any) -> list[str]:
    out: list[str] = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, (list, tuple)):
        for item in value:
            out.extend(_strings(item))
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                out.append(key)
            out.extend(_strings(item))
    return out


def mask_strings(body: str) -> str:
    """`body` with the inside of every string literal blanked (length and quotes kept)."""
    out: list[str] = []
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c != '"':
            out.append(c)
            i += 1
            continue
        out.append(c)
        i += 1
        while i < n and body[i] != '"':
            if body[i] == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
            elif body[i] in "$%" and body.startswith("{", i + 1):
                end = values._template_end(body, i)  # pyright: ignore[reportPrivateUsage]
                out.append(" " * (end + 1 - i))
                i = end + 1
            else:
                out.append(" ")
                i += 1
        if i < n:
            out.append('"')
            i += 1
    return "".join(out)


def split_template(text: str) -> tuple[list[str], bool]:
    """(`${...}` bodies of `text`, text sits outside them). A `$${` is an escaped literal."""
    bodies: list[str] = []
    outside = False
    index = 0
    while index < len(text):
        start = text.find("${", index)
        if start < 0:
            outside = outside or bool(text[index:].strip())
            break
        if start > 0 and text[start - 1] == "$":
            outside = True
            index = start + 2
            continue
        outside = outside or bool(text[index:start].strip())
        end = values._template_end(text, start)  # pyright: ignore[reportPrivateUsage]
        bodies.append(text[start + 2 : end])
        index = end + 1
    return bodies, outside


def expression_bodies(text: str) -> list[str]:
    """Every expression body of `text`, including the ones inside templates nested in string literals."""
    out: list[str] = []
    for body in split_template(text)[0]:
        out.append(body)
        i, n = 0, len(body)
        while i < n:
            if body[i] != '"':
                i += 1
                continue
            j = i + 1
            while j < n and body[j] != '"':
                if body[j] == "\\":
                    j += 2
                elif body[j] in "$%" and body.startswith("{", j + 1):
                    j = values._template_end(body, j) + 1  # pyright: ignore[reportPrivateUsage]
                else:
                    j += 1
            literal = body[i + 1 : j]
            if "${" in literal:
                out.extend(expression_bodies(literal))
            i = j + 1
    return out


_GET_ENV_RE = re.compile(r"(?<![A-Za-z0-9_.])get_env\s*\(\s*\"([^\"]*)\"")
_KEY_LITERAL_RE = re.compile(
    r"\[\s*\"([^\"]*)\"\s*\]|(?<![A-Za-z0-9_.])(?:lookup|try|can|element|get|index)\s*\([^\"()]*,\s*\"([^\"]*)\""
)
_ACCESS_ROOT_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(data\.[A-Za-z_]\w*\.[A-Za-z_]\w*|module\.[A-Za-z_]\w*\.[A-Za-z_]\w*"
    r"|(?:var|local|output)\.[A-Za-z_]\w*|[A-Za-z_]\w*\.[A-Za-z_]\w*)"
)
_ACCESS_SUFFIX_RE = re.compile(r"\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_-]*)|\[\s*\"([^\"]*)\"\s*\]|\[[^\]\"]*\])")
_LOOKUP_PRE_RE = re.compile(r"(?:lookup|try|can|element|get|index)\s*\(\s*$")
_LOOKUP_KEY_RE = re.compile(r"\s*,\s*\"([^\"]*)\"")


def expression_is_secret(raw: Any) -> bool:
    """Text-only test of an expression: `sensitive(...)`, a secret-looking identifier or attribute name,
    `get_env("..._TOKEN")`, or a secret-named map key reached by index or lookup (`m["db_password"]`)."""
    if has_sensitive_call(raw):
        return True
    for text in _strings(raw):
        for body in expression_bodies(text):
            if SENSITIVE_KEY_RE.search(mask_strings(body)):
                return True
            if any(key_is_secret(name, "x") for name in _GET_ENV_RE.findall(body)):
                return True
            for found in _KEY_LITERAL_RE.finditer(body):
                if key_is_secret(found.group(1) or found.group(2) or "", "x"):
                    return True
    return False


def derivation_state(record: Any) -> str:
    """`secret`, `unresolved` or `ok` for what a value was derived from.

    A derivation is the evaluator's account of what a value came from: the expressions it passed through
    (`exprs`), the map keys and names it selected (`keys`), and whether the walk was cut short
    (`incomplete`). The evaluator records; this decides. A walk that was cut short and shows no secret
    is UNRESOLVED: a value is never kept on the strength of an inspection that did not finish."""
    if not isinstance(record, dict):
        return "unresolved"
    rec = cast("dict[str, Any]", record)
    if any(expression_is_secret(e) for e in rec.get("exprs") or ()) or any(key_is_secret(k, "x") for k in rec.get("keys") or ()):
        return "secret"
    return "unresolved" if rec.get("incomplete") else "ok"


DERIVE_KEY = "__derive__"
UNRESOLVED_TRACE = "UNRESOLVED (derivation could not be fully inspected)"


def _put_path(obj: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    for part in parts[:-1]:
        nxt = obj.get(part)
        if not isinstance(nxt, dict):
            return
        obj = cast("dict[str, Any]", nxt)
    if parts[-1] in obj:
        obj[parts[-1]] = value


def apply_derivations(value: Any) -> Any:
    """Metadata with every recorded derivation decided: a slot derived from a secret becomes the marker, one
    that was not fully inspected becomes UNRESOLVED, and the records themselves are dropped."""
    if isinstance(value, list):
        return [apply_derivations(item) for item in cast("list[Any]", value)]
    if not isinstance(value, dict):
        return value
    src = cast("dict[str, Any]", value)
    out: dict[str, Any] = {k: apply_derivations(v) for k, v in src.items() if k != DERIVE_KEY}
    records = src.get(DERIVE_KEY)
    for path, record in (cast("dict[str, Any]", records).items() if isinstance(records, dict) else ()):
        if path.startswith("inputs."):
            continue  # a stack input is an attribute of the node: decided with the rest of the node
        state = derivation_state(record)
        if state != "ok":
            _put_path(out, path, REDACTED if state == "secret" else UNRESOLVED_TRACE)
    return out


def has_sensitive_call(value: Any) -> bool:
    return any("${" in text and _SENSITIVE_FN_RE.search(text) is not None for text in _strings(value))


def scrub_plain(value: Any) -> Any:
    """Key-name heuristic only, for values that carry no references (tfvars, plan and state data)."""
    if isinstance(value, dict):
        return {
            str(key): REDACTED if key_is_secret(key, item) else scrub_plain(item)
            for key, item in value.items()
            if key not in META_KEYS
        }
    if isinstance(value, list):
        return [scrub_plain(item) for item in value]
    return value


def _has_secret_key(value: Any) -> bool:
    if isinstance(value, dict):
        return any(
            key not in META_KEYS and (key_is_secret(key, item) or _has_secret_key(item))
            for key, item in cast("dict[Any, Any]", value).items()
        )
    if isinstance(value, list):
        return any(_has_secret_key(item) for item in cast("list[Any]", value))
    return False


def _selected_has_secret(value: Any, keys: list[str | None]) -> bool:
    """Whether what `keys` select out of `value` (a map held by a local or variable) can hold a secret-named key."""
    cur = value
    for key in keys:
        if isinstance(cur, list) and len(cast("list[Any]", cur)) == 1:
            cur = cast("list[Any]", cur)[0]
        if key is None or not isinstance(cur, dict):
            break  # an index the closure cannot follow: the whole remainder is what is selected
        mapping = cast("dict[Any, Any]", cur)
        if key not in mapping:
            return False
        cur = mapping[key]
    return _has_secret_key(cur)


def accessed_paths(body: str) -> list[tuple[str, list[str | None]]]:
    """(reference, keys selected from it) for each reference in an expression body.

    `local.cfg["db_password"]`, `local.cfg.token`, `lookup(local.cfg, "api_token", "")` and
    `local.nested.creds["secret_key"]` select ["db_password"], ["token"], ["api_token"], ["creds", "secret_key"];
    an index that is not a string literal selects None; a bare reference selects nothing (the whole value)."""
    masked = mask_strings(body)
    found: list[tuple[str, list[str | None]]] = []
    for root in _ACCESS_ROOT_RE.finditer(masked):
        pos = root.end()
        keys: list[str | None] = []
        while True:
            hit = _ACCESS_SUFFIX_RE.match(body, pos)
            if hit is None:
                break
            keys.append(hit.group(1) if hit.group(1) is not None else hit.group(2))
            pos = hit.end()
        if not keys and _LOOKUP_PRE_RE.search(masked[: root.start()]):
            lookup = _LOOKUP_KEY_RE.match(body, pos)
            if lookup is not None:
                keys.append(lookup.group(1))
        found.append((root.group(1), keys))
    return found


@dataclass
class Closure:
    """The result of the closure: scrubbed nodes plus what was found secret."""

    nodes: list[NodeRecord]
    secret_ids: frozenset[str] = frozenset()  # variables, locals and outputs that carry a secret
    secret_attrs: dict[str, frozenset[str]] = field(default_factory=dict)  # node id -> top-level attrs scrubbed
    opaque_ids: frozenset[str] = frozenset()  # nodes whose count/for_each keys derive from a secret
    tfvars: dict[str, Any] = field(default_factory=dict)

    def is_secret_attr(self, node_id: str, attr: str) -> bool:
        return attr in self.secret_attrs.get(node_id, ())


class _Solver:
    def __init__(self, nodes: list[NodeRecord]) -> None:
        self.nodes = nodes
        self.by_id = {n.id: n for n in nodes}
        self.ids = frozenset(self.by_id)
        self.secret: set[str] = set()
        self.origin: set[str] = set()  # variables whose value is the secret itself (declared, or feeding one)
        self.inferred: set[str] = set()
        self.attrs: dict[str, set[str]] = {}  # node id -> top-level attrs holding a secret (used for plan data)
        self.whole: dict[str, set[str]] = {}  # the subset replaced as a whole (the rest is scrubbed in place)
        self.opaque: set[str] = set()
        self._refs: dict[tuple[str, str], list[str]] = {}
        self._calls: dict[tuple[str, str], bool] = {}
        self._access: dict[tuple[str, str], bool] = {}
        self.unresolved: dict[str, set[str]] = {}  # stack node id -> inputs whose derivation was not fully inspected
        self.stack_by_path: dict[str, str] = {
            str(n.attrs[STACK_KEY].get("path")): n.id
            for n in nodes
            if n.kind == "module" and isinstance(n.attrs.get(STACK_KEY), dict)
        }
        self.dep_target: dict[str, dict[str, str]] = {}
        for n in nodes:
            meta = n.attrs.get(STACK_KEY) if n.kind == "module" else None
            if isinstance(meta, dict):
                self.dep_target[n.id] = {
                    str(d.get("name")): self.stack_by_path[str(d.get("target"))]
                    for d in meta.get("dependencies") or []
                    if isinstance(d, dict)
                    and d.get("kind") == "dependency"
                    and str(d.get("target")) in self.stack_by_path
                }
        for n in nodes:
            if n.kind == "module" and isinstance(n.attrs.get(STACK_KEY), dict):
                # a stack input whose variable never reached the graph (budget cut, parse error, replaced file):
                # nothing says it is not a secret, so it is not kept
                for attr in n.attrs:
                    if attr not in NON_INPUT_ATTRS and attr not in _MODULE_NON_FLOW and attr not in META_KEYS:
                        if f"{n.id}.var.{attr}" not in self.ids:
                            self._mark(n.id, attr, whole=True)
        for n in nodes:
            meta = n.attrs.get(STACK_KEY) if n.kind == "module" else None
            records = meta.get(DERIVE_KEY) if isinstance(meta, dict) else None
            for slot, record in (records.items() if isinstance(records, dict) else ()):
                if not str(slot).startswith("inputs.") or str(slot)[7:] not in n.attrs:
                    continue
                attr, state = str(slot)[7:], derivation_state(record)
                if state == "secret":
                    self._mark(n.id, attr, whole=True)
                    if f"{n.id}.var.{attr}" in self.ids:
                        self.secret.add(f"{n.id}.var.{attr}")
                        self.origin.add(f"{n.id}.var.{attr}")
                elif state == "unresolved":
                    self.unresolved.setdefault(n.id, set()).add(attr)
        for n in nodes:
            if n.kind in ("variable", "output") and n.attrs.get("sensitive") is True:
                self.secret.add(n.id)
                if n.kind == "variable":
                    self.origin.add(n.id)

    # -- helpers
    def refs(self, node: NodeRecord, attr: str) -> list[str]:
        """Node ids the attribute's expressions reference (own module scope), plus dependency outputs."""
        key = (node.id, attr)
        hit = self._refs.get(key)
        if hit is None:
            value = node.attrs.get(attr)
            info = extract_refs_with_meta(value)
            out = [r for r in (resolve_ref(ref, node.module_path, self.ids) for ref in info.refs) if r]
            deps = self.dep_target.get(node.id)
            if deps:
                for text in _strings(value):
                    for name, output in _DEP_OUTPUT_RE.findall(text):
                        target = deps.get(name)
                        if target is not None and f"{target}.output.{output}" in self.ids:
                            out.append(f"{target}.output.{output}")
            hit = self._refs[key] = out
        return hit

    def accesses_secret(self, value: Any, prefix: str) -> bool:
        """An expression that reaches a secret by key: `local.cfg["db_password"]`, `lookup(local.cfg, "api_token", x)`,
        `try(local.cfg.token, x)`, or a whole map (`values(local.cfg)`, `merge(...)`, `element(...)`) that holds a
        secret-named key. Such a value is derived from the secret, whatever the map itself is called."""
        for text in _strings(value):
            if "${" not in text:
                continue
            for body in expression_bodies(text):
                for ref, keys in accessed_paths(body):
                    node_id = resolve_ref(ref, prefix, self.ids)
                    if node_id is None:
                        continue
                    if any(key_is_secret(k, "x") for k in keys if k is not None):
                        return True
                    node = self.by_id[node_id]
                    attr = _NAMED_VALUE_ATTR.get(node.kind)
                    if attr is not None and _selected_has_secret(node.attrs.get(attr), keys):
                        return True
        return False

    def calls_sensitive(self, node: NodeRecord, attr: str) -> bool:
        key = (node.id, attr)
        hit = self._calls.get(key)
        if hit is None:
            hit = self._calls[key] = has_sensitive_call(node.attrs.get(attr))
        return hit

    def accesses(self, node: NodeRecord, attr: str) -> bool:
        key = (node.id, attr)
        hit = self._access.get(key)
        if hit is None:
            hit = self._access[key] = self.accesses_secret(node.attrs.get(attr), node.module_path)
        return hit

    def _mark(self, node_id: str, attr: str, whole: bool = False) -> bool:
        """Record that `attr` holds a secret. `whole` replaces the entire value; otherwise only the
        sub-expressions that carry the secret are scrubbed, so the rest of a block stays queryable."""
        bucket = self.attrs.setdefault(node_id, set())
        changed = attr not in bucket
        bucket.add(attr)
        if whole and attr not in self.whole.setdefault(node_id, set()):
            self.whole[node_id].add(attr)
            changed = True
        return changed

    def _taint(self, node_id: str) -> bool:
        if node_id in self.secret:
            return False
        self.secret.add(node_id)
        return True

    def _flow_attrs(self, node: NodeRecord) -> list[str]:
        skip = _MODULE_NON_FLOW if node.kind == "module" else _NON_FLOW
        return [a for a in node.attrs if a not in skip and a not in META_KEYS]

    # -- passes
    def downstream(self) -> bool:
        changed = False
        for node in self.nodes:
            if node.kind == "variable":
                continue
            for attr in self._flow_attrs(node):
                hit = (
                    self.calls_sensitive(node, attr)
                    or any(r in self.secret for r in self.refs(node, attr))
                    or self.accesses(node, attr)
                )
                if not hit:
                    continue
                changed |= self._mark(node.id, attr, whole=attr in ("for_each", "count"))
                if node.kind in ("local", "output"):
                    changed |= self._taint(node.id)
                elif node.kind == "module" and attr not in NON_INPUT_ATTRS:
                    child = f"{node.id}.var.{attr}"
                    if child in self.ids:
                        changed |= self._taint(child)
                if attr == "for_each" and node.kind in ("resource", "data", "module"):
                    if node.id not in self.opaque:
                        self.opaque.add(node.id)
                        changed = True
        return changed

    def _feed_upstream(self, node: NodeRecord, attr: str) -> bool:
        """Everything the expression references is the origin of a secret: taint it and what feeds it."""
        changed = False
        stack = [(node, attr)]
        seen: set[tuple[str, str]] = set()
        while stack:
            owner, name = stack.pop()
            if (owner.id, name) in seen:
                continue
            seen.add((owner.id, name))
            for ref in self.refs(owner, name):
                target = self.by_id[ref]
                if target.kind not in ("variable", "local", "output"):
                    continue
                if self._taint(ref):
                    self.inferred.add(ref)
                    changed = True
                if target.kind in ("local", "output"):
                    changed |= self._mark(ref, "value", whole=True)
                    stack.append((target, "value"))
                elif target.kind == "variable":
                    changed |= self._mark(ref, "default", whole=True)
                    if ref not in self.origin:
                        self.origin.add(ref)
                        changed = True
        return changed

    def upstream(self) -> bool:
        changed = False
        for node in self.nodes:
            if node.kind != "module":
                continue
            has_each = "for_each" in node.attrs
            has_count = "count" in node.attrs
            for attr, value in node.attrs.items():
                if attr in NON_INPUT_ATTRS or attr in _MODULE_NON_FLOW or attr in META_KEYS:
                    continue
                if f"{node.id}.var.{attr}" not in self.origin:
                    continue
                changed |= self._mark(node.id, attr, whole=True)
                changed |= self._feed_upstream(node, attr)
                info = extract_refs_with_meta(value)
                for flag, name in ((info.uses_each and has_each, "for_each"), (info.uses_count and has_count, "count")):
                    if flag:
                        changed |= self._mark(node.id, name, whole=True)
                        changed |= self._feed_upstream(node, name)
                        if name == "for_each" and node.id not in self.opaque:
                            self.opaque.add(node.id)
                            changed = True
        return changed

    def solve(self) -> None:
        while True:
            changed = self.downstream()
            changed |= self.upstream()
            for vid in list(self.secret):
                target = self.by_id.get(vid)
                if target is None:
                    continue
                if target.kind == "variable":
                    changed |= self._mark(vid, "default", whole=True)
                elif target.kind in ("local", "output"):
                    changed |= self._mark(vid, "value", whole=True)
            if not changed:
                return


class _Scrubber:
    def __init__(self, solver: _Solver, node: NodeRecord) -> None:
        self.solver = solver
        self.node = node
        self.keys = 0

    def _secret_expr(self, value: Any) -> bool:
        return has_sensitive_call(value) or self.solver.accesses_secret(value, self.node.module_path) or any(
            r in self.solver.secret
            for r in (
                resolve_ref(ref, self.node.module_path, self.solver.ids)
                for ref in extract_refs_with_meta(value).refs
            )
            if r
        )

    def scrub(self, value: Any) -> Any:
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for key, item in value.items():
                if key in META_KEYS:
                    continue
                name = str(key)
                if isinstance(key, str) and self._secret_expr(key):
                    self.keys += 1
                    name = f"<redacted:{self.keys}>"
                out[name] = redact_keeping_refs(item) if key_is_secret(key, item) else self.scrub(item)
            return out
        if isinstance(value, list):
            return [self.scrub(item) for item in value]
        if isinstance(value, str) and has_sensitive_call(value):
            return redact_keeping_refs(value)  # sensitive(...) wraps a literal: never keep the text
        if isinstance(value, str) and self._secret_expr(value):
            reduced = keep_references_only(value, lambda body: self._secret_expr("${" + body + "}"))
            return redact_secret_keyed_literals(reduced)
        if isinstance(value, str):
            return redact_secret_keyed_literals(value)  # `{password = "x"}` inside an expression holds a secret
        return value


_NAMED_VALUE_ATTR = {"variable": "default", "local": "value", "output": "value"}


def _named_secret(node: NodeRecord, attr: str, value: Any) -> bool:
    """The key-name heuristic applied to the NAME of a variable, local or output (`db_password`)."""
    return _NAMED_VALUE_ATTR.get(node.kind) == attr and key_is_secret(node.name, value)


def _scrub_node(solver: _Solver, node: NodeRecord) -> NodeRecord:
    forced = solver.whole.get(node.id, set())
    scrubber = _Scrubber(solver, node)
    attrs: dict[str, Any] = {}
    for attr, value in node.attrs.items():
        if attr in META_KEYS:
            continue
        if attr == STACK_KEY:
            attrs[attr] = scrub_plain(apply_derivations(value))  # evaluated metadata, its derivations decided here
        elif attr in forced:
            attrs[attr] = REDACTED
        elif attr in solver.unresolved.get(node.id, ()):
            attrs[attr] = '${tg_unresolved("derivation could not be fully inspected")}'
        elif key_is_secret(attr, value) or _named_secret(node, attr, value):
            attrs[attr] = redact_keeping_refs(value)  # secret-looking key, or a variable/local/output NAME
        else:
            attrs[attr] = scrubber.scrub(value)
    if node.kind == "variable" and node.id in solver.secret:
        attrs["sensitive"] = True
        if node.id in solver.inferred:
            attrs["sensitive_inferred"] = True
    return replace(node, attrs=attrs)


def compute(nodes: list[NodeRecord], tfvars: dict[str, Any] | None = None) -> Closure:
    """Run the closure over every node of the graph and return the scrubbed result."""
    solver = _Solver(nodes)
    solver.solve()
    scrubbed = [_scrub_node(solver, node) for node in nodes]
    clean_vars: dict[str, Any] = {}
    for name, value in (tfvars or {}).items():
        if f"var.{name}" in solver.secret or key_is_secret(name, value):
            clean_vars[name] = REDACTED
        else:
            clean_vars[name] = scrub_plain(value)
    return Closure(
        nodes=scrubbed,
        secret_ids=frozenset(solver.secret),
        secret_attrs={k: frozenset(v) for k, v in solver.attrs.items()},
        opaque_ids=frozenset(solver.opaque),
        tfvars=clean_vars,
    )
