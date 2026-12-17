"""Where a Terragrunt value was written: file and line of every literal that contributes to it.

Static and text-only. A stack input (or `terraform.source`) is traced from the expression that defines it
through `local.x`, `include.<name>.locals.x`, `read_terragrunt_config(...).locals.x` and string interpolation
down to the literals, and each literal is reported as `file:line` (relative to the sync root) with the chain
of steps that led to it. Only locations and identifiers are produced, never a value.

The tracer decides nothing about secrets. It also records what the value was derived from (the expressions
it passed through, the names and keys it selected, whether the walk was cut short) as a derivation record;
`sensitivity` is the only module that reads that record and decides what is secret.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from infragraph_slicer import sensitivity, values

MAX_STEPS = 400  # expression nodes visited per traced value
MAX_SOURCES = 24  # contributing literals listed per value; beyond it the value is reported UNRESOLVED
MAX_DEPTH = 12

# ------------------------------------------------------------------ line locator

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_HEREDOC_RE = re.compile(r"<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n")


class _Locator:
    """Maps the attribute and block names of an HCL file to the line they start on."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.n = len(text)
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.out: dict[tuple[str, ...], int] = {}

    def line(self, index: int) -> int:
        return bisect_right(self.starts, index)

    def _comment_end(self, i: int) -> int:
        t = self.text
        if t.startswith("/*", i):
            end = t.find("*/", i + 2)
            return self.n if end < 0 else end + 2
        end = t.find("\n", i)
        return self.n if end < 0 else end

    def _string_end(self, i: int) -> int:
        """`i` is at the opening quote; the index after the closing one."""
        t = self.text
        i += 1
        while i < self.n:
            c = t[i]
            if c == "\\":
                i += 2
            elif c == '"':
                return i + 1
            elif c in "$%" and t.startswith("{", i + 1):
                i = self._braces_end(i + 2)
            else:
                i += 1
        return self.n

    def _braces_end(self, i: int) -> int:
        """`i` is just after an opening `{`; the index after its matching `}`."""
        depth = 1
        t = self.text
        while i < self.n:
            c = t[i]
            if c == '"':
                i = self._string_end(i)
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return i + 1
            i += 1
        return self.n

    def _heredoc_end(self, i: int) -> int:
        m = _HEREDOC_RE.match(self.text, i)
        if m is None:
            return i + 2
        marker = m.group(1)
        pos = m.end()
        while pos < self.n:
            eol = self.text.find("\n", pos)
            eol = self.n if eol < 0 else eol
            if self.text[pos:eol].strip() == marker:
                return eol
            pos = eol + 1
        return self.n

    def _skip_blank(self, i: int, newlines: bool = True) -> int:
        t = self.text
        while i < self.n:
            c = t[i]
            if c in " \t\r" or (newlines and c in "\n,"):
                i += 1
            elif c == "#" or t.startswith("//", i) or t.startswith("/*", i):
                i = self._comment_end(i)
            else:
                break
        return i

    def _expr_end(self, i: int, in_object: bool) -> int:
        """End of an expression: a depth-0 newline (or comma inside an object), or the container's closing brace."""
        t = self.text
        depth = 0
        while i < self.n:
            c = t[i]
            if c == '"':
                i = self._string_end(i)
                continue
            if c == "<" and t.startswith("<<", i) and _HEREDOC_RE.match(t, i):
                i = self._heredoc_end(i)
                continue
            if c == "#" or t.startswith("//", i) or t.startswith("/*", i):
                i = self._comment_end(i)
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    return i
                depth -= 1
            elif depth == 0 and (c == "\n" or (in_object and c == ",")):
                return i
            i += 1
        return self.n

    def _value(self, i: int, path: tuple[str, ...], in_object: bool) -> int:
        i = self._skip_blank(i, newlines=False)
        if i < self.n and self.text[i] == "{":
            i = self.body(i + 1, path, True)
        return self._expr_end(i, in_object)

    def body(self, i: int, path: tuple[str, ...], is_object: bool, top: bool = False) -> int:
        t = self.text
        while True:
            i = self._skip_blank(i)
            if i >= self.n:
                return self.n
            if t[i] == "}":
                return self.n if top else i + 1
            start = i
            if t[i] == '"':
                end = self._string_end(i)
                key = t[i + 1 : end - 1]
                i = end
            else:
                m = _IDENT_RE.match(t, i)
                if m is None:
                    i = self._expr_end(i + 1, is_object)
                    continue
                key = m.group(0)
                i = m.end()
            j = self._skip_blank(i, newlines=False)
            if j < self.n and t[j] in "=:" and not t.startswith("==", j):
                self.out.setdefault((*path, key), self.line(start))
                i = self._value(j + 1, (*path, key), is_object)
                continue
            # block: labels then `{`
            while j < self.n and (t[j] == '"' or _IDENT_RE.match(t, j)):
                if t[j] == '"':
                    j = self._string_end(j)
                else:
                    m2 = _IDENT_RE.match(t, j)
                    assert m2 is not None
                    j = m2.end()
                j = self._skip_blank(j, newlines=False)
            if j < self.n and t[j] == "{":
                self.out.setdefault((*path, key), self.line(start))
                i = self.body(j + 1, (*path, key), False)
            else:
                i = self._expr_end(j, is_object)


def locate(text: str) -> dict[tuple[str, ...], int]:
    """`("inputs", "tags", "Env") -> line`: where each attribute or block name of `text` starts (1-based)."""
    loc = _Locator(text)
    try:
        loc.body(0, (), False, top=True)
    except RecursionError:  # pathological nesting: whatever was found stays, the rest falls back to a parent's line
        pass
    return loc.out


# ------------------------------------------------------------------ expression scanning

_REF_SUFFIX_RE = re.compile(r"\s*\.\s*(locals|inputs)\b(?:\s*\.\s*([A-Za-z_][A-Za-z0-9_-]*)|\s*\[\s*\"([^\"]+)\"\s*\])?")
_LOCAL_RE = re.compile(r"(?<![A-Za-z0-9_.])local\s*\.\s*([A-Za-z_][A-Za-z0-9_-]*)")
_INCLUDE_RE = re.compile(r"(?<![A-Za-z0-9_.])include\s*\.\s*([A-Za-z_][A-Za-z0-9_-]*)((?:\s*\.\s*[A-Za-z_][A-Za-z0-9_-]*)*)")
_DEP_RE = re.compile(r"(?<![A-Za-z0-9_.])dependency\s*\.\s*([A-Za-z_][A-Za-z0-9_-]*)\s*\.\s*outputs\s*\.\s*([A-Za-z_][A-Za-z0-9_-]*)")
_READ_RE = re.compile(r"(?<![A-Za-z0-9_.])read_terragrunt_config\s*\(")
_LITERAL_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_.])(?:true|false|null|[0-9]+(?:\.[0-9]+)?)(?![A-Za-z0-9_])")


_mask_strings = sensitivity.mask_strings
split_template = sensitivity.split_template


def _paren_arg(body: str, masked: str, open_index: int) -> tuple[str, int] | None:
    """The text between the parenthesis at `open_index` and its match, and the index after it."""
    depth = 0
    for i in range(open_index, len(masked)):
        c = masked[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return body[open_index + 1 : i], i + 1
    return None


# ------------------------------------------------------------------ file context


@dataclass
class FileCtx:
    """One parsed config file as the tracer sees it."""

    path: Path
    rel: str
    text: str
    data: dict[str, Any]
    locals_raw: dict[str, Any]
    scope: Any  # terragrunt.Scope the file's functions evaluate in
    includes: dict[str, "FileCtx"] = field(default_factory=dict)
    _lines: dict[tuple[str, ...], int] | None = None

    def line(self, path: tuple[str, ...]) -> int:
        if self._lines is None:
            self._lines = locate(self.text)
        for size in range(len(path), 0, -1):
            hit = self._lines.get(path[:size])
            if hit is not None:
                return hit
        return 1


@dataclass(frozen=True)
class Origin:
    """An expression that defines a value: `raw` sits at `path` of `fc`; `select` picks one key of a map expression."""

    fc: FileCtx
    raw: Any
    path: tuple[str, ...]
    select: str | None = None

    @property
    def line(self) -> int:
        return self.fc.line(self.path)


@dataclass
class Trace:
    sources: list[dict[str, Any]] = field(default_factory=list)
    unresolved: str = ""
    incomplete: bool = False  # part of the expression was never inspected (budget, or a step that could not be followed)
    exprs: list[str] = field(default_factory=list)  # every expression text the value passed through
    keys: list[str] = field(default_factory=list)  # every name or map key the walk selected
    steps: int = 0
    _seen: set[tuple[Any, ...]] = field(default_factory=set)
    _exprs_seen: set[str] = field(default_factory=set)
    visited: set[tuple[Any, ...]] = field(default_factory=set)  # (file, local, select) already followed
    soft_miss: bool = False  # a map expression lacked the selected key (fine while another map has it)

    def add(self, file: str, line: int, kind: str, via: list[str]) -> None:
        key = (file, line, kind)
        if key in self._seen:
            return
        self._seen.add(key)
        if len(self.sources) >= MAX_SOURCES:
            self.unresolved = self.unresolved or f"more than {MAX_SOURCES} contributing locations"
            return
        self.sources.append({"file": file, "line": line, "kind": kind, **({"via": list(via)} if via else {})})

    def fail(self, reason: str) -> None:
        self.unresolved = self.unresolved or reason

    def note_expr(self, text: str) -> None:
        if text not in self._exprs_seen:
            self._exprs_seen.add(text)
            self.exprs.append(text)

    def note_key(self, key: str) -> None:
        if key not in self.keys:
            self.keys.append(key)

    def derivation(self) -> dict[str, Any]:
        """What the value was derived from, for `sensitivity` to judge. Never persisted: the closure drops it."""
        return {"exprs": list(self.exprs), "keys": list(self.keys), "incomplete": self.incomplete}


def merge_derivations(records: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {"exprs": [], "keys": [], "incomplete": False}
    for rec in records:
        out["exprs"].extend(e for e in rec["exprs"] if e not in out["exprs"])
        out["keys"].extend(k for k in rec["keys"] if k not in out["keys"])
        out["incomplete"] = out["incomplete"] or rec["incomplete"]
    return out


class Tracer:
    """Traces expressions to their literals. `make_ev(path, scope, locals_raw)` builds an evaluator for paths."""

    def __init__(
        self,
        run: Any,
        make_ev: Callable[[Path, Any, dict[str, Any]], Any],
        load: Callable[[Path], tuple[dict[str, Any], str] | None],
        deps: dict[str, Any],
    ) -> None:
        self.run = run
        self.make_ev = make_ev
        self.load = load
        self.deps = deps
        self._files: dict[tuple[Path, Path], FileCtx | None] = {}

    # -- entry point
    def trace(self, origin: Origin, label: str) -> Trace:
        """Sources of the value `origin` defines; `label` names the top of the chain (`inputs.env`)."""
        tr = Trace()
        top = f"{label} ({origin.fc.rel}:{origin.line})"
        try:
            self._expr(origin.fc, origin.raw, origin.path, origin.select, [], tr, 0)
        except RecursionError:
            tr.fail("expression nesting too deep to trace")
            tr.incomplete = True
        if not tr.sources and not tr.unresolved:
            tr.add(origin.fc.rel, origin.line, "expression", [])  # (also when no map expression held the key)
        for src in tr.sources:
            if src.get("via"):
                src["via"] = [top, *src["via"]]  # a source written right at the definition has no chain to show
        return tr

    # -- expressions
    def _expr(self, fc: FileCtx, raw: Any, path: tuple[str, ...], select: str | None, via: list[str], tr: Trace, depth: int) -> None:
        tr.steps += 1
        if tr.steps > MAX_STEPS or depth > MAX_DEPTH:
            tr.fail("expression too large or too deep to trace")
            tr.incomplete = True
            return
        if isinstance(raw, str):
            tr.note_expr(raw)
        if isinstance(raw, dict):
            for key, item in raw.items():
                if str(key).startswith("__"):
                    continue
                if select is not None and key != select:
                    continue
                tr.note_key(str(key))  # a key the value is read from; the closure decides whether it names a secret
                self._expr(fc, item, (*path, str(key)), None, via, tr, depth + 1)
            return
        if isinstance(raw, list):
            for item in raw:
                self._expr(fc, item, path, select, via, tr, depth + 1)
            return
        if isinstance(raw, str):
            self._string(fc, raw, path, select, via, tr, depth)
            return
        tr.add(fc.rel, fc.line(path), "literal", via)

    def _string(self, fc: FileCtx, text: str, path: tuple[str, ...], select: str | None, via: list[str], tr: Trace, depth: int) -> None:
        bodies, outside = split_template(text)
        line = fc.line(path)
        if outside or not bodies:
            tr.add(fc.rel, line, "literal", via)
        for body in bodies:
            masked = _mask_strings(body)
            if '"' in masked or _LITERAL_TOKEN_RE.search(masked):
                if not self._only_read_arg(body, masked):
                    tr.add(fc.rel, line, "literal", via)
            self._refs(fc, body, masked, path, select, via, tr, depth)

    @staticmethod
    def _only_read_arg(body: str, masked: str) -> bool:
        """The only string literals are arguments of read_terragrunt_config/find_in_parent_folders-style path lookups."""
        stripped = re.sub(r"(?:read_terragrunt_config|find_in_parent_folders)\s*\([^()]*\)", "", masked)
        return '"' not in stripped and _LITERAL_TOKEN_RE.search(stripped) is None

    def _refs(self, fc: FileCtx, body: str, masked: str, path: tuple[str, ...], select: str | None, via: list[str], tr: Trace, depth: int) -> None:
        line = fc.line(path)
        consumed: list[tuple[int, int]] = []
        for m in _READ_RE.finditer(masked):
            arg = _paren_arg(body, masked, m.end() - 1)
            if arg is None:
                tr.fail("unbalanced read_terragrunt_config(")
                continue
            arg_text, end = arg
            consumed.append((m.start(), end))
            target = self._read_target(fc, arg_text, tr)
            self._member(target, body[end:], select, via, tr, depth, f"read_terragrunt_config({target.rel if target else arg_text.strip()})")
        for m in _INCLUDE_RE.finditer(masked):
            if any(a <= m.start() < b for a, b in consumed):
                continue
            name = m.group(1)
            rest = [seg.strip() for seg in m.group(2).split(".") if seg.strip()]
            if name not in fc.includes and "" in fc.includes:
                name, rest = "", [m.group(1), *rest]  # an unnamed include exposes its attributes directly
            target = fc.includes.get(name)
            if target is None:
                tr.fail(f"include {name} is not available (not exposed or not read)")
                continue
            step = f"include {name} ({target.rel})"
            if rest[:1] in (["locals"], ["inputs"]) and len(rest) >= 2:
                self._named(target, rest[0], rest[1], [*via, step], tr, depth)
            elif rest[:1] in (["locals"], ["inputs"]) and select is not None:
                self._named(target, rest[0], select, [*via, step], tr, depth, soft=True)
            else:
                self._data_path(target, tuple(rest), [*via, step], tr, depth)
        for m in _LOCAL_RE.finditer(masked):
            if any(a <= m.start() < b for a, b in consumed):
                continue
            name = m.group(1)
            tr.note_key(name)
            lraw = fc.locals_raw.get(name)
            if lraw is None:
                tr.fail(f"local.{name} is not defined in {fc.rel}")
                continue
            if select is None and isinstance(lraw, dict):
                # `local.cfg["region"]` / `lookup(local.cfg, "region", x)` read one key of a map; anything else reads it whole
                first = next((keys[0] for ref, keys in sensitivity.accessed_paths(body) if ref == f"local.{name}" and keys), None)
                pick = first if isinstance(first, str) and first in lraw else None
            else:
                pick = select
            key = (fc.path, name, pick)
            if key in tr.visited:
                continue
            tr.visited.add(key)
            step = f"local.{name} ({fc.rel}:{fc.line(('locals', name))})"
            suffix = _REF_SUFFIX_RE.match(body, m.end())
            if suffix is not None:
                # `local.cfg.locals.x`: the local holds a read config (or an include)
                kind = suffix.group(1)
                wanted = suffix.group(2) or suffix.group(3) or select
                targets = self._config_of(fc, lraw, tr, depth)
                if not targets:
                    tr.fail(f"local.{name} is not a config this tool can follow")
                    continue
                if wanted is None:
                    tr.fail(f"{kind} of local.{name} is used as a whole map")
                    continue
                for target, label in targets:
                    self._named(target, kind, wanted, [*via, step, label], tr, depth, soft=not (suffix.group(2) or suffix.group(3)))
            else:
                self._expr(fc, lraw, ("locals", name), pick, [*via, step], tr, depth + 1)
        for m in _DEP_RE.finditer(masked):
            if any(a <= m.start() < b for a, b in consumed):
                continue
            name, output = m.group(1), m.group(2)
            spec = self.deps.get(name)
            tr.note_key(output)
            tr.add(
                getattr(spec, "file", "") or fc.rel,
                int(getattr(spec, "line", 0) or line),
                "dependency",
                [*via, f"dependency.{name}.outputs.{output}"],
            )

    # -- navigation
    def _member(self, target: FileCtx | None, tail: str, select: str | None, via: list[str], tr: Trace, depth: int, label: str) -> None:
        if target is None:
            tr.fail(f"{label} could not be read")
            return
        suffix = _REF_SUFFIX_RE.match(tail)
        if suffix is None:
            tr.add(target.rel, 1, "read_terragrunt_config", [*via, label])
            return
        wanted = suffix.group(2) or suffix.group(3) or select
        if wanted is None:
            tr.fail(f"{label}.{suffix.group(1)} is used as a whole map")
            return
        self._named(target, suffix.group(1), wanted, [*via, label], tr, depth, soft=not (suffix.group(2) or suffix.group(3)))

    def _named(self, target: FileCtx, kind: str, name: str, via: list[str], tr: Trace, depth: int, soft: bool = False) -> None:
        """`target.locals.<name>` or `target.inputs.<name>`."""
        tr.note_key(name)
        if kind == "locals":
            raw = target.locals_raw.get(name)
            if raw is None:
                if soft:
                    tr.soft_miss = True
                else:
                    tr.fail(f"local {name} is not defined in {target.rel}")
                return
            key = (target.path, "locals", name)
            if key in tr.visited:
                return
            tr.visited.add(key)
            self._expr(target, raw, ("locals", name), None, [*via, f"locals.{name} ({target.rel}:{target.line(('locals', name))})"], tr, depth + 1)
            return
        inputs = target.data.get("inputs")
        if isinstance(inputs, dict):
            if name not in inputs:
                if soft:
                    tr.soft_miss = True
                else:
                    tr.fail(f"input {name} is not set in {target.rel}")
                return
            self._expr(target, inputs[name], ("inputs", name), None, [*via, f"inputs.{name} ({target.rel}:{target.line(('inputs', name))})"], tr, depth + 1)
        elif inputs is None:
            tr.fail(f"{target.rel} sets no inputs")
        else:
            self._expr(target, inputs, ("inputs",), name, via, tr, depth + 1)

    def _data_path(self, target: FileCtx, rest: tuple[str, ...], via: list[str], tr: Trace, depth: int) -> None:
        """`include.<name>.terraform.source` and similar: the attribute of the included file at `rest`."""
        node: Any = target.data
        for seg in rest:
            nxt: Any = None
            for cand in node if isinstance(node, list) else [node]:
                if isinstance(cand, dict) and seg in cand:
                    nxt = cand[seg]
                    break
            if nxt is None:
                tr.add(target.rel, target.line(rest[:1]) if rest else 1, "include", via)
                return
            node = nxt
        self._expr(target, node, rest, None, via, tr, depth + 1)

    def _config_of(self, fc: FileCtx, raw: Any, tr: Trace, depth: int) -> list[tuple[FileCtx, str]]:
        """The config file(s) a local's expression reads: `read_terragrunt_config(...)`, `include.x`, or another local."""
        found: list[tuple[FileCtx, str]] = []
        for text in sensitivity._strings(raw):  # pyright: ignore[reportPrivateUsage]
            bodies, _ = split_template(text)
            for body in bodies:
                masked = _mask_strings(body)
                for m in _READ_RE.finditer(masked):
                    arg = _paren_arg(body, masked, m.end() - 1)
                    if arg is None:
                        continue
                    target = self._read_target(fc, arg[0], tr)
                    if target is not None:
                        found.append((target, f"read_terragrunt_config({target.rel})"))
                for m in _INCLUDE_RE.finditer(masked):
                    inc = fc.includes.get(m.group(1))
                    if inc is not None:
                        found.append((inc, f"include {m.group(1)} ({inc.rel})"))
                if depth < MAX_DEPTH:
                    for m in _LOCAL_RE.finditer(masked):
                        nested = fc.locals_raw.get(m.group(1))
                        if nested is not None and nested is not raw:
                            found.extend(self._config_of(fc, nested, tr, depth + 1))
        return found

    def _read_target(self, fc: FileCtx, arg_text: str, tr: Trace) -> FileCtx | None:
        """The FileCtx of `read_terragrunt_config(<arg_text>)`, or None (reason recorded on `tr`)."""
        run = self.run
        ev = self.make_ev(fc.path, fc.scope, fc.locals_raw)
        pieces = _split_args(arg_text)
        got = ev.ev_str("${" + pieces[0] + "}") if pieces else values.Unknown("no path")
        if isinstance(got, values.Unknown):
            tr.fail(f"read_terragrunt_config path is UNRESOLVED ({got.reason})")
            return None
        target = ev._locate(got)  # pyright: ignore[reportPrivateUsage]
        if not run.inside(target):
            tr.fail("read_terragrunt_config path is outside the sync boundary")
            return None
        if not run.is_present(target):
            tr.fail(f"{target.name} was not found")
            return None
        key = (target, fc.scope.original_dir)
        if key not in self._files:
            loaded = self.load(target)
            if loaded is None:
                self._files[key] = None
            else:
                data, text = loaded
                locs = {k: v for b in _blocks(data, "locals") for k, v in b.items() if not k.startswith("__")}
                from infragraph_slicer.terragrunt import Scope, rel_posix  # circular at import time only

                self._files[key] = FileCtx(target, rel_posix(target, run.root), text, data, locs, Scope(target, fc.scope.original_dir))
        ctx = self._files[key]
        if ctx is None:
            tr.fail(f"{target.name} could not be read")
        return ctx


def _blocks(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    raw = data.get(key)
    return [b for b in raw if isinstance(b, dict)] if isinstance(raw, list) else []


def _split_args(text: str) -> list[str]:
    """Top-level comma-separated arguments of a call."""
    masked = _mask_strings(text)
    out: list[str] = []
    depth = 0
    last = 0
    for i, c in enumerate(masked):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append(text[last:i].strip())
            last = i + 1
    if text[last:].strip():
        out.append(text[last:].strip())
    return out
