"""Native Terragrunt support: each directory with a terragrunt.hcl is a stack.

A stack becomes a synthetic root-level module call (`module.stack_<path>`) whose arguments are
the evaluated `inputs`, so the shared resolver, graph, query and exposure code work unchanged.
terragrunt.hcl is parsed with python-hcl2 and evaluated statically by the shared ValueResolver;
terragrunt / terraform are never run and nothing is fetched. Anything that depends on the
environment (get_env, run_cmd, AWS identity, sops) stays UNRESOLVED.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shlex
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import hcl2

from infragraph_slicer import confine, sensitivity, tg_provenance, tg_source, values
from infragraph_slicer.tg_provenance import FileCtx, Origin
from infragraph_slicer.store import DiagnosticRecord, NodeRecord

scrub_source = tg_source.safe_text

STACK_FILE = "terragrunt.hcl"
STACK_KEY = "__stack__"
OUTSIDE_ERROR = "outside the sync boundary"
BUDGET_MARKER = f"{confine.REJECTED_PREFIX}{confine.SYNC_BUDGET_EXCEEDED}"
MAX_INCLUDE_DEPTH = 6
MAX_READ_DEPTH = 8
TG_CODES = (
    "TG_PARSE_ERROR",
    "TG_UNEVALUATED_FUNCTION",
    "TG_DEPENDENCY_MISSING",
    "TG_DEPENDENCY_UNRESOLVED",
    "TG_INCLUDE_NOT_FOUND",
    "TG_READ_NOT_FOUND",
    "TG_OUTSIDE_BOUNDARY",
    "TG_UNSUPPORTED",
    "TG_SOURCE_UNRESOLVED",
    "TG_NO_SOURCE",
    "TG_GENERATE",
    "TG_UNSUPPORTED_OVERRIDE",
    "TG_INPUTS_UNRESOLVED",
    "TG_BUDGET",
)
MAX_STACK_EVALS = 2000  # ev() calls per stack (own file, includes and read configs together)
MAX_STACK_FILES = 200  # config evaluations per stack
SKIP_DIRS = frozenset({".terraform", ".infragraph", "__pycache__", ".terragrunt-cache"})

# Evaluated by Terragrunt at run time or against the environment: never executed here.
RUNTIME_FUNCTIONS = {
    "run_cmd": "runs a command",
    "sops_decrypt_file": "decrypts a file",
    "get_aws_account_id": "calls AWS",
    "get_aws_caller_identity_arn": "calls AWS",
    "get_aws_caller_identity_user_id": "calls AWS",
    "get_terraform_command": "depends on the running command",
    "get_terraform_cli_args": "depends on the running command",
    "get_terraform_commands_that_need_vars": "depends on the Terraform version",
    "get_terraform_commands_that_need_input": "depends on the Terraform version",
    "get_terraform_commands_that_need_locking": "depends on the Terraform version",
    "get_terraform_commands_that_need_parallelism": "depends on the Terraform version",
    "get_default_retryable_errors": "depends on the Terragrunt version",
    "get_platform": "depends on the host",
    "get_working_dir": "depends on the run",
    "get_terragrunt_source_cli_flag": "depends on the command line",
    "pathexpand": "depends on the host",
    "file": "reads an arbitrary file",
    "sha256": "not evaluated",
    "uuid": "random",
    "timestamp": "depends on the clock",
}
_CALL_RE = re.compile(r"(?<![A-Za-z0-9_.])([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_STR_RE = re.compile(r'"(?:[^"\\]|\\.)*"')
_RESERVED_CALLS = frozenset({"if", "for", "in"})


# ------------------------------------------------------------------ naming


def stack_name(rel: str) -> str:
    """Module-call name of the stack at `rel` (posix path from the sync root, '.' = root).

    Only [A-Za-z0-9_] so the shared reference extractor can follow it; `/` becomes `__`.
    Two paths that encode alike are told apart by TgRun.register_stacks."""
    if rel in ("", "."):
        return "stack__"
    return "stack_" + "__".join(re.sub(r"[^A-Za-z0-9_]", "_", seg) for seg in rel.split("/"))


def rel_posix(path: Path, root: Path) -> str:
    return Path(os.path.relpath(path, root)).as_posix()


# ------------------------------------------------------------------ discovery


def discover_stack_dirs(root: Path) -> tuple[list[Path], list[Path]]:
    """Directories holding terragrunt.hcl, and terragrunt.stack.hcl files (unsupported)."""
    stacks: list[Path] = []
    unsupported: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in SKIP_DIRS)
        if STACK_FILE in filenames:
            stacks.append(Path(dirpath))
        if "terragrunt.stack.hcl" in filenames:
            unsupported.append(Path(dirpath) / "terragrunt.stack.hcl")
    return stacks, unsupported


# ------------------------------------------------------------------ options


@dataclass(frozen=True)
class TgOptions:
    module_sources: tuple[tuple[str, Path], ...] = ()  # (PREFIX or PREFIX@REF, local directory)
    env: tuple[tuple[str, str], ...] = ()

    def fingerprint(self) -> str:
        """Recorded in the snapshot: mapping specs and --tg-env NAMES only, never values or hashes of them."""
        return json.dumps({"ms": [[p, str(d)] for p, d in sorted(self.module_sources)], "env": sorted(k for k, _v in self.env)})


def parse_module_sources(items: list[str] | None) -> tuple[tuple[str, Path], ...]:
    out: list[tuple[str, Path]] = []
    for item in items or []:
        prefix, sep, directory = item.rpartition("=")
        if not sep or not prefix or not directory:
            raise ValueError("--module-source expects PREFIX=LOCAL_DIR or PREFIX@REF=LOCAL_DIR")
        if tg_source.identity_of(tg_source.split_mapping(prefix)[0]) is None:
            raise ValueError("--module-source PREFIX is not a plain source (host/path, optional git@ login; no other userinfo)")
        out.append((prefix, Path(directory).expanduser().resolve()))
    return tuple(out)


def parse_tg_env(items: list[str] | None) -> tuple[tuple[str, str], ...]:
    out: list[tuple[str, str]] = []
    for item in items or []:
        name, sep, value = item.partition("=")
        if not sep or not name:
            raise ValueError(f"--tg-env expects NAME=VALUE, got {item!r}")
        out.append((name, value))
    return tuple(out)


# ------------------------------------------------------------------ run state


@dataclass
class ParsedHcl:
    path: Path
    sha: str
    data: dict[str, Any] | None
    error: str | None
    text: str
    refused: str = ""  # confine code when the read was refused (outside boundary, too large, budget, ...)


class TgRun:
    """Per-sync caches and the read boundary."""

    def __init__(self, root: Path, options: TgOptions) -> None:
        self.root = root
        self.options = options
        self.boundary = confine.sync_boundary(root)
        self.allowed = [d for _p, d in options.module_sources]
        self._parsed: dict[Path, ParsedHcl] = {}
        self._digests: dict[str, str] = {}
        self._tf_vars: dict[tuple[Path, frozenset[str]], dict[str, bool]] = {}
        self.env = dict(options.env)
        self.names: dict[str, str] = {}

    def register_stacks(self, stack_dirs: list[Path]) -> None:
        """Fix every stack's module-call name; colliding encodings get a path-hash suffix."""
        groups: dict[str, list[str]] = {}
        for stack_dir in stack_dirs:
            rel = rel_posix(stack_dir, self.root)
            groups.setdefault(stack_name(rel), []).append(rel)
        for name, rels in groups.items():
            for rel in rels:
                self.names[rel] = name if len(rels) == 1 else f"{name}_x{hashlib.sha1(rel.encode()).hexdigest()[:8]}"

    def select_stacks(self, stack_dirs: list[Path]) -> list[Path]:
        """Drop a root config that only serves as an include target: no terraform source (own or inherited
        through its own includes), no .tf files beside it, and another stack includes it. It is shared
        configuration, not a stack."""
        candidates: list[Path] = []
        sourced: dict[Path, bool] = {}
        for stack_dir in stack_dirs:
            data = self.parse(stack_dir / STACK_FILE).data
            own = data is not None and any("source" in block for block in _blocks(data, "terraform"))
            has_tf = own or any(p.suffix == ".tf" for p in stack_dir.iterdir() if p.is_file())
            sourced[stack_dir] = has_tf
            if not has_tf and data is not None and not self._inherits_source(stack_dir):
                candidates.append(stack_dir)
        if not candidates:
            return stack_dirs
        targets: set[Path] = set()
        for stack_dir in stack_dirs:
            hcl = stack_dir / STACK_FILE
            data = self.parse(hcl).data
            if data is None:
                continue
            blocks = _include_blocks(data)
            if not blocks:
                continue
            locals_raw = {k: v for b in _blocks(data, "locals") for k, v in b.items() if not k.startswith("__")}
            ev = Evaluator(self, hcl, Scope(hcl, stack_dir), locals_raw, Sink(self))
            for _name, body in blocks:
                path = ev.ev_str(body.get("path"), None, _body_line(body))
                if isinstance(path, str):
                    target = ev._locate(path)  # pyright: ignore[reportPrivateUsage]
                    if target != hcl:
                        targets.add(target)
        include_only = {d for d in candidates if Path(os.path.normpath(d / STACK_FILE)) in targets}
        return [d for d in stack_dirs if d not in include_only]

    def _inherits_source(self, stack_dir: Path) -> bool:
        """The stack's terraform.source comes from an included config: it is a stack, whoever includes it."""
        hcl = stack_dir / STACK_FILE
        try:
            return _evaluate_file(self, hcl, Scope(hcl, stack_dir), Sink(self), 0, allow_includes=True).source is not None
        except Exception:  # noqa: BLE001 - untrusted input: when unsure, keep it as a stack
            return True

    def name(self, rel: str) -> str:
        return self.names.get(rel) or stack_name(rel)

    def stack_id(self, rel: str) -> str:
        return f"module.{self.name(rel)}"

    @staticmethod
    def is_present(path: Path) -> bool:
        """Something to read is there (a FIFO or dangling link counts: the confined read then refuses it)."""
        return os.path.lexists(path) and not path.is_dir()

    # -- boundary
    def inside(self, path: Path) -> bool:
        try:
            resolved = confine.real_path(path)
        except OSError:
            return False
        bases = [self.boundary, *self.allowed, *confine.extra_roots()]
        return any(confine.inside_real(resolved, confine.real_path(base)) for base in bases)

    def read(self, path: Path) -> confine.ConfinedRead:
        """The one read of repository content: confined, budgeted, once per file per sync.

        Refusals are recorded on the sync context (so the snapshot is marked incomplete), the same as
        a refused .tf file."""
        result = confine.read_sync(path)
        if result.data is None:
            self.note_refusal(path, result)
        return result

    def note_refusal(self, path: Path, result: confine.ConfinedRead) -> None:
        ctx = confine.current()
        if ctx is None or not result.code:
            return
        if result.code == confine.FILE_UNREADABLE and not os.path.lexists(path):
            return  # a missing file is a normal answer, not a confinement refusal
        ctx.rejections[rel_posix(path, self.root)] = (result.code, result.message)

    def refuse_outside(self, path: Path) -> None:
        """Record an attempted read beyond the sync boundary (the file itself is never touched)."""
        ctx = confine.current()
        if ctx is not None:
            ctx.rejections[rel_posix(path, self.root)] = (
                confine.FILE_OUTSIDE_BOUNDARY,
                f"{path.name}: resolves outside the sync boundary",
            )

    # -- parsing
    def parse(self, path: Path) -> ParsedHcl:
        path = Path(os.path.normpath(path))
        cached = self._parsed.get(path)
        if cached is not None:
            return cached
        if not self.inside(path):
            self.refuse_outside(path)
            result = ParsedHcl(path, "", None, OUTSIDE_ERROR, "", confine.FILE_OUTSIDE_BOUNDARY)
            self._parsed[path] = result
            return result
        read = self.read(path)
        if read.data is None:
            result = ParsedHcl(path, read.digest(), None, read.message, "", read.code)
        else:
            text = read.data.decode("utf-8", errors="replace")
            try:
                from infragraph_slicer.tf_extractor import SERIALIZATION_OPTIONS

                data = hcl2.loads(text, serialization_options=SERIALIZATION_OPTIONS)
                result = ParsedHcl(path, read.digest(), data, None, text)
            except Exception as exc:  # noqa: BLE001 - untrusted input must never raise
                from infragraph_slicer.tf_extractor import safe_parse_message

                result = ParsedHcl(path, read.digest(), None, safe_parse_message(exc), text)  # fixed text, never source
        self._parsed[path] = result
        return result

    # -- digests of everything an evaluation depended on
    def digest(self, key: str) -> str:
        cached = self._digests.get(key)
        if cached is not None:
            return cached
        kind, _, rel = key.partition(":")
        target = Path(os.path.normpath(self.root / rel))
        value = "?"
        if not self.inside(target):
            # never touch a path beyond the sync boundary; same marker the staleness check computes
            value = f"{confine.REJECTED_PREFIX}{confine.FILE_OUTSIDE_BOUNDARY}" if kind == "f" else "outside"
        elif kind == "f":
            fast = confine.digest_trusted(target)
            if fast is not None:
                value = fast
            else:
                read = self.read(target)
                value = "missing" if read.code == confine.FILE_UNREADABLE and not os.path.lexists(target) else read.digest()
        elif kind == "x":
            value = "1" if target.exists() else "0"
        elif kind == "d":
            value = self._dir_digest(target)
        self._digests[key] = value
        return value

    def _dir_digest(self, directory: Path) -> str:
        parts: list[str] = []
        try:
            names = sorted(p.name for p in directory.iterdir() if p.suffix == ".tf" and not p.is_dir())
        except OSError:
            return "missing"
        for name in names:
            fast = confine.digest_trusted(directory / name)
            digest = fast if fast is not None else self.read(directory / name).digest()
            if digest == BUDGET_MARKER:
                return BUDGET_MARKER  # the sync-wide budget ended before this directory was read
            parts.append(f"{name}:{digest}")
        return hashlib.sha256("\n".join(parts).encode()).hexdigest()

    def reads_valid(self, reads: list[Any], option_fp: str) -> bool:
        if option_fp != self.options.fingerprint():
            return False
        if self.options.env:
            return False  # --tg-env values are never recorded, so a stack that may have used them is re-evaluated
        return all(isinstance(r, list) and len(r) == 2 and self.digest(str(r[0])) == r[1] for r in reads)

    def declared_variables(self, module_dir: Path, overlay: frozenset[str] = frozenset(), stack_dir: Path | None = None) -> dict[str, bool]:
        """variable name -> sensitive, from the module's top-level .tf files as Terragrunt leaves them: the
        stack directory's own .tf files (`overlay`) replace same-named module files (the shared confined helper)."""
        from infragraph_slicer.tf_extractor import declared_variables

        key = (module_dir, overlay)
        cached = self._tf_vars.get(key)
        if cached is None:
            cached = dict(declared_variables(module_dir, overlay))
            if overlay and stack_dir is not None:
                for name, secret in declared_variables(stack_dir, frozenset()).items():
                    cached[name] = cached.get(name, False) or secret
            self._tf_vars[key] = cached
        return cached


# ------------------------------------------------------------------ evaluation


@dataclass
class Scope:
    cfg_path: Path  # config whose directory get_terragrunt_dir/find_in_parent_folders see
    original_dir: Path  # the stack directory
    include_dirs: dict[str, Path] = field(default_factory=dict)  # include name -> dir of included file
    current_include: str | None = None


@dataclass
class DepSpec:
    name: str
    line: int
    config_path: str | None  # absolute path, None when unresolved
    target: str | None  # stack path relative to the sync root
    unresolved: str = ""
    file: str = ""


@dataclass
class GenSpec:
    """A generate block. Its contents are never evaluated; only the file it could write matters."""

    label: str
    path: Any  # str | Unknown
    if_exists: str
    file: str
    line: int
    disabled: bool = False
    if_disabled: str = "skip"
    providers: list[dict[str, Any]] = field(default_factory=list)  # provider blocks of the contents (allowlisted fields only)
    providers_unresolved: str = ""  # why the contents could not be read as provider blocks


@dataclass(frozen=True)
class Override:
    """Variables an extra_arguments block could set from files, flags or the environment (never read)."""

    names: frozenset[str] | None  # None = any variable of the module
    reason: str


@dataclass
class CfgResult:
    path: Path
    rel: str
    locals: dict[str, Any] = field(default_factory=dict)
    inputs: Any = None  # dict | values.Unknown | None
    source: Any = None  # str | Unknown | None
    deps: dict[str, DepSpec] = field(default_factory=dict)
    dep_paths: list[tuple[str | None, str]] = field(default_factory=list)  # (target, file)
    generates: dict[str, GenSpec] = field(default_factory=dict)
    remote_state: dict[str, Any] | None = None
    overrides: list[Override] = field(default_factory=list)
    includes: list[dict[str, Any]] = field(default_factory=list)
    incomplete: str = ""  # reason an included parent could not be applied
    failed: str = ""  # reason this very file could not be read at all (parse error, outside the boundary)
    fc: FileCtx | None = None  # the parsed file as the provenance tracer reads it
    input_origin: dict[str, list[Origin]] = field(default_factory=dict)  # input -> defining expressions (merge order, last wins)
    source_origin: Origin | None = None
    remote_origins: list[Origin] = field(default_factory=list)


def _line_of(text: str, pattern: str) -> int:
    match = re.search(pattern, text, re.MULTILINE)
    return text.count("\n", 0, match.start()) + 1 if match else 1


def _blocks(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    raw = data.get(key)
    return [b for b in raw if isinstance(b, dict)] if isinstance(raw, list) else []


def _labeled(data: dict[str, Any], key: str) -> list[tuple[str, dict[str, Any]]]:
    out: list[tuple[str, dict[str, Any]]] = []
    for block in _blocks(data, key):
        for label, body in block.items():
            if label.startswith("__") or not isinstance(body, dict):
                continue
            out.append((str(label).strip('"'), body))
    return out


def _body_line(body: dict[str, Any], fallback: int = 1) -> int:
    return int(body.get("__start_line__", fallback) or fallback)


def _truthy_literal(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return isinstance(value, str) and value.strip().removeprefix("${").removesuffix("}").strip().lower() == "true"


class Evaluator:
    """Evaluates the expressions of one terragrunt config file with Terragrunt's functions."""

    def __init__(self, run: TgRun, file: Path, scope: Scope, locals_raw: dict[str, Any], sink: "Sink", depth: int = 0) -> None:
        self.run = run
        self.file = file
        self.rel = rel_posix(file, run.root)
        self.scope = scope
        self.sink = sink
        self.depth = depth
        nodes = {
            f"local.{name}": NodeRecord(f"local.{name}", "local", "local", name, "", self.rel, 1, 1, {"value": raw})
            for name, raw in locals_raw.items()
        }
        self.node = NodeRecord("tg", "module", "module", "tg", "", self.rel, 1, 1, {})
        self.resolver = values.ValueResolver(nodes, None, self._functions())
        self.line = 1

    # -- diagnostics / reads
    def diag(self, code: str, message: str, line: int | None = None) -> None:
        self.sink.diag(self.rel, line or self.line, code, message)

    def _scan_functions(self, raw: Any, line: int) -> None:
        if isinstance(raw, str):
            self._scan_string(raw, line)
        elif isinstance(raw, list):
            for item in raw:
                self._scan_functions(item, line)
        elif isinstance(raw, dict):
            for key, item in raw.items():
                if not str(key).startswith("__"):
                    self._scan_functions(item, line)

    def _scan_string(self, text: str, line: int) -> None:
        index = 0
        while True:
            start = text.find("${", index)
            if start < 0:
                return
            index = start + 2
            if start > 0 and text[start - 1] == "$":
                continue
            end = values._template_end(text, start)
            body = _STR_RE.sub('""', text[start + 2 : end])
            for name in _CALL_RE.findall(body):
                low = name.lower()
                if low in _RESERVED_CALLS or low in self.known_functions:
                    continue
                reason = RUNTIME_FUNCTIONS.get(low) or ("aws call" if low.startswith(("get_aws_", "aws_")) else "")
                self.diag(
                    "TG_UNEVALUATED_FUNCTION",
                    f"{low}() is not evaluated" + (f" ({reason})" if reason else " (unsupported)") + "; its value is UNRESOLVED",
                    line,
                )

    # -- evaluation entry points
    def ev(self, raw: Any, env: dict[str, Any] | None = None, line: int | None = None) -> Any:
        """Python value with `values.Unknown` leaves; never raises."""
        at = line or self.line
        if _has_template(raw):
            self.sink.evals += 1  # only real expressions spend the budget; a literal needs no evaluation
        if self.sink.evals > MAX_STACK_EVALS and _has_template(raw):
            self._exhausted()
            return values.Unknown("evaluation budget exceeded")
        self._scan_functions(raw, at)
        try:
            result = self.resolver.resolve_partial(self.node, raw, env or {})
        except Exception as exc:  # noqa: BLE001 - the evaluator must never crash a sync
            return values.Unknown(f"evaluation error: {type(exc).__name__}")
        if result.unresolved:
            dep = values._dep_of(result)
            return dep if dep is not None else values.Unknown(result.reason)
        if len(result.values) == 1:
            return result.values[0]
        return values.Unknown("multiple possible values")

    def _exhausted(self) -> None:
        if not self.sink.exhausted:
            self.sink.exhausted = True
            self.diag("TG_BUDGET", "evaluation budget for this stack exceeded; the rest of it is UNRESOLVED", self.line)

    def ev_str(self, raw: Any, env: dict[str, Any] | None = None, line: int | None = None) -> str | values.Unknown:
        value = self.ev(raw, env, line)
        if isinstance(value, values.Unknown):
            return value
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            return str(value)
        return values.Unknown("not a string")

    # -- functions
    @property
    def known_functions(self) -> frozenset[str]:
        return _KNOWN

    def _functions(self) -> dict[str, Callable[[list[values.Resolution]], values.Resolution]]:
        table: dict[str, Callable[[list[values.Resolution]], values.Resolution]] = {
            "get_env": self._get_env,
            "find_in_parent_folders": self._find_in_parent,
            "read_terragrunt_config": self._read_config,
            "get_terragrunt_dir": lambda a: values.resolved(str(self.scope.cfg_path.parent)),
            "get_original_terragrunt_dir": lambda a: values.resolved(str(self.scope.original_dir)),
            "get_parent_terragrunt_dir": self._parent_dir,
            "path_relative_to_include": self._rel_to_include,
            "path_relative_from_include": self._rel_from_include,
            "get_repo_root": lambda a: values.resolved(str(self.run.boundary)),
            "get_path_from_repo_root": lambda a: values.resolved(self._relto(self.scope.cfg_path.parent, self.run.boundary)),
            "get_path_to_repo_root": lambda a: values.resolved(self._relto(self.run.boundary, self.scope.cfg_path.parent)),
            "dirname": lambda a: self._path_fn(a, lambda s: os.path.dirname(s.rstrip("/")) or "."),
            "basename": lambda a: self._path_fn(a, lambda s: os.path.basename(s.rstrip("/"))),
            "abspath": lambda a: self._path_fn(a, lambda s: os.path.normpath(os.path.join(str(self.scope.cfg_path.parent), s))),
            "mark_as_read": lambda a: a[0] if a else values.failed("unknown value"),
        }
        for name, why in RUNTIME_FUNCTIONS.items():
            table[name] = self._runtime(name, why)
        return table

    def _runtime(self, name: str, why: str) -> Callable[[list[values.Resolution]], values.Resolution]:
        def call(_args: list[values.Resolution]) -> values.Resolution:
            self.diag("TG_UNEVALUATED_FUNCTION", f"{name}() is not evaluated ({why}); its value is UNRESOLVED")
            return values.failed(f"{name}() is environment-dependent")

        return call

    @staticmethod
    def _relto(target: Path, start: Path) -> str:
        return Path(os.path.relpath(target, start)).as_posix()

    def _scalars(self, args: list[values.Resolution]) -> list[Any] | values.Resolution:
        out: list[Any] = []
        for arg in args:
            if arg.unresolved:
                return values.failed(arg.reason)
            if len(arg.values) != 1:
                return values.failed("multiple possible values")
            out.append(arg.values[0])
        return out

    def _path_fn(self, args: list[values.Resolution], fn: Callable[[str], str]) -> values.Resolution:
        got = self._scalars(args)
        if isinstance(got, values.Resolution):
            return got
        if len(got) != 1 or not isinstance(got[0], str):
            return values.failed("unknown value")
        return values.resolved(fn(got[0]))

    def _get_env(self, args: list[values.Resolution]) -> values.Resolution:
        got = self._scalars(args)
        if isinstance(got, values.Resolution):
            return got
        if not got or not isinstance(got[0], str):
            return values.failed("unknown value")
        name = got[0]
        if name in self.run.env:
            if sensitivity.key_is_secret(name, self.run.env[name]):
                return values.failed("sensitive variable")  # a secret-looking variable name taints its value
            return values.resolved(self.run.env[name])
        self.diag("TG_UNEVALUATED_FUNCTION", f"get_env({name}) is environment-dependent; pass --tg-env {name}=VALUE to resolve it")
        return values.failed(f"get_env({name}) is environment-dependent")

    def _include_dir(self, got: list[Any]) -> Path | None | values.Resolution:
        """Directory of the chosen include; None = no include at all; a failed Resolution when it cannot be chosen."""
        name = got[0] if got and isinstance(got[0], str) else self.scope.current_include
        if name is None and len(self.scope.include_dirs) > 1:
            return values.failed("several includes and no include name given")
        if name is None and len(self.scope.include_dirs) == 1:
            name = next(iter(self.scope.include_dirs))
        if name is None:
            return None
        found = self.scope.include_dirs.get(name)
        return found if found is not None else values.failed(f"include {name} is not available")

    def _parent_dir(self, args: list[values.Resolution]) -> values.Resolution:
        got = self._scalars(args)
        if isinstance(got, values.Resolution):
            return got
        parent = self._include_dir(got)
        if isinstance(parent, values.Resolution):
            return parent
        return values.resolved(str(parent if parent is not None else self.scope.cfg_path.parent))

    def _rel_to_include(self, args: list[values.Resolution]) -> values.Resolution:
        got = self._scalars(args)
        if isinstance(got, values.Resolution):
            return got
        parent = self._include_dir(got)
        if isinstance(parent, values.Resolution):
            return parent
        return values.resolved("." if parent is None else self._relto(self.scope.cfg_path.parent, parent))

    def _rel_from_include(self, args: list[values.Resolution]) -> values.Resolution:
        got = self._scalars(args)
        if isinstance(got, values.Resolution):
            return got
        parent = self._include_dir(got)
        if isinstance(parent, values.Resolution):
            return parent
        return values.resolved("." if parent is None else self._relto(parent, self.scope.cfg_path.parent))

    def _find_in_parent(self, args: list[values.Resolution]) -> values.Resolution:
        got = self._scalars(args)
        if isinstance(got, values.Resolution):
            return got
        name = got[0] if got and isinstance(got[0], str) else STACK_FILE
        fallback = got[1] if len(got) > 1 else None
        current = self.scope.cfg_path.parent.parent
        boundary = self.run.boundary
        while current == boundary or current.is_relative_to(boundary):
            candidate = Path(os.path.normpath(current / name))
            if not self.run.inside(candidate):
                self.run.refuse_outside(candidate)
                self.diag("TG_OUTSIDE_BOUNDARY", f"find_in_parent_folders({name}) leaves the sync boundary, not read")
                return values.failed("find_in_parent_folders path is outside the sync boundary")
            exists = self.run.is_present(candidate)
            self.sink.probe(candidate, exists)
            if exists:
                return values.resolved(str(candidate))
            if current == boundary or current.parent == current:
                break
            current = current.parent
        if len(got) > 1:
            return values.resolved(fallback)
        self.diag("TG_INCLUDE_NOT_FOUND", f"find_in_parent_folders({name}) found nothing between the stack and the sync boundary")
        return values.failed(f"find_in_parent_folders({name}) found nothing inside the sync boundary")

    def _locate(self, text: str) -> Path:
        path = Path(text)
        return Path(os.path.normpath(path if path.is_absolute() else self.scope.cfg_path.parent / path))

    def _read_config(self, args: list[values.Resolution]) -> values.Resolution:
        got = self._scalars(args)
        if isinstance(got, values.Resolution):
            return got
        if not got or not isinstance(got[0], str):
            return values.failed("unknown value")
        target = self._locate(got[0])
        default = got[1] if len(got) > 1 else None
        if not self.run.inside(target):
            self.run.refuse_outside(target)
            self.diag("TG_OUTSIDE_BOUNDARY", f"read_terragrunt_config({got[0]}) is outside the sync boundary, not read")
            return values.failed("read outside the sync boundary")
        if not self.run.is_present(target):
            self.sink.probe(target, False)
            if len(got) > 1:
                return values.resolved(default if default is not None else {})
            self.diag("TG_READ_NOT_FOUND", f"read_terragrunt_config({got[0]}): file not found")
            return values.failed("read_terragrunt_config: file not found")
        if self.depth >= MAX_READ_DEPTH:
            return values.failed("read_terragrunt_config nesting too deep")
        key = (target, self.scope.original_dir)
        if key in self.sink.reading:
            self.diag("TG_UNSUPPORTED", f"read_terragrunt_config({got[0]}) reads a config that is already being read (cycle)")
            return values.failed("read_terragrunt_config cycle")
        sub = self.sink.read_cache.get(key)
        if sub is None:
            self.sink.reading.append(key)
            try:
                sub = _evaluate_file(
                    self.run, target, Scope(target, self.scope.original_dir), self.sink, self.depth + 1, allow_includes=False
                )
            finally:
                self.sink.reading.pop()
            self.sink.read_cache[key] = sub
        obj = _config_object(sub)
        return obj if isinstance(obj, values.Resolution) else values.resolved(obj)

_KNOWN = frozenset(
    set(values.FUNCTIONS)
    | {"coalesce", "coalescelist", "lookup", "try", "tg_unresolved", "get_env", "find_in_parent_folders",
       "read_terragrunt_config", "get_terragrunt_dir", "get_original_terragrunt_dir",
       "get_parent_terragrunt_dir", "path_relative_to_include", "path_relative_from_include", "get_repo_root",
       "get_path_from_repo_root", "get_path_to_repo_root", "dirname", "basename", "abspath", "mark_as_read"}
)


def _has_template(raw: Any) -> bool:
    """`raw` holds an interpolation anywhere (a plain literal evaluates to itself)."""
    if isinstance(raw, str):
        return "${" in raw or "%{" in raw
    if isinstance(raw, dict):
        return any(_has_template(k) or _has_template(v) for k, v in raw.items())
    if isinstance(raw, (list, tuple)):
        return any(_has_template(v) for v in raw)
    return False


class Sink:
    """Collects diagnostics and file reads while one stack is evaluated."""

    def __init__(self, run: TgRun) -> None:
        self.run = run
        self.diags: list[DiagnosticRecord] = []
        self.reads: dict[str, str] = {}
        self.read_files: dict[str, bool] = {}  # rel path -> parsed ok
        self._seen: set[tuple[str, int, str, str]] = set()
        self.reading: list[tuple[Path, Path]] = []  # read_terragrunt_config targets being evaluated (cycle guard)
        self.read_cache: dict[tuple[Path, Path], CfgResult] = {}  # (config, stack dir): each read config is evaluated once per stack
        self.evals = 0  # shared budget of the whole stack: expressions and config files, includes and reads alike
        self.files = 0
        self.exhausted = False

    def diag(self, file: str, line: int, code: str, message: str) -> None:
        key = (file, line, code, message)
        if key not in self._seen:
            self._seen.add(key)
            self.diags.append(DiagnosticRecord(file, line, code, message))

    def read(self, path: Path, ok: bool = True) -> None:
        rel = rel_posix(path, self.run.root)
        self.reads[f"f:{rel}"] = self.run.digest(f"f:{rel}")
        self.read_files[rel] = ok

    def probe(self, path: Path, exists: bool) -> None:
        rel = rel_posix(path, self.run.root)
        self.reads[f"x:{rel}"] = self.run.digest(f"x:{rel}")
        if exists:
            self.read(path)

def _config_object(cfg: CfgResult) -> dict[str, Any] | values.Resolution:
    """What `read_terragrunt_config(...)` / `include.<name>` expose; UNRESOLVED when the file was not read."""
    if cfg.failed:
        return values.failed(cfg.failed)
    inputs = cfg.inputs if isinstance(cfg.inputs, dict) else ({} if cfg.inputs is None else cfg.inputs)
    return {
        "locals": dict(cfg.locals),
        "inputs": inputs,
        "terraform": {"source": cfg.source},
        "remote_state": cfg.remote_state or {},
        "generate": {k: {"path": g.path, "if_exists": g.if_exists} for k, g in cfg.generates.items()},
        "dependencies": {"paths": [t or "" for t, _f in cfg.dep_paths]},
    }


def _evaluate_file(
    run: TgRun, path: Path, scope: Scope, sink: Sink, depth: int, *, allow_includes: bool
) -> CfgResult:
    parsed = run.parse(path)
    sink.read(path, parsed.data is not None)
    rel = rel_posix(path, run.root)
    cfg = CfgResult(path, rel)
    sink.files += 1
    if sink.files > MAX_STACK_FILES:
        if not sink.exhausted:
            sink.exhausted = True
            sink.diag(rel, 1, "TG_BUDGET", "too many config files evaluated for this stack; the rest of it is UNRESOLVED")
        cfg.failed = cfg.incomplete = "evaluation budget exceeded"
        return cfg
    if parsed.data is None:
        if parsed.error == OUTSIDE_ERROR:
            sink.diag(rel, 1, "TG_OUTSIDE_BOUNDARY", f"{rel} is outside the sync boundary, not read")
            cfg.failed = cfg.incomplete = f"{rel} is outside the sync boundary"
        elif parsed.refused:
            sink.diag(rel, 1, "TG_PARSE_ERROR", f"cannot read {rel}: {parsed.error}")
            cfg.failed = cfg.incomplete = f"{rel} was not read ({parsed.refused})"
        else:
            sink.diag(rel, 1, "TG_PARSE_ERROR", f"cannot parse {rel}: {parsed.error}")
            cfg.failed = cfg.incomplete = f"{rel} did not parse"
        return cfg
    data, text = parsed.data, parsed.text
    locals_raw: dict[str, Any] = {}
    for block in _blocks(data, "locals"):
        for key, value in block.items():
            if not key.startswith("__"):
                locals_raw[key] = value
    ev = Evaluator(run, path, scope, locals_raw, sink, depth)
    fc = FileCtx(path, rel, text, data, locals_raw, scope)
    cfg.fc = fc
    for key in sorted(data):
        if key not in _KNOWN_TOP and not key.startswith("__"):
            ev.diag("TG_UNSUPPORTED", f"unsupported block or attribute `{key}` ignored", _line_of(text, rf"^\s*{re.escape(key)}\b"))
    # includes
    include_env: dict[str, Any] = {}
    merged_parents: list[tuple[CfgResult, str]] = []
    include_dirs: dict[str, Path] = dict(scope.include_dirs)  # an included config sees the include that brought it in
    for name, body in _include_blocks(data):
        line = _body_line(body)
        ev.line = line
        if not allow_includes or depth >= MAX_INCLUDE_DEPTH:
            ev.diag("TG_UNSUPPORTED", "include inside an included or read config is not supported", line)
            cfg.incomplete = cfg.incomplete or "nested include not followed"
            continue
        raw_path = ev.ev_str(body.get("path"), None, line)
        strategy = ev.ev_str(body.get("merge_strategy", "shallow"), None, line)
        strategy = strategy if isinstance(strategy, str) else "shallow"
        expose = _truthy_literal(ev.ev(body.get("expose", False), None, line))
        info = {"name": name, "line": line, "expose": expose, "merge_strategy": strategy, "path": None, "status": "ok"}
        cfg.includes.append(info)
        if isinstance(raw_path, values.Unknown):
            ev.diag("TG_INCLUDE_NOT_FOUND", f"include {name or '(unnamed)'}: path is UNRESOLVED ({raw_path.reason})", line)
            info["status"] = "unresolved"
            cfg.incomplete = cfg.incomplete or f"include {name} unresolved"
            continue
        target = ev._locate(raw_path)
        info["path"] = rel_posix(target, run.root)
        if not run.inside(target):
            run.refuse_outside(target)
            ev.diag("TG_OUTSIDE_BOUNDARY", f"include {name or '(unnamed)'} is outside the sync boundary, not read: {raw_path}", line)
            info["status"] = "outside boundary"
            cfg.incomplete = cfg.incomplete or f"include {name} outside boundary"
            continue
        if not run.is_present(target):
            sink.probe(target, False)
            ev.diag("TG_INCLUDE_NOT_FOUND", f"include {name or '(unnamed)'}: file not found: {info['path']}", line)
            info["status"] = "not found"
            cfg.incomplete = cfg.incomplete or f"include {name} not found"
            continue
        include_dirs[name] = target.parent
        pscope = Scope(scope.cfg_path, scope.original_dir, dict(include_dirs), name)
        parent = _evaluate_file(run, target, pscope, sink, depth + 1, allow_includes=False)
        if expose and parent.fc is not None:
            fc.includes[name] = parent.fc
        if strategy == "no_merge":
            merged_parents.append((parent, "no_merge"))
        else:
            merged_parents.append((parent, strategy))
        if expose:
            obj = _config_object(parent)
            if isinstance(obj, values.Resolution):
                if name:
                    include_env[name] = obj
                else:
                    include_env.update({k: obj for k in ("locals", "inputs", "terraform", "remote_state", "generate", "dependencies")})
            elif name:
                include_env[name] = obj
            else:
                include_env.update(obj)
    scope_for_child = Scope(scope.cfg_path, scope.original_dir, include_dirs, scope.current_include)
    ev.scope = scope_for_child
    fc.scope = scope_for_child
    ev.line = 1
    if include_env:
        ev.resolver.base_env["include"] = include_env
    # locals (Terragrunt parses include blocks first, so locals may read exposed includes)
    for name, raw_local in locals_raw.items():
        ev.line = _line_of(text, rf"^\s*{re.escape(name)}\s*=")
        ev._scan_functions(raw_local, ev.line)
        cfg.locals[name] = ev.ev(f"${{local.{name}}}", None, ev.line)
    env: dict[str, Any] = {"include": include_env} if include_env else {}
    # dependency blocks (own + parents'), so `dependency.x.outputs.y` resolves in inputs
    own_deps: dict[str, DepSpec] = {}
    for label, body in _labeled(data, "dependency"):
        line = _body_line(body)
        ev.line = line
        spec = _dependency(ev, run, scope, label, body, env, line)
        own_deps[label] = spec
    dep_env: dict[str, Any] = {}
    for parent, strategy in merged_parents:
        if strategy != "no_merge":
            for label, spec in parent.deps.items():
                dep_env[label] = _dep_env_entry(run, spec)
    for label, spec in own_deps.items():
        dep_env[label] = _dep_env_entry(run, spec)
    if dep_env:
        env["dependency"] = dep_env
    cfg.deps = own_deps
    # dependencies { paths }
    for block in _blocks(data, "dependencies"):
        line = _body_line(block)
        ev.line = line
        paths = ev.ev(block.get("paths", []), env, line)
        for item in paths if isinstance(paths, list) else [paths]:
            if isinstance(item, str):
                target = _dep_target(run, scope, item)
                cfg.dep_paths.append((target, rel))
            else:
                ev.diag("TG_DEPENDENCY_UNRESOLVED", "dependencies.paths entry is UNRESOLVED", line)
                cfg.dep_paths.append((None, rel))
    # terraform { source, extra_arguments }
    for block in _blocks(data, "terraform"):
        line = _body_line(block)
        ev.line = line
        if "source" in block:
            cfg.source = ev.ev_str(block["source"], env, line)
            cfg.source_origin = Origin(fc, block["source"], ("terraform", "source"))
        for label, body in _labeled(block, "extra_arguments"):
            cfg.overrides.extend(_extra_overrides(ev, label, body, env, _body_line(body, line)))
    # inputs
    if "inputs" in data:
        line = _line_of(text, r"^\s*inputs\s*=")
        ev.line = line
        value = ev.ev(data["inputs"], env, line)
        if isinstance(value, values.Unknown):
            ev.diag("TG_INPUTS_UNRESOLVED", f"inputs is UNRESOLVED as a whole ({value.reason}); every module input is possible", line)
        cfg.inputs = value
        raw_inputs = data["inputs"]
        if isinstance(value, dict):
            if isinstance(raw_inputs, dict):
                cfg.input_origin = {
                    str(k): [Origin(fc, v, ("inputs", str(k)))] for k, v in raw_inputs.items() if not str(k).startswith("__")
                }
            else:  # `inputs = merge(local.a, local.b)`: every key traces through the whole expression
                cfg.input_origin = {str(k): [Origin(fc, raw_inputs, ("inputs",), str(k))] for k in value}
    # generate / remote_state
    for label, body in _labeled(data, "generate"):
        line = _body_line(body)
        ev.line = line
        spec = GenSpec(
            label,
            ev.ev_str(body.get("path"), env, line),
            str(ev.ev_str(body.get("if_exists", "overwrite"), env, line)),
            rel,
            line,
            _truthy_literal(ev.ev(body.get("disable", False), env, line)),
            str(ev.ev_str(body.get("if_disabled", "skip"), env, line)),
        )
        if not spec.disabled:
            spec.providers, spec.providers_unresolved = _providers_of(run, ev, fc, env, label, body.get("contents"), line)
        cfg.generates[label] = spec
    for block in _blocks(data, "remote_state"):
        line = _body_line(block)
        ev.line = line
        cfg.remote_state = {
            "backend": ev.ev_str(block.get("backend"), env, line),
            "config": ev.ev(block.get("config", {}), env, line),
        }
        cfg.remote_origins = [Origin(fc, block, ("remote_state",))]
    # merge parents (in order), then the child on top
    return _merge(cfg, merged_parents, ev)


_KNOWN_TOP = frozenset({
    "locals", "include", "terraform", "dependency", "dependencies", "inputs", "generate", "remote_state",
    "catalog", "engine", "download_dir", "prevent_destroy", "skip", "iam_role", "iam_assume_role_duration",
    "iam_assume_role_session_name", "iam_web_identity_token", "terraform_binary", "terraform_version_constraint",
    "terragrunt_version_constraint", "retryable_errors", "retry_max_attempts", "retry_sleep_interval_sec",
    "errors", "exclude", "feature", "unit", "stack", "__comments__",
})


def _include_blocks(data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    out: list[tuple[str, dict[str, Any]]] = []
    for block in _blocks(data, "include"):
        if "path" in block and not isinstance(block.get("path"), dict):
            out.append(("", block))
            continue
        for label, body in block.items():
            if not label.startswith("__") and isinstance(body, dict):
                out.append((str(label).strip('"'), body))
    return out


def _dep_target(run: TgRun, scope: Scope, text: str) -> str | None:
    path = Path(text)
    target = Path(os.path.normpath(path if path.is_absolute() else scope.cfg_path.parent / path))
    if not run.inside(target):
        return None
    return rel_posix(target, run.root)


def _dependency(ev: Evaluator, run: TgRun, scope: Scope, label: str, body: dict[str, Any], env: dict[str, Any], line: int) -> DepSpec:
    raw = ev.ev_str(body.get("config_path"), env, line)
    spec = DepSpec(label, line, None, None, "", ev.rel)  # mock_outputs are never read, evaluated or stored
    if isinstance(raw, values.Unknown):
        spec.unresolved = raw.reason
        ev.diag("TG_DEPENDENCY_UNRESOLVED", f"dependency {label}: config_path is UNRESOLVED ({raw.reason})", line)
        return spec
    path = Path(raw)
    spec.config_path = os.path.normpath(path if path.is_absolute() else scope.cfg_path.parent / path)
    spec.target = _dep_target(run, scope, raw)
    if spec.target is None:
        spec.unresolved = "outside the sync boundary"
        ev.diag("TG_OUTSIDE_BOUNDARY", f"dependency {label}: config_path is outside the sync boundary: {raw}", line)
    return spec


def _dep_env_entry(run: TgRun, spec: DepSpec) -> dict[str, Any]:
    if spec.target is None:
        return {"outputs": values.failed(spec.unresolved or "dependency unresolved")}
    ref = values.DepRef(run.name(spec.target))
    return {"outputs": values.Resolution((ref,), "dependency output")}


_BENIGN_FLAGS = frozenset(
    {"input", "lock", "lock-timeout", "parallelism", "refresh", "compact-warnings", "no-color", "auto-approve",
     "target", "replace", "detailed-exitcode", "out", "json", "destroy", "refresh-only", "concise"}
)


def _shown_arg(arg: str) -> str:
    """An argument as a diagnostic may name it: its flag only, never a value."""
    return "`" + arg.partition("=")[0][:40] + "`" if arg.startswith("-") else "a positional argument"


def _extra_overrides(ev: Evaluator, label: str, body: dict[str, Any], env: dict[str, Any], line: int) -> list[Override]:
    """Variables an `extra_arguments` block could set (var-files, -var, TF_VAR_ env). None of it is read or emulated:
    each one is a TG_UNSUPPORTED_OVERRIDE and the variables it could set are UNRESOLVED."""
    commands = ev.ev(body.get("commands", []), env, line)
    if isinstance(commands, list) and all(isinstance(c, str) for c in commands) and "apply" not in commands:
        return []
    names: set[str] = set()
    anything = ""

    def widen(reason: str) -> None:
        nonlocal anything
        anything = anything or reason

    def scan(arguments: list[Any]) -> None:
        """An allowlist: only a flag known not to set a variable passes; anything else could."""
        skip = False
        for index, arg in enumerate(arguments):
            if skip:
                skip = False
                continue
            if not isinstance(arg, str):
                widen("an argument is UNRESOLVED")
                continue
            flag = arg.lstrip("-")
            if not arg.startswith("-") or len(arg) - len(flag) > 2:
                widen(_shown_arg(arg))
                continue
            name, eq, rest = flag.partition("=")
            if name == "var":
                if not eq and index + 1 < len(arguments):
                    skip = True
                    nxt = arguments[index + 1]
                    rest, eq = (nxt, "=") if isinstance(nxt, str) and "=" in nxt else ("", "")
                if eq and rest:
                    names.add(rest.partition("=")[0].strip())
                else:
                    widen("-var with an UNRESOLVED setting")
            elif name not in _BENIGN_FLAGS:
                widen("-var-file" if name == "var-file" else f"the argument {_shown_arg(arg)}")

    arguments = ev.ev(body.get("arguments", []), env, line)
    if isinstance(arguments, list):
        scan(arguments)
    else:
        widen("arguments are UNRESOLVED")
    for key in ("required_var_files", "optional_var_files"):
        if key not in body:
            continue
        listed = ev.ev(body[key], env, line)
        if isinstance(listed, values.Unknown) or (isinstance(listed, list) and listed) or not isinstance(listed, list):
            widen(key)
    if "env_vars" in body:
        env_vars = ev.ev(body["env_vars"], env, line)
        if isinstance(env_vars, dict):
            for key, val in env_vars.items():
                if str(key).startswith("TF_VAR_"):
                    names.add(str(key)[len("TF_VAR_"):])
                elif str(key).startswith("TF_CLI_ARGS"):  # Terraform reads extra arguments from these
                    try:
                        scan(shlex.split(val) if isinstance(val, str) else [val])
                    except ValueError:
                        widen(f"{key} is not parseable")
        else:
            widen("env_vars are UNRESOLVED")
    if not names and not anything:
        return []
    if anything:
        ev.diag(
            "TG_UNSUPPORTED_OVERRIDE",
            f"extra_arguments {label}: {anything} can set any variable; var files and flags are not read, so every variable of the module is UNRESOLVED",
            line,
        )
        return [Override(None, f"extra_arguments {label}: {anything}")]
    shown = ", ".join(sorted(names))
    ev.diag("TG_UNSUPPORTED_OVERRIDE", f"extra_arguments {label} sets variable(s) {shown} outside inputs; they are UNRESOLVED", line)
    return [Override(frozenset(names), f"extra_arguments {label} sets {shown}")]


# ------------------------------------------------------------------ merge


def _deep_merge(base: Any, over: Any) -> Any:
    if isinstance(base, dict) and isinstance(over, dict):
        out = dict(base)
        for key, value in over.items():
            out[key] = _deep_merge(base[key], value) if key in base else value
        return out
    if isinstance(base, list) and isinstance(over, list):
        return values.Unknown("deep merge of lists is order-dependent")
    return over


def _merge(child: CfgResult, parents: list[tuple[CfgResult, str]], ev: Evaluator) -> CfgResult:
    inputs: Any = None
    source: Any = None
    remote_state: dict[str, Any] | None = None
    generates: dict[str, GenSpec] = {}
    overrides: list[Override] = []
    deps: dict[str, DepSpec] = {}
    dep_paths: list[tuple[str | None, str]] = []
    origins: dict[str, list[Origin]] = {}
    source_origin: Origin | None = None
    remote_origins: list[Origin] = []

    def take_origins(layer: dict[str, list[Origin]], base: Any, over: Any, deep: bool) -> None:
        """The defining expressions of `over`'s keys, laid over those already taken (a deep merge of maps keeps both)."""
        for key, found in layer.items():
            both = isinstance(base, dict) and isinstance(over, dict) and isinstance(base.get(key), dict) and isinstance(over.get(key), dict)
            origins[key] = [*origins.get(key, []), *found] if deep and both and key in origins else list(found)

    for parent, strategy in parents:
        if strategy == "no_merge":
            continue
        deep = strategy == "deep"
        if parent.incomplete:
            child.incomplete = child.incomplete or parent.incomplete
        take_origins(parent.input_origin, inputs, parent.inputs, deep)
        if parent.source is not None:
            source_origin = parent.source_origin
        if parent.remote_state is not None:
            remote_origins = [*remote_origins, *parent.remote_origins] if deep and remote_state else list(parent.remote_origins)
        if parent.inputs is not None:
            if isinstance(inputs, values.Unknown) or isinstance(parent.inputs, values.Unknown):
                inputs = parent.inputs if isinstance(parent.inputs, values.Unknown) else inputs
            elif inputs is None:
                inputs = dict(parent.inputs)
            else:
                inputs = _deep_merge(inputs, parent.inputs) if deep else {**inputs, **parent.inputs}
        source = parent.source if parent.source is not None else source
        if parent.remote_state is not None:
            remote_state = _deep_merge(remote_state, parent.remote_state) if deep and remote_state else parent.remote_state
        generates.update(parent.generates)
        overrides = [*overrides, *parent.overrides]
        deps.update(parent.deps)
        dep_paths = [*dep_paths, *parent.dep_paths]
    take_origins(child.input_origin, inputs, child.inputs, "deep" in {s for _p, s in parents})
    child.input_origin = origins
    if child.source is None:
        child.source_origin = source_origin
    if child.remote_state is None:
        child.remote_origins = remote_origins
    if child.inputs is not None:
        if isinstance(inputs, values.Unknown) or isinstance(child.inputs, values.Unknown):
            inputs = child.inputs if isinstance(child.inputs, values.Unknown) else inputs
        elif inputs is None:
            inputs = child.inputs
        else:
            strategies = {s for _p, s in parents}
            inputs = _deep_merge(inputs, child.inputs) if "deep" in strategies else {**inputs, **child.inputs}
    if child.incomplete and not isinstance(inputs, values.Unknown):
        # an include we could not apply may override anything: the whole input set is UNRESOLVED
        inputs = values.Unknown(child.incomplete)
    child.inputs = inputs
    if child.source is None:
        child.source = source
    if child.incomplete and child.source is None:
        # the missing parent may be what sets terraform.source: the module is unknown, not "this directory"
        child.source = values.Unknown(child.incomplete)
    if child.remote_state is None:
        child.remote_state = remote_state
    child.generates = {**generates, **child.generates}
    child.overrides = [*overrides, *child.overrides]
    child.deps = {**deps, **child.deps}
    child.dep_paths = [*dep_paths, *child.dep_paths]
    return child


# ------------------------------------------------------------------ stack build


@dataclass
class StackBuild:
    rel: str
    name: str
    node: NodeRecord
    diags: list[DiagnosticRecord]
    read_files: dict[str, bool]
    module_dir: Path | None
    overrides: set[str]
    allowed_dir: Path | None


def serialize(value: Any) -> Any:
    """Evaluated python value -> attribute text the shared resolver reads back."""
    if isinstance(value, values.DepRef):
        return "${" + value.expr + "}" if value.expr else '${tg_unresolved("dependency outputs used whole")}'
    if isinstance(value, values.Unknown):
        reason = re.sub(r"[^A-Za-z0-9 _.:()=-]", "", value.reason) or "unknown value"
        return '${tg_unresolved("' + reason + '")}'
    if isinstance(value, str):
        return scrub_source(value).replace("${", "$${")
    if isinstance(value, list):
        return [serialize(item) for item in value]
    if isinstance(value, dict):
        return {str(k).replace("${", "$${"): serialize(v) for k, v in value.items()}
    return value


def _unresolved_marker(reason: str) -> str:
    return serialize(values.Unknown(reason))


_MERGED_FILE_RE = re.compile(
    r"^(?:override|.+_override)\.tf(?:\.json)?$|^terraform\.tfvars(?:\.json)?$|^.+\.auto\.tfvars(?:\.json)?$"
)


def _module_relative(path: str) -> str | None:
    """A generate path as a posix path below the module directory; None when it leaves that directory."""
    norm = posixpath.normpath(path.replace("\\", "/"))
    while norm.startswith("./"):  # (lstrip("./") would also eat the dots of `.x.tf`)
        norm = norm.removeprefix("./")
    if norm in ("", ".") or norm.startswith("/") or norm == ".." or norm.startswith("../") or re.match(r"^[A-Za-z]:", norm):
        return None
    return norm


def same_file(file: str, name: str) -> bool:
    """`file` is `name` or sits below a directory ending in it; case-insensitive (macOS and Windows volumes are)."""
    low, want = file.casefold(), name.casefold()
    return low == want or low.endswith("/" + want)


def _generate_names(cfg: CfgResult, sink: Sink, hcl_rel: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Diagnose generate blocks and name the files they could write: (metadata, file names; "*" = any file)."""
    meta: list[dict[str, Any]] = []
    names: set[str] = set()
    for gen in cfg.generates.values():
        path = gen.path if isinstance(gen.path, str) else None
        entry: dict[str, Any] = {"label": gen.label, "file": gen.file, "line": gen.line, "path": path or "UNRESOLVED"}
        meta.append(entry)
        removes = gen.disabled and gen.if_disabled == "remove"
        if gen.disabled and not removes:
            entry["disabled"] = True
            continue
        # (if_exists = "skip" still writes the file when it is absent, so it is no exception)
        if path is None:
            names.add("*")
        else:
            norm = _module_relative(path)
            if norm is None:
                names.add("*")  # a path that leaves the module directory could be any file of what Terraform reads
            elif _MERGED_FILE_RE.match(posixpath.basename(norm).casefold()):
                names.add("*")  # override and variable files change the values and blocks of OTHER files
            elif norm.casefold().endswith((".tf", ".tf.json")):
                names.add(norm)
        sink.diag(
            gen.file,
            gen.line,
            "TG_GENERATE",
            f"generate {gen.label}: writes {path or 'an UNRESOLVED path'}; contents are not evaluated, so findings from "
            + ("any file of the module" if path is None else path)
            + " are possible",
        )
    return meta, sorted(names)


# ------------------------------------------------------------------ provenance, taint and safe metadata


REMOTE_STATE_KEYS = ("bucket", "key", "region", "dynamodb_table", "encrypt", "workspace_key_prefix")
PROVIDER_FIELDS = ("alias", "region", "allowed_account_ids", "forbidden_account_ids")
MAX_GENERATE_CONTENTS = 200_000
MAX_PROVENANCE_INPUTS = 300
_HEREDOC_BODY_RE = re.compile(r"^<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n(.*?)\r?\n?[ \t]*\1[ \t]*$", re.DOTALL)
_WHOLE_EXPR_RE = re.compile(r"^\$\{.*\}$", re.DOTALL)
_REASON_CLEAN_RE = re.compile(r"[^A-Za-z0-9 _.:()=-]")


def make_tracer(run: TgRun, deps: dict[str, DepSpec]) -> tg_provenance.Tracer:
    def make_ev(path: Path, scope: Scope, locals_raw: dict[str, Any]) -> Evaluator:
        return Evaluator(run, path, scope, locals_raw, Sink(run))

    def load(path: Path) -> tuple[dict[str, Any], str] | None:
        parsed = run.parse(path)
        return (parsed.data, parsed.text) if parsed.data is not None else None

    return tg_provenance.Tracer(run, make_ev, load, deps)


def _unresolved_text(reason: str) -> str:
    return "UNRESOLVED (" + (_REASON_CLEAN_RE.sub("", reason).strip() or "unknown value") + ")"


def _safe_scalar(value: Any) -> Any:
    """An evaluated value as metadata: a short scalar with credentials scrubbed, or an UNRESOLVED marker."""
    if isinstance(value, values.Unknown):
        return _unresolved_text(value.reason)
    if isinstance(value, values.DepRef):
        return _unresolved_text("dependency output")
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        if "${" in value or "%{" in value:
            return _unresolved_text("terraform expression")
        return scrub_source(value)[:300]
    return _unresolved_text("not a scalar value")


def _location_record(origin: Origin, trace: tg_provenance.Trace) -> dict[str, Any]:
    """Where a metadata value was written: locations only (file, line and the contributing literals), never values."""
    rec: dict[str, Any] = {"file": origin.fc.rel, "line": origin.line, "sources": trace.sources[: tg_provenance.MAX_SOURCES]}
    if trace.unresolved:
        rec["unresolved"] = trace.unresolved
    return rec


def _meta_value(ev: "Evaluator", tracer: tg_provenance.Tracer, fc: FileCtx, env: dict[str, Any], raw: Any, line: int, path: tuple[str, ...], derive: dict[str, Any], slot: str, select: str | None = None, where: dict[str, Any] | None = None) -> Any:
    """One metadata value, evaluated and scrubbed of credentials. What it was derived from goes to `derive[slot]`
    for the sensitivity closure to judge; whether it is secret is not decided here. `where[slot]` (when given)
    receives the locations that wrote it."""
    origin = Origin(fc, raw, path, select)
    trace = tracer.trace(origin, "metadata")
    derive[slot] = trace.derivation()
    if where is not None:
        where[slot] = _location_record(origin, trace)
    value = ev.ev(raw, env, line)
    if select is not None and isinstance(value, dict):
        value = value.get(select, values.Unknown(f"{select} is not set"))
    if isinstance(value, list):
        return [_safe_scalar(item) for item in value[:50]]
    return _safe_scalar(value)


def _providers_of(
    run: TgRun, ev: "Evaluator", fc: FileCtx, env: dict[str, Any], label: str, raw: Any, line: int
) -> tuple[list[dict[str, Any]], str]:
    """Provider metadata from a generate block's `contents`: parsed read-only as HCL, never as a module file.

    Only name, alias, region, allowed/forbidden account ids, assume_role.role_arn and the keys of default_tags
    are read; everything else in the text is ignored. A value that cannot be evaluated is UNRESOLVED."""
    if not isinstance(raw, str):
        return [], "contents is not a literal string"
    match = _HEREDOC_BODY_RE.match(raw.strip())
    text = match.group(2) if match else raw
    if _WHOLE_EXPR_RE.match(text.strip()):
        return [], "contents is an expression this tool does not evaluate"  # file(...), templatefile(...), local.x
    if "provider" not in text:
        # plain text without the word holds no provider block; text that is (or splices in) an expression could hold any
        return ([], "") if "${" not in text and "%{" not in text else ([], "contents is an expression this tool does not evaluate")
    if len(text) > MAX_GENERATE_CONTENTS:
        return [], "contents too large to read"
    try:
        from infragraph_slicer.tf_extractor import SERIALIZATION_OPTIONS

        data = hcl2.loads(text, serialization_options=SERIALIZATION_OPTIONS)
    except Exception:  # noqa: BLE001 - generated text is untrusted
        return [], "contents did not parse as HCL"
    tracer = make_tracer(run, {})
    out: list[dict[str, Any]] = []
    for block in _blocks(data, "provider"):
        for name, body in block.items():
            if str(name).startswith("__") or not isinstance(body, dict):
                continue
            entry: dict[str, Any] = {"name": str(name).strip('"'), "generate": label, "file": fc.rel, "line": line}
            derive: dict[str, Any] = {}
            where: dict[str, Any] = {}
            for field_name in PROVIDER_FIELDS:
                if field_name in body:
                    entry[field_name] = _meta_value(ev, tracer, fc, env, body[field_name], line, ("generate", field_name), derive, field_name, where=where)
            role = body.get("assume_role")
            arns: list[dict[str, Any]] = []
            arn_derive: list[dict[str, Any]] = []
            for item in role if isinstance(role, list) else [role]:
                if isinstance(item, dict) and "role_arn" in item:
                    one: dict[str, Any] = {}
                    arns.append({"role_arn": _meta_value(ev, tracer, fc, env, item["role_arn"], line, ("generate", "role_arn"), one, "role_arn", where=where)})
                    arn_derive.append(one["role_arn"])
            if arns:  # one block keeps its object form; several are all listed
                entry["assume_role"] = arns[0] if len(arns) == 1 else arns
                derive["assume_role.role_arn" if len(arns) == 1 else "assume_role"] = tg_provenance.merge_derivations(arn_derive)
            tags = body.get("default_tags")
            for item in tags if isinstance(tags, list) else [tags]:
                if isinstance(item, dict) and "tags" in item:
                    keys = item["tags"]
                    entry["default_tags"] = (
                        sorted(str(k) for k in keys if not str(k).startswith("__"))
                        if isinstance(keys, dict)
                        else _unresolved_text("tags are an expression")
                    )
                    break
            if where:
                entry["where"] = where  # per field: file, line and contributing literals (locations only)
            if derive:
                entry[sensitivity.DERIVE_KEY] = derive
            out.append(entry)
    return out, ""


def _remote_state_meta(cfg: CfgResult, tracer: tg_provenance.Tracer) -> dict[str, Any] | None:
    """backend plus the allowlisted config keys, each resolved or UNRESOLVED. The derivation of every value is
    attached for the sensitivity closure, which redacts the ones that come from a secret."""
    state = cfg.remote_state
    if not state:
        return None
    derive: dict[str, list[dict[str, Any]]] = {}
    where: dict[str, dict[str, Any]] = {}
    for origin in cfg.remote_origins:
        block = origin.raw if isinstance(origin.raw, dict) else {}
        derive.setdefault("backend", []).append(
            tracer.trace(Origin(origin.fc, block.get("backend"), ("remote_state", "backend")), "remote_state").derivation()
        )
        raw_cfg = block.get("config")
        for key in REMOTE_STATE_KEYS:
            if isinstance(raw_cfg, dict):
                if key in raw_cfg:
                    src = Origin(origin.fc, raw_cfg[key], ("remote_state", "config", key))
                    tr = tracer.trace(src, "remote_state")
                    derive.setdefault(f"config.{key}", []).append(tr.derivation())
                    where[key] = _location_record(src, tr)  # the last origin wins, like the value itself
            elif raw_cfg is not None:
                src = Origin(origin.fc, raw_cfg, ("remote_state", "config"), key)
                tr = tracer.trace(src, "remote_state")
                derive.setdefault(f"config.{key}", []).append(tr.derivation())
                where[key] = _location_record(src, tr)
    backend = state.get("backend")
    out: dict[str, Any] = {"backend": backend if isinstance(backend, str) else "UNRESOLVED"}
    config = state.get("config")
    if isinstance(config, values.Unknown):
        out["config_unresolved"] = config.reason
    elif isinstance(config, dict):
        shown: dict[str, Any] = {}
        for key in REMOTE_STATE_KEYS:
            if key in config:
                shown[key] = _safe_scalar(config[key])
        if shown:
            out["config"] = shown
    if cfg.remote_origins:
        last = cfg.remote_origins[-1]
        out.update({"file": last.fc.rel, "line": last.fc.line(last.path)})
    if where:
        out["where"] = {k: where[k] for k in ("bucket", "region") if k in where}
    out[sensitivity.DERIVE_KEY] = {path: tg_provenance.merge_derivations(recs) for path, recs in derive.items()}
    return out


def _first_unknown(value: Any) -> str:
    if isinstance(value, values.Unknown):
        return value.reason
    if isinstance(value, dict):
        for item in value.values():
            hit = _first_unknown(item)
            if hit:
                return hit
    if isinstance(value, list):
        for item in value:
            hit = _first_unknown(item)
            if hit:
                return hit
    return ""


def _traced(tracer: tg_provenance.Tracer, origins: list[Origin], label: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """(provenance entry: locations only, derivation record) for a value defined by `origins` (last one wins)."""
    entry: dict[str, Any] = {}
    sources: list[dict[str, Any]] = []
    unresolved = ""
    records: list[dict[str, Any]] = []
    for origin in origins:
        tr = tracer.trace(origin, label)
        records.append(tr.derivation())
        unresolved = unresolved or tr.unresolved
        for src in tr.sources:
            if src not in sources:
                sources.append(src)
    last = origins[-1]
    entry["file"], entry["line"] = last.fc.rel, last.line
    entry["sources"] = sources[: tg_provenance.MAX_SOURCES]
    if unresolved:
        entry["unresolved"] = unresolved
    return entry, tg_provenance.merge_derivations(records)


def input_provenance(
    tracer: tg_provenance.Tracer, cfg: CfgResult, hcl_rel: str, inputs_line: int, unbound: set[str], overrides: dict[str, str]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Per resolved stack input: where its effective value was written (locations only), plus what each was derived from."""
    entries: list[dict[str, Any]] = []
    derived: dict[str, Any] = {}
    inputs = cfg.inputs if isinstance(cfg.inputs, dict) else {}
    for index, key in enumerate(sorted(inputs, key=str)):
        name = str(key)
        entry: dict[str, Any] = {"input": name}
        if name in unbound:
            entry["ignored"] = "not declared by the module"
        origins = cfg.input_origin.get(name)
        if index >= MAX_PROVENANCE_INPUTS:
            entry.update({"file": hcl_rel, "line": inputs_line, "sources": [], "unresolved": f"provenance limited to {MAX_PROVENANCE_INPUTS} inputs"})
        elif not origins:
            entry.update({"file": hcl_rel, "line": inputs_line, "sources": [], "unresolved": "definition not located"})
        else:
            traced, record = _traced(tracer, origins, f"inputs.{name}")
            entry.update(traced)
            derived[f"inputs.{name}"] = record
        reason = overrides.get(name) or overrides.get("*") or _first_unknown(inputs[key])
        if reason and not entry.get("unresolved"):
            entry["unresolved"] = reason
        entries.append(entry)
    return entries, derived


def build_stack(run: TgRun, stack_dir: Path) -> StackBuild:
    from infragraph_slicer.tf_extractor import _outside_repo

    rel = rel_posix(stack_dir, run.root)
    name = run.name(rel)
    hcl = stack_dir / STACK_FILE
    hcl_rel = rel_posix(hcl, run.root)
    sink = Sink(run)
    cfg = _evaluate_file(run, hcl, Scope(hcl, stack_dir), sink, 0, allow_includes=True)
    parsed = run.parse(hcl)
    text = parsed.text
    tf_line = _line_of(text, r"^\s*terraform\s*\{")
    meta: dict[str, Any] = {"path": rel, "hcl": hcl_rel}
    attrs: dict[str, Any] = {}
    module_dir: Path | None = None
    allowed_dir: Path | None = None
    mapping_root: Path | None = None
    remote = False
    source_text = ""
    registry_source = ""
    tracer = make_tracer(run, cfg.deps)
    # -- source
    src = cfg.source
    if cfg.source_origin is not None and isinstance(src, (str, values.Unknown)):
        prov, record = _traced(tracer, [cfg.source_origin], "terraform.source")
        if isinstance(src, values.Unknown) and not prov.get("unresolved"):
            prov["unresolved"] = src.reason
        meta["source_provenance"] = prov
        # the source decides which module is read and what diagnostics quote, so it cannot wait for the closure:
        # the closure's own test is asked here, and nothing is decided in this module
        if sensitivity.derivation_state(record) != "ok" and isinstance(src, str):
            src = values.Unknown("source derives from a sensitive or uninspected value")
    if isinstance(src, values.Unknown):
        remote = True
        source_text = f"unresolved:{src.reason}"
        sink.diag(hcl_rel, tf_line, "TG_SOURCE_UNRESOLVED", f"terraform.source is UNRESOLVED ({src.reason}); the module is unknown")
        meta["source_kind"] = "unresolved"
    elif isinstance(src, str):
        parts = tg_source.safe_source(src)
        if parts is None:
            # not in the allowlist grammar: nothing of the text is kept, and the module is never fetched or mapped
            remote = True
            source_text = tg_source.WITHHELD
            meta.update({"source": tg_source.WITHHELD, "source_normalized": tg_source.WITHHELD, "source_kind": "remote", "ref": None, "subdir": ""})
            sink.diag(hcl_rel, tf_line, "REMOTE_MODULE", f"remote module source not fetched: {tg_source.WITHHELD}")
        else:
            shown = parts.compact()  # normalized host/path, subdir and ref: what mappings and findings compare
            original = parts.display()  # as written, restricted to the allowlist grammar: what an agent quotes back
            meta.update({
                "source": original, "source_normalized": shown, "source_kind": parts.kind,
                "ref": parts.ref, "subdir": parts.subdir,
            })
            if parts.withheld:
                meta["params_withheld"] = True
            if parts.kind == "local":
                module_dir = Path(os.path.normpath(stack_dir / parts.path / parts.subdir))
            else:
                registry_source = shown
                mapped = tg_source.map_remote(parts, run.options.module_sources)
                if mapped is not None:
                    checkout, module_dir = mapped.checkout, mapped.module_dir
                    mapping_root = mapped.root
                    meta["mapped_checkout"] = rel_posix(checkout, run.root)
                    meta["mapping"] = {
                        "kind": "exact" if mapped.exact else "substitute",
                        "prefix": mapped.prefix,
                        "ref": mapped.ref,
                        "requested_ref": parts.ref,
                    }
                    allowed_dir = checkout
                    if not mapped.exact:
                        meta["substitute"] = f"substitute checkout for ref {parts.ref or '(none)'}"
                else:
                    remote = True
                    source_text = original
                    sink.diag(hcl_rel, tf_line, "REMOTE_MODULE", f"remote module source not fetched: {original}" + (" (params withheld)" if parts.withheld else ""))
    else:
        has_tf = any(p.suffix == ".tf" for p in stack_dir.iterdir() if p.is_file())
        if has_tf:
            module_dir = stack_dir
            meta["source_kind"] = "stack-dir"
        else:
            remote = True
            meta["source_kind"] = "none"
            sink.diag(hcl_rel, tf_line, "TG_NO_SOURCE", "no terraform.source and no .tf files in the stack directory; nothing to analyse")
    if module_dir is not None:
        module_dir = Path(os.path.normpath(module_dir))
        if mapping_root is not None and not _contained(module_dir, mapping_root):
            # checked before anything is probed or listed: a mapping never reaches beyond its own directory
            sink.diag(hcl_rel, tf_line, "MODULE_OUTSIDE_REPO", f"module path leaves its --module-source directory, not followed: {meta.get('source')}")
            remote = True
            source_text = source_text or str(meta.get("source") or "")
            module_dir = allowed_dir = None
            meta.pop("substitute", None)
            meta.pop("mapping", None)
            meta.pop("mapped_checkout", None)
        elif (allowed_dir is None or not module_dir.resolve().is_relative_to(allowed_dir.resolve())) and _outside_repo(stack_dir, module_dir):
            # decided before the directory is probed: nothing outside the boundary is stat'ed, so its existence is not revealed
            sink.diag(hcl_rel, tf_line, "MODULE_OUTSIDE_REPO", f"module source outside the enclosing repository, not followed: {rel_posix(module_dir, run.root)}")
            remote = True
            source_text = source_text or rel_posix(module_dir, run.root)
            module_dir = None
        elif not module_dir.is_dir():
            sink.diag(hcl_rel, tf_line, "MODULE_NOT_FOUND", f"module source directory not found: {rel_posix(module_dir, run.root)}")
            remote = True
            source_text = source_text or rel_posix(module_dir, run.root)
            module_dir = None
        else:
            rel_mod = os.path.relpath(module_dir, stack_dir)
            source_text = "./" if rel_mod == "." else (rel_mod if rel_mod.startswith("..") else f"./{rel_mod}")
            run_key = f"d:{rel_posix(module_dir, run.root)}"
            sink.reads[run_key] = run.digest(run_key)

    if module_dir is None or module_dir.resolve() != stack_dir.resolve():
        # Terragrunt copies the stack directory's own .tf files over the module
        overlay = sorted(p.name for p in stack_dir.iterdir() if p.is_file() and p.suffix == ".tf")
        if overlay:
            meta["overlay"] = overlay
            key = f"d:{rel}"
            sink.reads[key] = run.digest(key)
    # -- inputs
    declared = (
        run.declared_variables(module_dir, frozenset(meta.get("overlay") or ()), stack_dir) if module_dir is not None else None
    )
    bound: dict[str, Any] = {}
    unbound: list[str] = []
    inputs = cfg.inputs
    if isinstance(inputs, dict):
        for key, value in inputs.items():
            if declared is not None and key not in declared:
                unbound.append(str(key))
            else:
                bound[str(key)] = serialize(value)
    elif isinstance(inputs, values.Unknown) and declared is not None:
        marker = _unresolved_marker(f"inputs unresolved: {inputs.reason}")
        bound = {n: marker for n in declared}
    elif isinstance(inputs, values.Unknown):
        meta["inputs_unresolved"] = inputs.reason
    # variables extra_arguments could set from var-files, -var or TF_VAR_ env: never read, so UNRESOLVED
    # (a module default does not make them look certain)
    overridden: set[str] = set()
    for item in cfg.overrides:
        marker = _unresolved_marker(item.reason)
        if item.names is None:
            if declared is not None:
                bound.update({n: marker for n in declared})
            else:
                meta["inputs_unresolved"] = item.reason
            overridden.add("*")
        else:
            for var in sorted(item.names):
                if declared is None or var in declared:
                    bound[var] = marker
            overridden.update(item.names)
    if isinstance(inputs, dict):
        overrides_map = {"*" if item.names is None else var: item.reason for item in cfg.overrides for var in (item.names or {"*"})}
        prov_entries, derived = input_provenance(
            tracer, cfg, hcl_rel, _line_of(text, r"^\s*inputs\s*="), set(unbound), overrides_map
        )
        meta["inputs_provenance"] = prov_entries
        # the closure decides which inputs are secret from what each was derived from (overridden ones are UNRESOLVED already)
        meta[sensitivity.DERIVE_KEY] = {slot: rec for slot, rec in derived.items() if slot[7:] in bound and slot[7:] not in overridden}
    else:
        meta["inputs_provenance"] = []
        if isinstance(inputs, values.Unknown):
            meta["inputs_provenance_unresolved"] = inputs.reason
    attrs.update(bound)  # raw: sensitivity.compute scrubs the whole graph before anything is persisted
    attrs["remote"] = remote
    attrs["source"] = source_text
    if registry_source:
        attrs["registry_source"] = registry_source
    # -- metadata (names, paths and shapes only: no mock_outputs, no remote_state config, no URLs with credentials)
    deps_meta = []
    for spec in cfg.deps.values():
        deps_meta.append({
            "name": spec.name, "kind": "dependency", "file": spec.file, "line": spec.line,
            "config_path": rel_posix(Path(spec.config_path), run.root) if spec.config_path else None,
            "target": spec.target, "unresolved": spec.unresolved,
        })
    for target, fname in cfg.dep_paths:
        deps_meta.append({"name": "", "kind": "dependencies", "file": fname, "line": 1, "config_path": target, "target": target, "unresolved": "" if target else "unresolved"})
    meta["dependencies"] = deps_meta
    meta["includes"] = cfg.includes
    meta["inputs_unbound"] = sorted(unbound)
    if overridden:
        meta["var_overrides"] = sorted(overridden)
    remote_meta = _remote_state_meta(cfg, tracer)
    if remote_meta is not None:
        meta["remote_state"] = remote_meta
    providers: list[dict[str, Any]] = []
    for gen in cfg.generates.values():
        if gen.disabled:
            continue
        providers.extend(gen.providers)
        if gen.providers_unresolved:
            providers.append({"generate": gen.label, "file": gen.file, "line": gen.line, "unresolved": gen.providers_unresolved})
    if providers:
        meta["providers"] = providers
    # -- generate blocks: a diagnostic each; the files they could write stay parsed but are possible
    meta["generates"], meta["generate_files"] = _generate_names(cfg, sink, hcl_rel)
    meta["overrides"] = sorted(meta.get("overlay") or [])  # module files the stack directory's own .tf files replace
    meta["reads"] = [[k, v] for k, v in sorted(sink.reads.items())]
    meta["options"] = run.options.fingerprint()
    attrs[STACK_KEY] = meta
    node = NodeRecord(
        f"module.{name}", "module", "module", name, "", hcl_rel, tf_line,
        max(tf_line, _line_of(text, r"^\s*terraform\s*\{[^}]*\}") if tf_line else 1), attrs,
    )
    return StackBuild(rel, name, node, sink.diags, sink.read_files, module_dir, set(meta.get("overlay") or []), allowed_dir)


def _contained(path: Path, root: Path) -> bool:
    """`path` lies inside `root`, lexically and after symlinks (a link that climbs out fails)."""
    lexical = Path(os.path.normpath(path))
    base = Path(os.path.normpath(root))
    if lexical != base and not lexical.is_relative_to(base):
        return False
    real = Path(os.path.realpath(lexical))
    real_base = Path(os.path.realpath(base))
    return real == real_base or real.is_relative_to(real_base)


def build_stack_safe(run: TgRun, stack_dir: Path) -> StackBuild:
    """build_stack, but an unexpected evaluator failure still yields a stack node plus a diagnostic."""
    try:
        return build_stack(run, stack_dir)
    except Exception as exc:  # noqa: BLE001 - untrusted input must never abort a sync
        rel = rel_posix(stack_dir, run.root)
        hcl_rel = rel_posix(stack_dir / STACK_FILE, run.root)
        meta: dict[str, Any] = {
            "path": rel, "hcl": hcl_rel, "source_kind": "unresolved", "dependencies": [], "includes": [],
            "generates": [], "generate_files": ["*"], "inputs_unbound": [],
            "reads": [[f"f:{hcl_rel}", run.digest(f"f:{hcl_rel}")]], "options": run.options.fingerprint(),
            "inputs_unresolved": f"evaluation failed: {type(exc).__name__}",
        }
        node = NodeRecord(
            f"module.{run.name(rel)}", "module", "module", run.name(rel), "", hcl_rel, 1, 1,
            {"source": "", "remote": True, STACK_KEY: meta},
        )
        diag = DiagnosticRecord(hcl_rel, 1, "TG_UNSUPPORTED", f"stack could not be evaluated ({type(exc).__name__}); its module is unknown")
        return StackBuild(rel, run.name(rel), node, [diag], {hcl_rel: True}, None, set(), None)


def stack_ids(nodes: list[NodeRecord]) -> dict[str, str]:
    return {
        str(n.attrs[STACK_KEY].get("path")): n.id
        for n in nodes
        if n.kind == "module" and isinstance(n.attrs.get(STACK_KEY), dict)
    }


def stack_graph_edges(nodes: list[NodeRecord]) -> tuple[list[Any], list[DiagnosticRecord]]:
    """stack -> stack DEPENDS_ON edges from dependency blocks and `dependencies { paths }`."""
    from infragraph_slicer.store import EdgeRecord

    ids = stack_ids(nodes)
    edges: list[Any] = []
    diags: list[DiagnosticRecord] = []
    for node in nodes:
        meta = node.attrs.get(STACK_KEY) if node.kind == "module" else None
        if not isinstance(meta, dict):
            continue
        seen: set[str] = set()
        for dep in meta.get("dependencies") or []:
            target = dep.get("target")
            file, line = str(dep.get("file") or node.file), int(dep.get("line") or node.start_line)
            attr = f"dependency.{dep['name']}" if dep.get("kind") == "dependency" else "dependencies"
            if target is None:
                continue
            dst = ids.get(target)
            if dst is None:
                diags.append(DiagnosticRecord(file, line, "TG_DEPENDENCY_MISSING", f"{node.id}: dependency target has no terragrunt.hcl: {target}"))
                continue
            if dst in seen or dst == node.id:
                continue
            seen.add(dst)
            edges.append(EdgeRecord(node.id, dst, "DEPENDS_ON", attr, file, line))
    return edges, diags


# ------------------------------------------------------------------ query helpers


def stack_paths(conn: sqlite3.Connection) -> dict[str, str]:
    """stack relative path -> module node id."""
    out: dict[str, str] = {}
    for row in conn.execute("SELECT id, attrs_json FROM nodes WHERE kind = 'module' AND module_path = '' AND attrs_json LIKE ?", (f'%"{STACK_KEY}"%',)):
        try:
            meta = json.loads(row[1]).get(STACK_KEY)
        except ValueError:
            continue
        if isinstance(meta, dict) and "path" in meta:
            out[str(meta["path"])] = str(row[0])
    return out


_GLOB_CHARS = re.compile(r"[*?]")


def translate_alias(conn: sqlite3.Connection, text: str | None, *, glob: bool = False) -> str | None:
    """`stack.<relpath>[.rest]` -> `module.<name>[.rest]`; anything else is returned unchanged."""
    if not text or not text.startswith("stack."):
        return text
    body = text[len("stack."):]
    paths = stack_paths(conn)
    for path in sorted(paths, key=len, reverse=True):
        if body == path:
            return paths[path]
        if body.startswith(path + "."):
            return paths[path] + body[len(path):]
    if glob and _GLOB_CHARS.search(body):
        return "module.stack_" + body.replace("/", "__")
    return text


def stack_answers(node: NodeRecord) -> dict[str, Any] | None:
    """What a query row of a stack node adds in JSON: source, where inputs and source were written, state and providers."""
    meta = node.attrs.get(STACK_KEY)
    if not isinstance(meta, dict):
        return None
    keys = ("source", "source_normalized", "source_provenance", "inputs_provenance", "remote_state", "providers")
    return {k: meta[k] for k in keys if k in meta}


def stack_summary(node: NodeRecord) -> dict[str, Any] | None:
    meta = node.attrs.get(STACK_KEY)
    if not isinstance(meta, dict):
        return None
    return {k: v for k, v in meta.items() if k not in ("reads", "options")}


# ------------------------------------------------------------------ where a node lives, and what makes it possible


def stack_root_id(node: NodeRecord) -> str:
    """Module id of the stack `node` lives in ("" when it is not under a stack node)."""
    if not node.module_path:
        return node.id if node.kind == "module" and STACK_KEY in node.attrs else ""
    head = node.module_path.split(".")[:2]
    return ".".join(head) if len(head) == 2 else ""


def stack_address(address: str, stack_id: str) -> str:
    """`address` relative to the stack's root module ("" for the stack node itself)."""
    return address[len(stack_id) + 1 :] if address.startswith(stack_id + ".") else ""


class PossibleIndex:
    """Why a stack, or one file of its module, can only be `possible`.

    A stack on a substitute checkout is possible, and so is every stack that takes a dependency output from
    one. A generate block with an UNRESOLVED path (or one that writes an override or variable file) can change
    anything, so the whole stack is possible. A block that writes one named module file makes that root file
    possible and, since the file can hold the module calls and variables everything below the root is built
    from, every nested module too. Either kind taints the stacks that depend on it."""

    def __init__(self, by_id: dict[str, NodeRecord]) -> None:
        self.by_id = by_id
        self._ids: dict[str, str] | None = None
        self._cache: dict[tuple[str, bool], str] = {}
        self._root_files: dict[str, set[str]] | None = None

    def _stack_ids(self) -> dict[str, str]:
        if self._ids is None:
            self._ids = stack_ids([n for n in self.by_id.values() if n.kind == "module" and not n.module_path])
        return self._ids

    def _meta(self, sid: str) -> dict[str, Any] | None:
        node = self.by_id.get(sid)
        meta = node.attrs.get(STACK_KEY) if node is not None else None
        return meta if isinstance(meta, dict) else None

    def _written(self, sid: str, meta: dict[str, Any]) -> list[str]:
        """The generated names that match a root-module file of the stack."""
        if self._root_files is None:
            self._root_files = {}
            for n in self.by_id.values():
                self._root_files.setdefault(n.module_path, set()).add(n.file)
        files = self._root_files.get(sid, set())
        return [name for name in meta.get("generate_files") or [] if any(same_file(f, name) for f in files)]

    def _reason(self, sid: str, tainted: bool, _seen: frozenset[str] = frozenset()) -> str:
        """`tainted` also counts a named-file generate (what a dependent inherits); otherwise only whole-stack reasons."""
        key = (sid, tainted)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        meta = self._meta(sid)
        reason = str(meta.get("substitute") or "") if meta else ""
        if meta and not reason and "*" in (meta.get("generate_files") or []):
            reason = "a generate block with an UNRESOLVED path could override any file"
        if meta and not reason and tainted and self._written(sid, meta):
            reason = "a generate block could override this file"
        if meta and not reason and sid not in _seen:
            for dep in meta.get("dependencies") or []:
                target = dep.get("target")
                dst = self._stack_ids().get(str(target)) if target else None
                if dep.get("kind") == "dependency" and dst and dst != sid:
                    inner = self._reason(dst, True, _seen | {sid})
                    if inner:
                        reason = f"{inner}; via dependency output of stack {target}"
                        break
        if sid not in _seen or reason:
            self._cache[key] = reason
        return reason

    def reason(self, node: NodeRecord) -> str:
        sid = stack_root_id(node)
        if not sid:
            return ""
        found = self._reason(sid, False)
        if found:
            return found
        meta = self._meta(sid)
        if not meta or node.kind == "module" and node.module_path == "":
            return ""
        written = self._written(sid, meta)
        if written and (node.module_path != sid or any(same_file(node.file, w) for w in written)):
            return "a generate block could override this file"
        return ""


# ------------------------------------------------------------------ staleness


def stale_reads(conn: sqlite3.Connection, root: Path, extra_roots: list[Path]) -> list[str]:
    """Paths whose content differs from what a stack's evaluation recorded.

    Covers every file the evaluation read (included and read configs, var-files, generate sources),
    every path it probed for existence (find_in_parent_folders, optional var-files), the module
    directories it followed and the git state of mapped checkouts. Reads go through the same
    confinement helper as sync, so a file that was refused then is refused (and digests) the same now."""
    changed: set[str] = set()
    ctx = confine.SyncContext(
        boundary=confine.sync_boundary(root),
        budget=confine.SyncBudget(max_files=10**9, max_bytes=10**15),
        extra_roots=[Path(os.path.realpath(d)) for d in extra_roots],
    )
    token = confine.set_context(ctx)
    try:
        run = TgRun(root, TgOptions(tuple(("", d) for d in extra_roots)))
        for row in conn.execute(
            "SELECT attrs_json FROM nodes WHERE kind = 'module' AND module_path = '' AND attrs_json LIKE ?",
            (f'%"{STACK_KEY}"%',),
        ):
            try:
                meta = json.loads(row[0]).get(STACK_KEY)
            except ValueError:
                continue
            reads = meta.get("reads") if isinstance(meta, dict) else None
            for entry in reads or []:
                if not isinstance(entry, list) or len(entry) != 2 or entry[1] == BUDGET_MARKER:
                    continue  # (a read the sync budget cut off was never indexed; the snapshot says so)
                if run.digest(str(entry[0])) != entry[1]:
                    changed.add(str(entry[0]).partition(":")[2])
    finally:
        confine.reset_context(token)
    return sorted(changed)
