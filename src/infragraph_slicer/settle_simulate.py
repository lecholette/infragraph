"""`settle-simulate`: read the JSON of `aws iam simulate-principal-policy` and say, per action, allowed, denied or unresolved.

implicitDeny that lists MissingContextValues is unresolved: the policy needs a request-context key that was not supplied,
so the simulator could not decide. A decision with every context value present is read as denied. Missing context keys
print the --context-entries flags to add (a fixed template: validated key names, VALUE placeholders; nothing from the
user's command is echoed) and stay unresolved until a run reports no missing keys. Context entries that look like placeholders make the answer
unusable: a warning is printed and the exit code stays 3 even when the run allowed or denied. Exit codes follow `drift`:
0 every action allowed, 1 something is denied, 3 nothing denied but something unresolved (never read as clean),
2 the file is not simulate-principal-policy output."""
from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from pathlib import Path
from typing import Any

from .safe_text import safe_inline

MAX_BYTES = 16 * 1024 * 1024
MAX_COMMAND_BYTES = 1024 * 1024
ALLOWED, DENIED, UNRESOLVED = "allowed", "denied", "unresolved"
_DECISIONS = ("allowed", "explicitDeny", "implicitDeny")

# anchored: a condition key / its simulate type is all that may enter --context-entries
_CONTEXT_KEY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:/._-]{0,127}", re.ASCII)
_CONTEXT_TYPE_RE = re.compile(r"(?:string|stringList|numeric|numericList|boolean|booleanList|ip|ipList|date|dateList)", re.ASCII)
# global condition keys whose simulate type is not `string` (keys arrive lower-cased); everything else is a string
_CONTEXT_TYPES = {
    "aws:sourceip": "ip", "aws:multifactorauthpresent": "boolean", "aws:securetransport": "boolean",
    "aws:viaawsservice": "boolean", "aws:principalisawsservice": "boolean", "aws:multifactorauthage": "numeric",
    "aws:currenttime": "date", "aws:tokenissuetime": "date", "aws:epochtime": "date",
}
_PLACEHOLDER_VALUES = frozenset({"", "value", "test", "example", "placeholder"})
_RETRY_JUSTIFICATION = "Use the values from the real request; a test value answers a different question."
_SIMULATE_NAME = "simulate-principal-policy"


class SimulateOutputError(Exception):
    """The file is not usable simulate-principal-policy output."""


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser("settle-simulate", help="read `aws iam simulate-principal-policy` output: allowed / denied / unresolved per action")
    p.add_argument("output", metavar="AWS_OUTPUT.json", help="the JSON the simulate line printed (read-only; nothing is called)")
    p.add_argument("--command", dest="simulate_command", metavar="FILE",
                   help="the simulate-principal-policy line you ran, as saved: read only to check its context values are not placeholders")
    p.set_defaults(command="settle-simulate")


def _context_type(key: str) -> str:
    return _CONTEXT_TYPES.get(key.lower(), "string")


def _keys(item: dict[str, Any]) -> list[str]:
    missing = item.get("MissingContextValues") or []
    if not isinstance(missing, list):
        raise SimulateOutputError("MissingContextValues is not a list")
    return [str(k) for k in missing]


def classify(raw: Any) -> tuple[list[tuple[str, str, list[str]]], bool]:
    """(action, state, missing keys) per evaluation result, and whether the output was truncated."""
    if not isinstance(raw, dict) or not isinstance(raw.get("EvaluationResults"), list) or not raw["EvaluationResults"]:
        raise SimulateOutputError("no EvaluationResults list: this is not simulate-principal-policy output")
    rows: list[tuple[str, str, list[str]]] = []
    for item in raw["EvaluationResults"]:
        if not isinstance(item, dict):
            raise SimulateOutputError("an EvaluationResults entry is not an object")
        action, decision = item.get("EvalActionName"), item.get("EvalDecision")
        if not isinstance(action, str) or decision not in _DECISIONS:
            raise SimulateOutputError("an EvaluationResults entry lacks EvalActionName or a known EvalDecision")
        decisions, keys = [decision], _keys(item)
        for res in item.get("ResourceSpecificResults") or []:
            if not isinstance(res, dict) or res.get("EvalResourceDecision") not in _DECISIONS:
                raise SimulateOutputError("a ResourceSpecificResults entry lacks a known EvalResourceDecision")
            decisions.append(res["EvalResourceDecision"])
            keys += [k for k in _keys(res) if k not in keys]
        if "explicitDeny" in decisions:
            state = DENIED  # a deny that applied is definite whatever other keys were missing
        elif all(d == "allowed" for d in decisions):
            state = ALLOWED
        elif keys:
            state = UNRESOLVED  # a condition could not be evaluated: supply the key and run again
        else:
            state = DENIED
        rows.append((action, state, keys))
    return rows, bool(raw.get("IsTruncated"))


def _entry_text(key: str, value: str = "VALUE", kind: str | None = None) -> str:
    kind = kind or _context_type(key)
    return f"ContextKeyName={key},ContextKeyValues={value},ContextKeyType={kind}"


def _parse_entry(token: str) -> tuple[str, list[str], str] | None:
    """One ContextKeyName=..,ContextKeyValues=..,ContextKeyType=.. entry, or None when malformed."""
    name, raw_value, kind = "", "", "string"
    for part in token.split(","):
        field, sep, value = part.partition("=")
        if not sep:
            return None
        if field == "ContextKeyName":
            name = value
        elif field == "ContextKeyValues":
            raw_value = value
        elif field == "ContextKeyType":
            kind = value
    if not _CONTEXT_KEY_RE.fullmatch(name) or not _CONTEXT_TYPE_RE.fullmatch(kind):
        return None
    values = raw_value.split(",") if raw_value else []
    return name, values, kind


def _entry_from_dict(item: dict[str, Any]) -> tuple[str, list[str], str] | None:
    name = str(item.get("ContextKeyName", ""))
    raw_values = item.get("ContextKeyValues") or []
    values = [str(v) for v in raw_values] if isinstance(raw_values, list) else [str(raw_values)]
    kind = str(item.get("ContextKeyType", "string"))
    if not _CONTEXT_KEY_RE.fullmatch(name) or not _CONTEXT_TYPE_RE.fullmatch(kind):
        return None
    return name, values, kind


def _parse_entry_json(token: str) -> list[tuple[str, list[str], str]]:
    try:
        loaded = json.loads(token)
    except ValueError:
        return []
    if not isinstance(loaded, list):
        return []
    return [entry for item in loaded if isinstance(item, dict) for entry in [_entry_from_dict(item)] if entry]


def _parse_entry_token(token: str) -> list[tuple[str, list[str], str]]:
    if not token:
        return []
    if token.startswith("[") and token.endswith("]"):
        return _parse_entry_json(token)
    parsed = _parse_entry(token)
    return [parsed] if parsed else []


def _is_placeholder(entries: list[tuple[str, list[str], str]]) -> bool:
    return any(not values or any(v.strip().lower() in _PLACEHOLDER_VALUES for v in values)
               for _name, values, _kind in entries)


def _command_tokens_from_text(text: str) -> list[str]:
    try:
        tokens = shlex.split(text)
    except ValueError as exc:
        raise SimulateOutputError(f"--command is not a shell line ({exc})") from None
    if not tokens or tokens[0].rsplit("/", 1)[-1] != "aws" or _SIMULATE_NAME not in tokens:
        raise SimulateOutputError("--command is not an `aws iam simulate-principal-policy` line")
    return tokens


def _split_context_entries(tokens: list[str]) -> tuple[list[str], list[tuple[str, list[str], str]]]:
    """(tokens without --context-entries, parsed entries) keeping order of everything else."""
    base: list[str] = []
    entries: list[tuple[str, list[str], str]] = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token == "--context-entries":
            i += 1
            while i < len(tokens) and not tokens[i].startswith("--"):
                entries.extend(_parse_entry_token(tokens[i]))
                i += 1
            continue
        if token.startswith("--context-entries="):
            entries.extend(_parse_entry_token(token.split("=", 1)[1]))
        else:
            base.append(token)
        i += 1
    return base, entries


def _entries_from_json(raw: dict[str, Any]) -> list[tuple[str, list[str], str]]:
    for field in ("ContextEntries", "context_entries"):
        items = raw.get(field)
        if isinstance(items, list):
            out: list[tuple[str, list[str], str]] = []
            for item in items:
                if isinstance(item, str):
                    out.extend(_parse_entry_token(item))
                elif isinstance(item, dict):
                    entry = _entry_from_dict(item)
                    if entry:
                        out.append(entry)
            return out
    return []


def _unique_valid(keys: list[str]) -> tuple[list[str], int]:
    valid: list[str] = []
    bad = 0
    for key in dict.fromkeys(keys):
        if _CONTEXT_KEY_RE.fullmatch(key):
            valid.append(key)
        else:
            bad += 1
    return valid, bad


def _retry_line(missing: list[str]) -> str:
    """Fixed template only: validated key names with VALUE placeholders. Nothing from the user's command is echoed."""
    flags = " ".join(_entry_text(key) for key in missing)
    return ("retry: run the same simulate-principal-policy command again, keeping its context entries, and add: "
            f"--context-entries {safe_inline(flags, 2000)}")


def _row_lines(rows: list[tuple[str, str, list[str]]]) -> list[str]:
    lines: list[str] = []
    for action, state, keys in rows:
        if state == UNRESOLVED:
            lines.append(f"{safe_inline(action, 200)}: unresolved(missing keys: {', '.join(safe_inline(k, 200) for k in keys)})")
        else:
            lines.append(f"{safe_inline(action, 200)}: {state}")
    return lines


def _notes(placeholder: bool, missing: list[str], bad: int, truncated: bool) -> list[str]:
    lines: list[str] = []
    if placeholder:
        lines.append("warning: the answer is for placeholder context: the context values look like placeholders "
                     "(VALUE, test, example, placeholder or empty); re-run with values from the real request")
    if missing:
        lines.append(_retry_line(missing))
        lines.append(_RETRY_JUSTIFICATION)
    if bad:
        lines.append(f"warning: {bad} missing key(s) are not a plain condition key name and are left out of the retry command")
    if truncated:
        lines.append("output is truncated (IsTruncated): re-run with the Marker to read the rest; unresolved until then")
    return lines


def _exit_code(states: set[str], placeholder: bool, missing: list[str], truncated: bool) -> int:
    if placeholder:
        return 3  # a placeholder run never settles anything, even a deny
    if DENIED in states:
        return 1
    return 3 if (UNRESOLVED in states or truncated or missing) else 0


def render(rows: list[tuple[str, str, list[str]]], truncated: bool,
           *, run_entries: list[tuple[str, list[str], str]] | None = None) -> tuple[str, int]:
    lines = _row_lines(rows)
    states = {s for _a, s, _k in rows}
    placeholder = _is_placeholder(run_entries or [])
    missing, bad = _unique_valid([k for _a, _s, keys in rows for k in keys])
    lines.extend(_notes(placeholder, missing, bad, truncated))
    return "\n".join(lines) + "\n", _exit_code(states, placeholder, missing, truncated)


def _read_raw(path: Path) -> Any:
    if path.stat().st_size > MAX_BYTES:
        raise SimulateOutputError("file is larger than 16 MiB")
    try:
        return json.loads(path.read_text())
    except ValueError as exc:
        raise SimulateOutputError(f"not valid JSON ({exc})") from None
    except RecursionError:
        raise SimulateOutputError("JSON is nested too deeply") from None


def _read_command(path: Path) -> list[str]:
    if path.stat().st_size > MAX_COMMAND_BYTES:
        raise SimulateOutputError("--command file is larger than 1 MiB")
    return _command_tokens_from_text(path.read_text())


def cmd(args: argparse.Namespace) -> int:
    try:
        raw = _read_raw(Path(args.output))
        rows, truncated = classify(raw)
        command_path = getattr(args, "simulate_command", None)
        run_entries = _entries_from_json(raw) if isinstance(raw, dict) else []
        if command_path:  # read only to see whether the context values were placeholders; never echoed
            _base, from_command = _split_context_entries(_read_command(Path(command_path)))
            run_entries = run_entries or from_command
        text, code = render(rows, truncated, run_entries=run_entries)
    except (SimulateOutputError, OSError) as exc:
        print(f"error: {safe_inline(str(exc))}", file=sys.stderr)
        return 2
    print(text, end="")
    return code
