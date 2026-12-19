"""`settle-simulate`: read the JSON of `aws iam simulate-principal-policy` and say, per action, allowed, denied or unresolved.

implicitDeny that lists MissingContextValues is unresolved: the policy needs a request-context key that was not supplied,
so the simulator could not decide. Only a decision with every context value present is read as denied. Exit codes follow
`drift`: 0 every action allowed, 1 something is denied, 3 nothing denied but something is unresolved (never read as clean),
2 the file is not simulate-principal-policy output."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .safe_text import safe_inline

MAX_BYTES = 16 * 1024 * 1024
ALLOWED, DENIED, UNRESOLVED = "allowed", "denied", "unresolved"
_DECISIONS = ("allowed", "explicitDeny", "implicitDeny")


class SimulateOutputError(Exception):
    """The file is not usable simulate-principal-policy output."""


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser("settle-simulate", help="read `aws iam simulate-principal-policy` output: allowed / denied / unresolved per action")
    p.add_argument("output", metavar="AWS_OUTPUT.json", help="the JSON the simulate line printed (read-only; nothing is called)")
    p.set_defaults(command="settle-simulate")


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


def render(rows: list[tuple[str, str, list[str]]], truncated: bool) -> tuple[str, int]:
    lines: list[str] = []
    for action, state, keys in rows:
        if state == UNRESOLVED:
            lines.append(f"{safe_inline(action, 200)}: unresolved(missing keys: {', '.join(safe_inline(k, 200) for k in keys)})")
        else:
            lines.append(f"{safe_inline(action, 200)}: {state}")
    states = {s for _a, s, _k in rows}
    if truncated:
        lines.append("output is truncated (IsTruncated): re-run with the Marker to read the rest; unresolved until then")
        states.add(UNRESOLVED)
    code = 1 if DENIED in states else 3 if UNRESOLVED in states else 0
    return "\n".join(lines) + "\n", code


def cmd(args: argparse.Namespace) -> int:
    try:
        path = Path(args.output)
        if path.stat().st_size > MAX_BYTES:
            raise SimulateOutputError("file is larger than 16 MiB")
        try:
            raw = json.loads(path.read_text())
        except ValueError as exc:
            raise SimulateOutputError(f"not valid JSON ({exc})") from None
        except RecursionError:
            raise SimulateOutputError("JSON is nested too deeply") from None
        rows, truncated = classify(raw)
    except (SimulateOutputError, OSError) as exc:
        print(f"error: {safe_inline(str(exc))}", file=sys.stderr)
        return 2
    text, code = render(rows, truncated)
    print(text, end="")
    return code
