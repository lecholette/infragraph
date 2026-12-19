"""Incident/regression replay: run every case under a directory and compare to its expect.json.

Format is documented in docs/replay.md. Everything runs in-process on fixture trees; nothing touches the
network and the sync databases live in a temp directory outside the repo.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from infragraph_slicer import store, terragrunt
from infragraph_slicer.exposure import evaluate, load_default_spec
from infragraph_slicer.safe_text import safe_inline
from infragraph_slicer.tf_extractor import sync_root

TOP_KEYS = {"pending", "findings", "widening", "exit_code", "account", "drift", "controls", "attributes"}
ATTRIBUTE_KEYS = {"address", "attr", "resolved"}
DRIFT_ITEM_KEYS = {"kind", "name", "facet", "status"}
DRIFT_STATUSES = {"match", "drift", "live-only", "code-only", "unresolved"}
CONTROL_KEYS = {"rule", "identity", "live", "relation"}
FINDING_KEYS = {"rule", "anchor", "confidence", "present", "target_account"}
CONFIDENCES = {"confirmed", "possible"}


class ExpectError(ValueError):
    """expect.json is malformed (unknown key or rule, wrong type)."""


@dataclass
class Expectation:
    findings: list[dict[str, Any]] = field(default_factory=list)
    widening: bool | None = None
    exit_code: int | None = None
    pending: str | None = None
    account: str | None = None
    drift_items: list[dict[str, Any]] | None = None
    drift_exit: int | None = None
    controls: list[dict[str, Any]] | None = None
    attributes: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class CaseResult:
    case: str
    status: str  # PASS | FAIL | PENDING
    detail: list[str] = field(default_factory=list)

    @property
    def failed(self) -> bool:
        return self.status == "FAIL"


def load_expectation(path: Path) -> Expectation:
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ExpectError(f"{path.name}: unreadable ({exc})") from exc
    if not isinstance(raw, dict):
        raise ExpectError("expect.json: top level must be an object")
    unknown = set(raw) - TOP_KEYS
    if unknown:
        raise ExpectError(f"expect.json: unknown key(s) {sorted(unknown)}")
    rules = set(load_default_spec())
    findings: list[dict[str, Any]] = []
    for index, entry in enumerate(raw.get("findings", [])):
        if not isinstance(entry, dict):
            raise ExpectError(f"findings[{index}]: must be an object")
        bad = set(entry) - FINDING_KEYS
        if bad:
            raise ExpectError(f"findings[{index}]: unknown key(s) {sorted(bad)}")
        if entry.get("rule") not in rules:
            raise ExpectError(f"findings[{index}]: unknown rule {entry.get('rule')!r}")
        if not isinstance(entry.get("anchor"), str) or not entry["anchor"]:
            raise ExpectError(f"findings[{index}]: anchor must be a non-empty string")
        if entry.get("target_account") is not None and not isinstance(entry["target_account"], str):
            raise ExpectError(f"findings[{index}]: target_account must be a string")
        if entry.get("confidence") not in (None, *CONFIDENCES):
            raise ExpectError(f"findings[{index}]: confidence must be one of {sorted(CONFIDENCES)}")
        if not isinstance(entry.get("present"), bool):
            raise ExpectError(f"findings[{index}]: present must be true or false")
        findings.append(entry)
    widening, exit_code, pending = raw.get("widening"), raw.get("exit_code"), raw.get("pending")
    if widening is not None and not isinstance(widening, bool):
        raise ExpectError("widening must be a boolean")
    if exit_code is not None and (isinstance(exit_code, bool) or not isinstance(exit_code, int)):
        raise ExpectError("exit_code must be an integer")
    if pending is not None and (not isinstance(pending, str) or not pending):
        raise ExpectError("pending must be a non-empty string")
    account = raw.get("account")
    if account is not None and not (isinstance(account, str) and account.isdigit() and len(account) == 12):
        raise ExpectError("account must be a 12-digit string")
    items, drift_exit, controls = _load_drift(raw)
    return Expectation(findings, widening, exit_code, pending, account, items, drift_exit, controls, _load_attributes(raw))


def _load_attributes(raw: dict[str, Any]) -> list[dict[str, Any]]:
    entries = raw.get("attributes", [])
    if not isinstance(entries, list):
        raise ExpectError("attributes must be a list")
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or set(entry) != ATTRIBUTE_KEYS:
            raise ExpectError(f"attributes[{index}]: needs exactly {sorted(ATTRIBUTE_KEYS)}")
        if not (isinstance(entry["address"], str) and entry["address"] and isinstance(entry["attr"], str) and entry["attr"]):
            raise ExpectError(f"attributes[{index}]: address and attr must be non-empty strings")
        if not isinstance(entry["resolved"], bool):
            raise ExpectError(f"attributes[{index}]: resolved must be true or false")
    return entries


def _load_drift(raw: dict[str, Any]) -> tuple[list[dict[str, Any]] | None, int | None, list[dict[str, Any]] | None]:
    items: list[dict[str, Any]] | None = None
    drift_exit: int | None = None
    block = raw.get("drift")
    if block is not None:
        if not isinstance(block, dict) or set(block) - {"items", "exit_code"}:
            raise ExpectError("drift: must be an object with only items and exit_code")
        items = []
        for index, entry in enumerate(block.get("items", [])):
            if not isinstance(entry, dict) or set(entry) != DRIFT_ITEM_KEYS:
                raise ExpectError(f"drift.items[{index}]: needs exactly {sorted(DRIFT_ITEM_KEYS)}")
            if entry["status"] not in DRIFT_STATUSES or not all(isinstance(entry[k], str) for k in DRIFT_ITEM_KEYS):
                raise ExpectError(f"drift.items[{index}]: status must be one of {sorted(DRIFT_STATUSES)}, other fields strings")
            items.append(entry)
        drift_exit = block.get("exit_code")
        if drift_exit is not None and (isinstance(drift_exit, bool) or drift_exit not in (0, 1, 2)):
            raise ExpectError("drift.exit_code must be 0, 1 or 2")
    controls = raw.get("controls")
    if controls is not None:
        if not isinstance(controls, list):
            raise ExpectError("controls must be a list")
        for index, entry in enumerate(controls):
            if not isinstance(entry, dict) or not {"rule", "identity"} <= set(entry) or set(entry) - CONTROL_KEYS:
                raise ExpectError(f"controls[{index}]: needs rule and identity; other keys from {sorted(CONTROL_KEYS)}")
            if entry["rule"] not in ("ACC001", "ACC002"):
                raise ExpectError(f"controls[{index}]: rule must be ACC001 or ACC002")
            if entry.get("live") not in (None, "holds", "fails", "unresolved") or entry.get("relation") not in (None, "same", "differs", "unresolved"):
                raise ExpectError(f"controls[{index}]: bad live or relation value")
    return items, drift_exit, controls


def _tree_root(case: Path) -> Path:
    return case / "tf" if (case / "tf").is_dir() else case


def _check_findings(conn: Any, expect: Expectation) -> list[str]:
    result = evaluate(conn)
    mismatches: list[str] = []
    for entry in expect.findings:
        anchor = terragrunt.translate_alias(conn, entry["anchor"]) or entry["anchor"]
        hits = [f for f in result.findings if f.rule_id == entry["rule"] and f.anchor == anchor
                and entry.get("confidence") in (None, f.confidence)
                and entry.get("target_account") in (None, (f.access or {}).get("target_account"))]
        label = f"{entry['rule']} at {safe_inline(entry['anchor'])}" + (
            f" ({entry['confidence']})" if entry.get("confidence") else "") + (
            f" target {safe_inline(entry['target_account'])}" if entry.get("target_account") else "")
        if entry["present"] and not hits:
            mismatches.append(f"expected {label}, not found")
        if not entry["present"] and hits:
            mismatches.append(f"expected no {label}, found {len(hits)}")
    return mismatches


def _check_attributes(conn: Any, expect: Expectation) -> list[str]:
    """`show` and `coverage` must both call each listed attribute resolved or unresolved, as expected."""
    if not expect.attributes:
        return []
    from infragraph_slicer import coverage, query  # lazy: only cases that list attributes pay for these views

    unresolved = {(p["address"], p["attr"]) for p in coverage.build_coverage(conn)["unresolved_policies"]}
    mismatches: list[str] = []
    for entry in expect.attributes:
        label = f"{safe_inline(entry['address'])} {safe_inline(entry['attr'])}"
        want = "resolved" if entry["resolved"] else "unresolved"
        shown = next((a for a in query.show(conn, entry["address"])["attributes"] if a["path"] == entry["attr"]), None)
        if shown is None:
            mismatches.append(f"show {label}: no such attribute")
        elif ("unresolved" not in shown) != entry["resolved"]:
            mismatches.append(f"show {label}: expected {want}" + (f", got unresolved ({safe_inline(shown['unresolved'])})" if "unresolved" in shown else ", got resolved"))
        if ((entry["address"], entry["attr"]) not in unresolved) != entry["resolved"]:
            mismatches.append(f"coverage {label}: expected {want}")
    return mismatches


def _run_delta(case: Path, expect: Expectation, tmp: Path) -> list[str]:
    from infragraph_slicer.cli import main as cli_main  # lazy: cli imports this module

    mismatches: list[str] = []
    dbs: dict[str, Path] = {}
    exit_code = 0
    try:
        for side in ("base", "head"):
            dbs[side] = tmp / f"{side}.db"
            sync_root(case / side, dbs[side])
    except Exception:  # noqa: BLE001 - a sync that fails is exit 2, as the CLI reports it
        exit_code = 2
    widening: bool | None = None
    if exit_code == 0:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            exit_code = cli_main(["delta", "--base-db", str(dbs["base"]), "--head-db", str(dbs["head"]),
                                  "--fail-on", "widening", "--format", "json"])
        try:
            widening = bool(json.loads(out.getvalue())["widening"])
        except (ValueError, KeyError):
            widening = None
        if expect.findings:
            conn = store.connect(dbs["head"])
            try:
                mismatches += _check_findings(conn, expect)
            finally:
                conn.close()
    if expect.exit_code is not None and exit_code != expect.exit_code:
        mismatches.append(f"expected exit_code {expect.exit_code}, got {exit_code}")
    if expect.widening is not None and widening != expect.widening:
        mismatches.append(f"expected widening {expect.widening}, got {widening}")
    return mismatches


def _run_drift(case: Path, expect: Expectation, tmp: Path) -> list[str]:
    """Offline drift case: sync the tree, compare against live.json (never an aws call)."""
    from infragraph_slicer import drift as drift_mod
    from infragraph_slicer.live_model import SnapshotError, parse_snapshot

    try:
        snapshot = parse_snapshot(json.loads((case / "live.json").read_text()), expect.account)
    except (OSError, ValueError, SnapshotError) as exc:
        return [f"live.json unusable: {safe_inline(exc)}"]
    db = tmp / "g.db"
    sync_root(_tree_root(case), db)
    conn = store.connect(db)
    try:
        report = drift_mod.run(conn, snapshot, snapshot.account)
        mismatches = _check_findings(conn, expect) if expect.findings else []
    finally:
        conn.close()
    got = {(i.kind, i.name, i.facet): i.status for i in report.items}
    for entry in expect.drift_items or []:
        key = (entry["kind"], entry["name"], entry["facet"])
        if got.get(key) != entry["status"]:
            mismatches.append(f"expected {entry['status']} for {safe_inline('/'.join(key))}, got {got.get(key)}")
    for entry in expect.controls or []:
        rows = [c for c in report.controls if c.rule == entry["rule"] and c.identity == entry["identity"]]
        if not rows:
            mismatches.append(f"expected control {entry['rule']} {safe_inline(entry['identity'])}, no such row")
            continue
        for k in ("live", "relation"):
            if k in entry and getattr(rows[0], k) != entry[k]:
                mismatches.append(f"control {entry['rule']} {safe_inline(entry['identity'])} {k}: expected {entry[k]}, got {getattr(rows[0], k)}")
    if expect.drift_exit is not None and report.exit_code != expect.drift_exit:
        mismatches.append(f"expected drift exit_code {expect.drift_exit}, got {report.exit_code}")
    return mismatches


def _escapes(case: Path, root: Path | None) -> list[str]:
    """Case paths (the case dir itself, expect.json, tf/, base/, head/) that resolve outside where they belong,
    so a symlink cannot make replay sync and report on a tree outside the case."""
    bad: list[str] = []
    if root is not None and not case.resolve().is_relative_to(root.resolve()):
        bad.append(case.name)
    home = case.resolve()
    for name in ("expect.json", "live.json", "tf", "base", "head"):
        part = case / name
        if part.is_symlink() or part.exists():
            if not part.resolve().is_relative_to(home):
                bad.append(name)
    return bad


def run_case(case: Path, root: Path | None = None) -> CaseResult:
    out = _escapes(case, root)
    if out:
        return CaseResult(case.name, "FAIL", [f"path leaves the case directory (symlink?): {safe_inline(', '.join(out))}"])
    try:
        expect = load_expectation(case / "expect.json")
    except ExpectError as exc:
        return CaseResult(case.name, "FAIL", [f"invalid expect.json: {safe_inline(exc)}"])
    with tempfile.TemporaryDirectory() as tmpname:
        tmp = Path(tmpname)
        try:
            if expect.attributes and ((case / "live.json").is_file() or (case / "base").is_dir()):
                mismatches = ["expect.json attributes apply to tree cases only (no live.json, no base/head)"]
            elif (case / "live.json").is_file():
                mismatches = _run_drift(case, expect, tmp)
            elif expect.drift_items is not None or expect.controls is not None:
                mismatches = ["expect.json has drift/controls but the case has no live.json"]
            elif (case / "base").is_dir() and (case / "head").is_dir():
                mismatches = _run_delta(case, expect, tmp)
            else:
                db = tmp / "g.db"
                sync_root(_tree_root(case), db)
                conn = store.connect(db)
                try:
                    mismatches = _check_findings(conn, expect) + _check_attributes(conn, expect)
                finally:
                    conn.close()
        except Exception as exc:  # noqa: BLE001 - one broken case must not stop the run
            mismatches = [f"case raised {type(exc).__name__}: {safe_inline(exc)}"]
    if expect.pending is not None:
        if mismatches:
            return CaseResult(case.name, "PENDING", [f"step {safe_inline(expect.pending)}", *mismatches])
        return CaseResult(case.name, "FAIL",
                          [f"pending step {safe_inline(expect.pending)} now passes: remove the pending key"])
    return CaseResult(case.name, "FAIL" if mismatches else "PASS", mismatches)


def case_dirs(root: Path) -> list[Path]:
    return sorted(p for p in root.iterdir() if p.is_dir() and (p / "expect.json").is_file())


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("replay", help="run every incident/regression case under DIR (docs/replay.md)")
    parser.add_argument("dir")


def cmd(args: argparse.Namespace) -> int:
    root = Path(args.dir)
    if not root.is_dir():
        print(f"error: not a directory: {safe_inline(args.dir)}", file=sys.stderr)
        return 2
    cases = case_dirs(root)
    if not cases:
        print(f"error: no cases (directories with expect.json) under {safe_inline(args.dir)}", file=sys.stderr)
        return 2
    failed = 0
    for case in cases:
        result = run_case(case, root)
        failed += result.failed
        tail = f": {'; '.join(result.detail)}" if result.detail else ""
        print(f"{result.status} {safe_inline(result.case)}{tail}")
    return 1 if failed else 0
