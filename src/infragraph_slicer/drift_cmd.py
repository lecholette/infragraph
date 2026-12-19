"""`drift` command: load source, get a live IAM snapshot (live read or --from file), compare, render, exit.

Exit codes: 0 no drift and no live-only control failure, 1 drift or a live control failure, 2 could not run, 3 no drift seen but a live policy was unreadable.
`unresolved` source values and `code-only` alone exit 0 but set `incomplete`, which both renderings state first."""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import drift, drift_live
from .drift import CODE_ONLY, DRIFT, KINDS, LIVE_ONLY, UNRESOLVED, DriftReport
from .live_model import SnapshotError, parse_snapshot
from .safe_text import safe_inline, safe_json_dumps
from .tf_extractor import sync_root

SCHEMA = 1
MAX_SNAPSHOT_BYTES = drift_live.MAX_OUTPUT_BYTES
LoadDb = Callable[[str], "tuple[sqlite3.Connection | None, str | None]"]


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    for name, help_text in (
        ("drift", "compare Terraform source with the deployed IAM state (read-only; docs/drift.md)"),
        ("verify", "alias of drift"),
    ):
        p = subparsers.add_parser(name, help=help_text)
        p.add_argument("source", metavar="ROOT_OR_DB", help="a Terraform/Terragrunt root directory or a sync database")
        p.add_argument("--account", type=drift_live.account_arg, default=None,
                       help="12-digit account id, typed by you (required for a live read; with --from it must match the snapshot)")
        p.add_argument("--from", dest="from_file", default=None, metavar="SNAPSHOT.json",
                       help="offline: compare against a saved snapshot, no aws calls")
        p.add_argument("--profile", default=None)
        p.add_argument("--region", default=None)
        p.add_argument("--emulator", action="store_true",
                       help="read a local AWS Emulator (account 000000000000) instead of AWS; needs --emulator-endpoint and --emulator-ca")
        p.add_argument("--emulator-endpoint", default=None, metavar="https://127.0.0.1:PORT",
                       help="loopback https endpoint of the emulator (only with --emulator)")
        p.add_argument("--emulator-ca", default=None, metavar="CA.pem", help="the emulator's CA certificate (only with --emulator)")
        p.add_argument("--out", default=".", help="directory for drift-<account>.json (mode 0600)")
        p.add_argument("--json", dest="as_json", action="store_true", help="stable JSON instead of markdown")
        p.set_defaults(command="drift")


def report_payload(report: DriftReport, origin: str) -> dict[str, Any]:
    summary: dict[str, Any] = {k: {s.replace("-", "_"): n for s, n in v.items()} for k, v in report.summary().items()}
    summary["unresolved_by_reason"] = report.unresolved_by_reason()
    return {
        "schema": SCHEMA,
        "account": report.account,
        "snapshot": {"origin": origin},
        "incomplete": report.incomplete,
        "summary": summary,
        "items": [{"kind": i.kind, "name": i.name, "facet": i.facet, "status": i.status, "detail": i.detail,
                   **({"class": i.live_class} if i.live_class else {})} for i in report.items],
        "live_only_classes": report.live_only_classes(),
        "needs_a_look": [{"kind": k, "name": n, "why": w} for k, n, w in report.needs_a_look],
        "controls": [{"rule": c.rule, "identity": c.identity, "live": c.live, "source": c.source, "relation": c.relation}
                     for c in report.controls],
        "rules": report.rules,
        "unplaced": [{"kind": k, "name": n} for k, n in report.unplaced],
        "unattributed": report.unattributed,
        "exit": report.exit_code,
    }


def render_json(report: DriftReport, origin: str) -> str:
    return safe_json_dumps(report_payload(report, origin), indent=2, sort_keys=True) + "\n"


def _unresolved_summary_lines(report: DriftReport) -> list[str]:
    """Counts of unresolved items by reason. Each item with its reason is already listed under 'Items that are not
    a match', so it is not repeated here."""
    by_reason = report.unresolved_by_reason()
    reason_text = ", ".join(f"{safe_inline(reason)} x{n}" for reason, n in by_reason.items()) if by_reason else "none"
    return ["", f"Unresolved by reason: {reason_text}."]


def render_markdown(report: DriftReport, origin: str) -> str:
    s = safe_inline
    lines = [f"# Drift: account {s(report.account)} ({origin} snapshot)", ""]
    verdict = {0: "no drift found", 3: "UNKNOWN: a live policy could not be read"}.get(report.exit_code, "DRIFT FOUND")
    lines.append(f"Result: {verdict}." + (" INCOMPLETE: some values are unresolved, code-only or unplaced; that is not a clean bill." if report.incomplete else ""))
    look = report.needs_a_look
    lines += ["", "## Needs a look", ""]
    lines += [f"- {s(k)} {s(n)}: {s(w)}" for k, n, w in look] if look else ["Nothing."]
    classes = report.live_only_classes()
    lines += ["", "## Summary", "", "| kind | match | drift | live-only | code-only | unresolved |", "|---|---|---|---|---|---|"]
    for kind, row in report.summary().items():
        lines.append(f"| {kind} | " + " | ".join(str(row[x]) for x in ("match", "drift", "live-only", "code-only", "unresolved")) + " |")
    lines += _unresolved_summary_lines(report)
    lines += ["", "Live-only identities by class: " + ", ".join(f"{c} {classes[c]}" for c in drift.LIVE_CLASSES) + "."]
    lines += ["", "## Controls (ACC001 self-escalation, ACC002 workload credentials)", ""]
    for rule in drift.CONTROL_RULES:
        r = report.rules.get(rule, {"live": "holds", "relation": "same"})
        lines.append(f"- {rule}: live {r['live']}, versus source {r['relation']}")
    bad = [c for c in report.controls if c.live != "holds" or c.relation != "same"]
    if bad:
        lines.append("")
        for c in bad:
            lines.append(f"  - {s(c.rule)} {s(c.identity)}: live {s(c.live)}, source {s(c.source)} ({s(c.relation)})")
    notable = [i for i in report.items if i.status != "match" and not i.managed_live_only]
    lines += ["", "## Items that are not a match", ""]
    if not notable:
        lines.append("None.")
    for i in notable:
        lines.append(f"- {s(i.status)} {s(i.kind)} {s(i.name)} [{s(i.facet)}] {s(i.detail)}".rstrip())
    managed = [i for i in report.items if i.managed_live_only]
    if managed:
        lines += ["", "## AWS-managed live-only (reserved or service-linked; AWS creates these, they do not drive the exit code)", ""]
        lines += [f"- {s(i.live_class)} {s(i.kind)} {s(i.name)}" for i in managed]
    if report.unplaced:
        lines += ["", "## Unplaced source identities (account or name unresolved)", ""]
        lines += [f"- {s(k)} {s(n)}" for k, n in report.unplaced]
    return "\n".join(lines) + "\n"


def _fail(msg: str) -> int:
    print(f"error: {safe_inline(msg)}", file=sys.stderr)
    return 2


def load_snapshot_file(path: str) -> drift_live.LoadedSnapshot:
    return drift_live.read_snapshot(path, MAX_SNAPSHOT_BYTES)


def _read_snapshot_file(path: str) -> Any:
    return load_snapshot_file(path).raw


def _open_source(source: str, load_db: LoadDb, tmp: Path) -> sqlite3.Connection | None:
    from . import store

    p = Path(source)
    if p.is_dir():
        db = tmp / "source.db"
        sync_root(p, db)
        return store.connect(db)
    if p.is_file():
        conn, _root = load_db(source)
        return conn
    print(f"error: not a directory or database: {safe_inline(source)}", file=sys.stderr)
    return None


def cmd(args: argparse.Namespace, load_db: LoadDb) -> int:
    try:
        if args.from_file:
            if args.emulator or args.emulator_endpoint or args.emulator_ca:
                return _fail("--emulator reads a live emulator; it cannot be combined with --from")
            origin = "file"
            raw = _read_snapshot_file(args.from_file)
            snapshot = parse_snapshot(raw, args.account)
        else:
            emulator = None
            if args.emulator:
                emulator = drift_live.emulator_config(args.emulator_endpoint, args.emulator_ca)
                if args.account not in (None, drift_live.EMULATOR_ACCOUNT):
                    return _fail(f"--emulator reads only account {drift_live.EMULATOR_ACCOUNT}")
                args.account = drift_live.EMULATOR_ACCOUNT
            elif args.emulator_endpoint or args.emulator_ca:
                return _fail("--emulator-endpoint and --emulator-ca need --emulator")
            if not args.account:
                return _fail("--account <12-digit id> is required for a live read")
            origin = "emulator" if emulator else "live"
            raw = drift_live.fetch_snapshot(args.account, args.profile, args.region, emulator=emulator)
            path = drift_live.write_snapshot(raw, args.out, args.account)
            print(f"snapshot written (mode 0600, contains policy text): {safe_inline(path)}", file=sys.stderr)
            snapshot = parse_snapshot(raw, args.account)
    except (drift_live.DriftRunError, SnapshotError, OSError, RecursionError) as exc:
        return _fail(str(exc))
    with tempfile.TemporaryDirectory() as tmpname:
        try:
            conn = _open_source(args.source, load_db, Path(tmpname))
        except Exception as exc:  # noqa: BLE001 - CLI boundary: a source that will not sync is exit 2
            return _fail(f"cannot load source: {exc}")
        if conn is None:
            return 2
        try:
            report = drift.run(conn, snapshot, snapshot.account)
        except sqlite3.DatabaseError:
            raise
        except Exception as exc:  # noqa: BLE001
            return _fail(f"drift comparison failed: {type(exc).__name__}: {exc}")
        finally:
            conn.close()
    print(render_json(report, origin) if args.as_json else render_markdown(report, origin), end="")
    return report.exit_code
