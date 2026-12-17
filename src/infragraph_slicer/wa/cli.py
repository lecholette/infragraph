"""`infragraph-slicer wa ...` subcommands (registered from cli.py)."""

from __future__ import annotations

import argparse
import sys
from typing import Any

from .. import progress
from ..safe_text import safe_inline
from . import audit as audit_mod
from .context import (
    ASSESSABILITY,
    Selector,
    build_context,
    compute_drift,
    load_overlay,
    render,
    render_drift,
)
from .lens import LensResult, WAError, load_lens


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--lens", default=None, metavar="PATH|URL",
                   help="pin a lens file or https URL instead of the AWS sample lens")
    p.add_argument("--offline", action="store_true", help="use cache only, never fetch")
    p.add_argument("--refresh", action="store_true", help="ignore TTL and revalidate")


def add_wa_parser(subparsers: argparse._SubParsersAction) -> None:
    wa = subparsers.add_parser("wa", help="Well-Architected reference context")
    sub = wa.add_subparsers(dest="wa_command")
    c = sub.add_parser("context", help="emit AWS WA text merged with our overlay")
    c.add_argument("--pillar", action="append", default=[], help="SEC, REL, OPS, PERF, COST, SUS")
    c.add_argument("--question", action="append", default=[], help="e.g. SEC08")
    c.add_argument("--bp", action="append", default=[], help="e.g. SEC08-BP02 (repeatable)")
    c.add_argument("--resource-type", action="append", default=[], dest="resource_type")
    c.add_argument("--assessability", choices=ASSESSABILITY)
    c.add_argument("--with-checks", action="store_true", default=True, dest="with_checks")
    c.add_argument("--no-checks", action="store_false", dest="with_checks",
                   help="omit checks and evidence hints")
    c.add_argument("--no-docs", action="store_true", help="skip per-BP risk page fetches")
    c.add_argument("--format", choices=("markdown", "json"), default="markdown")
    _common(c)
    a = sub.add_parser("audit", help="run the overlay checks against a synced graph and report verdicts")
    a.add_argument("--db", required=True)
    a.add_argument("--pillar", action="append", default=[], help="SEC, REL, OPS, PERF, COST, SUS")
    a.add_argument("--question", action="append", default=[], help="e.g. SEC08")
    a.add_argument("--bp", action="append", default=[], help="e.g. SEC08-BP02 (repeatable)")
    a.add_argument("--assessability", choices=("static", "partial", "all"), default="all",
                   help="all also lists process BPs with their team questions")
    a.add_argument("--account-id", action="append", default=[], dest="account_id", metavar="ID",
                   help="account you own (repeatable); exposure checks treat it as internal")
    a.add_argument("--format", choices=("markdown", "json"), default="markdown")
    a.add_argument("--no-docs", action="store_true", help="skip per-BP risk page fetches")
    a.add_argument("--quiet", action="store_true", help="no progress output on stderr")
    _common(a)
    d = sub.add_parser("drift", help="compare overlay ids with the current lens")
    _common(d)


def run_wa(args: argparse.Namespace) -> int:
    cmd = getattr(args, "wa_command", None)
    if cmd is None:
        print("usage: infragraph-slicer wa {context,audit,drift}", file=sys.stderr)
        return 2
    try:
        res = load_lens(args.lens, offline=args.offline, refresh=args.refresh)
        overlay = load_overlay()
        if cmd == "audit":
            return _run_audit(args, res, overlay)
        if cmd == "drift":
            report = compute_drift(res.lens, overlay)
            sys.stdout.write(render_drift(report))
            return 1 if any(report.values()) else 0
        sel = Selector(args.pillar, args.question, args.bp, args.resource_type,
                       args.assessability)
        if sel.empty():
            print("error: give at least one selector (--pillar, --question, --bp, "
                  "--resource-type, --assessability)", file=sys.stderr)
            return 2
        ctx = build_context(res, sel, overlay=overlay, docs=not args.no_docs,
                            checks=args.with_checks, offline=args.offline,
                            refresh=args.refresh)
        sys.stdout.write(render(ctx, args.format))
        return 0
    except WAError as exc:
        print(f"error: {safe_inline(exc)}", file=sys.stderr)
        return 2


def _run_audit(args: argparse.Namespace, res: LensResult, overlay: dict[str, dict[str, Any]]) -> int:
    from .. import cli as cli_mod  # lazy: cli imports this module

    conn, root = cli_mod._load_db(args.db)  # the one freshness check for the whole run
    if conn is None:
        return 2
    try:
        sel = Selector(args.pillar, args.question, args.bp)
        with progress.session(quiet=args.quiet):
            report = audit_mod.build_audit(
                res, sel, conn=conn, root=root, assessability=args.assessability, accounts=args.account_id,
                overlay=overlay, docs=not args.no_docs, offline=args.offline, refresh=args.refresh)
        sys.stdout.write(audit_mod.render(report, args.format))
        return 0
    finally:
        conn.close()
