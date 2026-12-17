"""`infragraph-slicer wa ...` subcommands (registered from cli.py)."""

from __future__ import annotations

import argparse
import sys

from ..safe_text import safe_inline
from .context import (
    ASSESSABILITY,
    Selector,
    build_context,
    compute_drift,
    load_overlay,
    render,
    render_drift,
)
from .lens import WAError, load_lens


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
    d = sub.add_parser("drift", help="compare overlay ids with the current lens")
    _common(d)


def run_wa(args: argparse.Namespace) -> int:
    cmd = getattr(args, "wa_command", None)
    if cmd is None:
        print("usage: infragraph-slicer wa {context,drift}", file=sys.stderr)
        return 2
    try:
        res = load_lens(args.lens, offline=args.offline, refresh=args.refresh)
        overlay = load_overlay()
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
