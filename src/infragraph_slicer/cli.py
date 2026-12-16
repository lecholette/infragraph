import argparse
import json
import sqlite3
import sys
from pathlib import Path

from infragraph_slicer import __version__
from infragraph_slicer import store
from infragraph_slicer.exposure import (
    SEVERITIES,
    evaluate,
    has_finding_at_or_above,
    render_exposure,
)
from infragraph_slicer.mapper import render_map
from infragraph_slicer.router import render_route_markdown, route
from infragraph_slicer.slicer import (
    AnchorError,
    BudgetOverflow,
    Coverage,
    build_slice,
    render_slice,
)
from infragraph_slicer.tf_extractor import sync_root

SUBCOMMANDS = ("sync", "map", "route", "slice", "impact", "exposure", "delta", "verify")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="infragraph-slicer",
        description="Static infrastructure graph for Terraform, AWS and aws CLI scripts",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"infragraph-slicer {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command")
    sync = subparsers.add_parser("sync")
    sync.add_argument("root")
    sync.add_argument("--db", required=True)
    map_parser = subparsers.add_parser("map")
    map_parser.add_argument("--db", required=True)
    map_parser.add_argument("--recommend-workflow", action="store_true")
    map_parser.add_argument(
        "--format", choices=("markdown", "json"), default="markdown"
    )
    map_parser.add_argument("--max-tokens", type=int, default=None)
    _add_slice_parser(subparsers)
    _add_route_parser(subparsers)
    _add_exposure_parser(subparsers)
    for name in SUBCOMMANDS:
        if name not in ("sync", "map", "slice", "route", "exposure"):
            subparsers.add_parser(name)
    return parser


def _add_exposure_parser(subparsers: argparse._SubParsersAction) -> None:
    exposure_parser = subparsers.add_parser("exposure")
    exposure_parser.add_argument("--db", required=True)
    exposure_parser.add_argument("--spec", default=None)
    exposure_parser.add_argument(
        "--min-severity", dest="min_severity", choices=SEVERITIES, default=None
    )
    exposure_parser.add_argument(
        "--format", choices=("markdown", "json", "sarif"), default="markdown"
    )
    exposure_parser.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=("high", "medium", "low", "none"),
        default="none",
    )


def _add_slice_parser(subparsers: argparse._SubParsersAction) -> None:
    slice_parser = subparsers.add_parser("slice")
    slice_parser.add_argument("--db", required=True)
    slice_parser.add_argument("anchors", nargs="+")
    slice_parser.add_argument("--depth", type=int, default=1)
    slice_parser.add_argument("--max-tokens", dest="max_tokens", type=int, default=8000)
    slice_parser.add_argument(
        "--format", choices=("xml", "markdown", "json"), default="xml"
    )
    slice_parser.add_argument(
        "--no-coverage", dest="no_coverage", action="store_true"
    )


def _add_route_parser(subparsers: argparse._SubParsersAction) -> None:
    route_parser = subparsers.add_parser("route")
    route_parser.add_argument("--db", required=True)
    route_parser.add_argument("--prompt", required=True)
    route_parser.add_argument(
        "--format", choices=("json", "markdown"), default="json"
    )


def _cmd_sync(args: argparse.Namespace) -> int:
    try:
        summary = sync_root(args.root, args.db)
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"sync failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(summary))
    return 0


def _cmd_map(args: argparse.Namespace) -> int:
    db_path = Path(args.db)
    if not db_path.exists():
        print(f"error: database not found: {args.db}", file=sys.stderr)
        return 2
    conn = store.connect(db_path)
    try:
        root = store.get_meta(conn, "root")
        if root is None:
            print("error: database has no snapshot metadata", file=sys.stderr)
            return 2
        try:
            changed = store.is_stale(conn, root)
            if changed:
                raise store.StaleSnapshotError(changed, root)
        except store.StaleSnapshotError as exc:
            print(f"StaleSnapshotError: {exc}", file=sys.stderr)
            print(
                f"hint: rerun infragraph-slicer sync {root} --db {args.db}",
                file=sys.stderr,
            )
            return 2
        print(render_map(conn, args.format, args.max_tokens), end="")
        return 0
    finally:
        conn.close()


def _load_snapshot(
    args: argparse.Namespace,
) -> tuple[sqlite3.Connection | None, str | None]:
    db_path = Path(args.db)
    if not db_path.exists():
        print(f"error: database not found: {args.db}", file=sys.stderr)
        return None, None
    conn = store.connect(db_path)
    root = store.get_meta(conn, "root")
    if root is None:
        print("error: database has no snapshot metadata", file=sys.stderr)
        conn.close()
        return None, None
    changed = store.is_stale(conn, root)
    if changed:
        print(
            f"StaleSnapshotError: {store.StaleSnapshotError(changed, root)}",
            file=sys.stderr,
        )
        print(
            f"hint: rerun infragraph-slicer sync {root} --db {args.db}",
            file=sys.stderr,
        )
        conn.close()
        return None, None
    return conn, root


def _print_anchor_error(exc: AnchorError) -> None:
    print(f"error: {exc}", file=sys.stderr)
    for suggestion in exc.suggestions:
        print(f"hint: did you mean: {suggestion}", file=sys.stderr)


def _print_budget_overflow(args: argparse.Namespace, exc: BudgetOverflow) -> None:
    print(f"error: {exc}", file=sys.stderr)
    anchors = " ".join(args.anchors)
    print(
        f"rerun: infragraph-slicer slice --db {args.db} {anchors} "
        f"--depth {args.depth} --format {args.format} --max-tokens {exc.needed}",
        file=sys.stderr,
    )


def _cmd_slice(args: argparse.Namespace) -> int:
    conn, root = _load_snapshot(args)
    if conn is None or root is None:
        return 2
    try:
        result = build_slice(
            conn,
            root,
            list(args.anchors),
            depth=args.depth,
            max_tokens=args.max_tokens,
        )
        if args.no_coverage:
            result.coverage = Coverage()
        print(render_slice(result, args.format), end="")
        return 0
    except AnchorError as exc:
        _print_anchor_error(exc)
        return 2
    except BudgetOverflow as exc:
        _print_budget_overflow(args, exc)
        return 2
    finally:
        conn.close()


def _cmd_route(args: argparse.Namespace) -> int:
    conn, _root = _load_snapshot(args)
    if conn is None:
        return 2
    try:
        payload = route(conn, args.prompt)
        if args.format == "json":
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(render_route_markdown(payload), end="")
        return 0
    finally:
        conn.close()


def _cmd_exposure(args: argparse.Namespace) -> int:
    conn, _root = _load_snapshot(args)
    if conn is None:
        return 2
    try:
        try:
            result = evaluate(conn, args.spec, args.min_severity)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(render_exposure(result, args.format), end="")
        return 1 if has_finding_at_or_above(result, args.fail_on) else 0
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "sync":
        return _cmd_sync(args)
    if args.command == "map":
        return _cmd_map(args)
    if args.command == "slice":
        return _cmd_slice(args)
    if args.command == "route":
        return _cmd_route(args)
    if args.command == "exposure":
        return _cmd_exposure(args)
    print("not implemented yet", file=sys.stderr)
    return 2
