import argparse
import json
import sys
from pathlib import Path

from infragraph_slicer import __version__
from infragraph_slicer import store
from infragraph_slicer.mapper import render_map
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
    for name in SUBCOMMANDS:
        if name not in ("sync", "map"):
            subparsers.add_parser(name)
    return parser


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
    print("not implemented yet", file=sys.stderr)
    return 2
