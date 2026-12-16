import argparse
import sys

from infragraph_slicer import __version__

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
    for name in SUBCOMMANDS:
        subparsers.add_parser(name)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    print("not implemented yet", file=sys.stderr)
    return 2
