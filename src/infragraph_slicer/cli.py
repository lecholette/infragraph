import argparse
import json
import shlex
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from infragraph_slicer import __version__
from infragraph_slicer import drift_cmd, modules_prep, progress, replay, settle_simulate, store
from infragraph_slicer.delta import DeltaIncomplete, DeltaReport, compute_delta, render_delta
from infragraph_slicer.exposure import (
    apply_filters,
    SEVERITIES,
    evaluate,
    has_finding_at_or_above,
    render_exposure,
)
from infragraph_slicer.live_model import SnapshotError
from infragraph_slicer import coverage as coverage_mod
from infragraph_slicer.impact import impact, render_impact
from infragraph_slicer.mapper import render_map
from infragraph_slicer import query as query_mod
from infragraph_slicer import terragrunt
from infragraph_slicer.router import (
    render_route_json,
    render_route_markdown,
    route,
)
from infragraph_slicer.safe_text import safe_inline, safe_json_dumps, set_pretty
from infragraph_slicer.slicer import (
    AnchorError,
    BudgetOverflow,
    Coverage,
    build_slice,
    render_slice,
    token_cost as slicer_token_cost,
)
from infragraph_slicer.tf_extractor import sync_root
from infragraph_slicer.wa.cli import add_wa_parser, run_wa

IMPLEMENTED = (
    "sync", "map", "slice", "route", "exposure", "impact", "delta", "query", "show", "prepare-modules", "coverage", "replay", "drift", "verify", "settle-simulate",
)

SUBCOMMANDS = ("sync", "map", "route", "slice", "impact", "exposure", "delta", "drift", "verify", "replay")


def _add_quiet_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="no progress output on stderr (progress is never written to stdout)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="infragraph-slicer",
        description="Static infrastructure graph for Terraform, AWS and aws CLI scripts",
    )
    parser.add_argument("--pretty", action="store_true", help="indent JSON output (default: minified)")
    parser.add_argument(
        "--version",
        action="version",
        version=f"infragraph-slicer {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command")
    sync = subparsers.add_parser("sync")
    sync.add_argument("root")
    sync.add_argument("--db", required=True)
    _add_quiet_argument(sync)
    sync.add_argument("--plan", default=None)
    sync.add_argument("--state", default=None)
    sync.add_argument(
        "--module-source",
        dest="module_source",
        action="append",
        default=[],
        metavar="PREFIX[@REF]=LOCAL_DIR",
        help=(
            "map remote module sources starting with PREFIX to a local checkout (repeatable), "
            "e.g. github.com/org/modules=/path/to/checkout. PREFIX@REF=DIR asserts the directory holds exactly REF "
            "(stacks pinned to REF follow it normally); PREFIX=DIR is a substitute for any ref, and every value and "
            "finding from such a stack is reported as possible. The directory is read; nothing is fetched."
        ),
    )
    sync.add_argument(
        "--tg-env",
        dest="tg_env",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="value for Terragrunt get_env(NAME) (repeatable); otherwise get_env is UNRESOLVED",
    )
    map_parser = subparsers.add_parser("map")
    map_parser.add_argument("--db", required=True)
    map_parser.add_argument("--recommend-workflow", action="store_true")
    map_parser.add_argument(
        "--format", choices=("markdown", "json"), default="markdown"
    )
    map_parser.add_argument("--max-tokens", type=int, default=None)
    map_parser.add_argument(
        "--stacks", action="store_true",
        help="one row per Terragrunt stack: account, region, state backend bucket/region, resources, unresolved %%",
    )
    map_parser.add_argument("--stack", default=None, metavar="GLOB", help="with --stacks: only stacks whose path matches GLOB")
    _add_coverage_parser(subparsers)
    _add_slice_parser(subparsers)
    _add_route_parser(subparsers)
    _add_exposure_parser(subparsers)
    _add_impact_parser(subparsers)
    _add_delta_parser(subparsers)
    _add_query_parser(subparsers)
    _add_batch_parser(subparsers)
    modules_prep.add_parser(subparsers)
    replay.add_parser(subparsers)
    drift_cmd.add_parser(subparsers)
    settle_simulate.add_parser(subparsers)
    add_wa_parser(subparsers)
    for name in SUBCOMMANDS:
        if name not in IMPLEMENTED:
            subparsers.add_parser(name)
    return parser


QUERY_EPILOG = """\
Filters AND together. Globs: * and ? only (brackets are literal).
  --kind K        resource|data|module|variable|local|output|provider|cli_call
  --type GLOB     e.g. aws_lb_listener, aws_lb*
  --module M      module path prefix or glob, e.g. module.network_000 or 'module.net*'
                  Terragrunt stacks: stack.<dir relative to the synced root>, e.g.
                  stack.prod/us-east-1/vpc (same for show, --name, --refs-to/--refs-from)
  --stack GLOB    only nodes inside Terragrunt stacks whose relative path matches GLOB;
                  rows and show carry "stack" and "stack_address" (address inside the stack)
  --name GLOB     full address; matches base id and per-instance addresses
  --where A=V     repeatable; A may be dotted (metadata_options.http_tokens).
                  Operators: = != ~ (glob) and 'A?' (is set). Compares the
                  RESOLVED value (variables, locals, module inputs, instances).
                  Unresolved values match as 'possible', never dropped. With
                  several blocks of the same name, any block may satisfy it.
  --refs-to ID    nodes that reference ID (edges src -> ID); --depth N transitive
  --refs-from ID  nodes ID references; --depth N transitive
Instances of count/for_each resources and modules are separate results
(aws_x.y["k"], aws_x.y[0], module.m["k"].aws_x.y); a base address matches all.
Examples:
  query --db g.db --kind data
  query --db g.db --type aws_lb_listener --where ssl_policy=ELBSecurityPolicy-2016-08
  query --db g.db --type aws_instance --where 'metadata_options.http_tokens!=required' --count
  query --db g.db --type aws_lambda_function --refs-to aws_iam_role.r --count
"""

SHOW_EPILOG = """\
Prints kind/type, file:line, module call chain, instance addresses, resolved
attributes (UNRESOLVED ones carry the reason, the references involved, file:line and the
stored expression text, cut at 250 characters unless --full-raw), and direct
references in and out with the attribute that carries each. ADDRESS may be a
base id or an instance address such as aws_x.y["k"]."""


def _add_query_parser(subparsers: argparse._SubParsersAction) -> None:
    q = subparsers.add_parser(
        "query",
        help="list nodes by kind/type/module/name/attribute/references",
        description="List nodes matching AND-ed filters; answers most inventory questions in one call.",
        epilog=QUERY_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    q.add_argument("--db", required=True)
    q.add_argument("--kind", default=None, choices=query_mod.KINDS)
    q.add_argument("--type", default=None)
    q.add_argument("--module", default=None)
    q.add_argument("--name", default=None)
    q.add_argument("--stack", default=None, metavar="GLOB", help="only nodes inside Terragrunt stacks whose relative path matches GLOB")
    q.add_argument("--where", action="append", default=[], metavar="ATTR=VALUE")
    q.add_argument("--refs-to", dest="refs_to", default=None, metavar="ID")
    q.add_argument("--refs-from", dest="refs_from", default=None, metavar="ID")
    q.add_argument("--depth", type=int, default=1)
    _add_quiet_argument(q)  # accepted like on sync/exposure; query prints no progress
    q.add_argument("--count", action="store_true")
    q.add_argument("--format", choices=("markdown", "ids", "json"), default="markdown")
    s = subparsers.add_parser(
        "show",
        help="show one node: attributes, refs, instances, module chain",
        description="Inspect a single node.",
        epilog=SHOW_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    s.add_argument("--db", required=True)
    s.add_argument("address")
    s.add_argument("--format", choices=("markdown", "json"), default="markdown")
    s.add_argument("--full-raw", action="store_true", help="print unresolved expressions in full (default: cut at 250 characters)")


def _query_error(exc: query_mod.QueryError) -> int:
    print(f"error: {safe_inline(exc)}", file=sys.stderr)
    for hint in exc.suggestions:
        print(f"hint: {safe_inline(hint)}", file=sys.stderr)
    return 2


def _cmd_query(args: argparse.Namespace) -> int:
    conn, _root = _load_snapshot(args)
    if conn is None:
        return 2
    alias = terragrunt.translate_alias
    spec = query_mod.QuerySpec(
        args.kind, args.type, alias(conn, args.module, glob=True), alias(conn, args.name, glob=True),
        tuple(args.where), alias(conn, args.refs_to), alias(conn, args.refs_from), args.depth, args.stack,
    )
    try:
        rows = query_mod.query(conn, spec)
        print(query_mod.render_query(rows, spec, args.format, args.count), end="")
        if args.format == "ids" and not args.count:
            for note in query_mod.truncation_notes(rows):
                print(f"TRUNCATED: {safe_inline(note)}", file=sys.stderr)
        return 0
    except query_mod.QueryError as exc:
        return _query_error(exc)
    finally:
        conn.close()


def _cmd_show(args: argparse.Namespace) -> int:
    conn, _root = _load_snapshot(args)
    if conn is None:
        return 2
    try:
        address = terragrunt.translate_alias(conn, args.address) or args.address
        print(query_mod.render_show(query_mod.show(conn, address, args.full_raw), args.format), end="")
        return 0
    except query_mod.QueryError as exc:
        return _query_error(exc)
    finally:
        conn.close()


COVERAGE_EPILOG = """\
What the graph could not resolve, by stack and by root cause, and the single action that fixes the most.
Every diagnostic is counted in exactly one cause. Reads the snapshot only: no files, no network, no AWS calls.
Account and region are the static answer from provider blocks (allowed_account_ids, assume_role); sync never
verifies them against a live account."""


def _add_coverage_parser(subparsers: argparse._SubParsersAction) -> None:
    c = subparsers.add_parser(
        "coverage",
        help="unresolved values and diagnostics by stack and root cause",
        description="Coverage gaps by stack and root cause, with the one action that fixes the most.",
        epilog=COVERAGE_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    c.add_argument("--db", required=True)
    _add_quiet_argument(c)
    c.add_argument("--format", choices=("markdown", "json", "text"), default="markdown")
    c.add_argument("--stack", default=None, metavar="GLOB", help="only stacks whose relative path matches GLOB in the per-stack table")
    c.add_argument("--top", type=int, default=10, help="causes shown in detail (markdown/text)")
    c.add_argument("--stacks-shown", dest="stacks_shown", type=int, default=20, help="stacks listed in markdown/text (json lists all)")


def _cmd_coverage(args: argparse.Namespace) -> int:
    conn, _root = _load_snapshot(args)
    if conn is None:
        return 2
    try:
        with progress.session(quiet=args.quiet):
            payload = coverage_mod.build_coverage(conn, args.stack)
        if args.format == "json":
            print(coverage_mod.render_coverage_json(payload), end="")
        else:
            print(coverage_mod.render_coverage_markdown(payload, args.top, args.stacks_shown), end="")
        return 0
    finally:
        conn.close()


def _add_impact_parser(subparsers: argparse._SubParsersAction) -> None:
    impact_parser = subparsers.add_parser("impact")
    impact_parser.add_argument("--db", required=True)
    impact_parser.add_argument("anchor")
    impact_parser.add_argument("--spec", default=None)
    impact_parser.add_argument(
        "--account-id", dest="account_id", action="append", default=None
    )
    impact_parser.add_argument("--max-depth", dest="max_depth", type=int, default=3)
    impact_parser.add_argument("--max-nodes", dest="max_nodes", type=int, default=200)
    impact_parser.add_argument(
        "--format", choices=("markdown", "json", "hybrid"), default="markdown"
    )


def _add_delta_parser(subparsers: argparse._SubParsersAction) -> None:
    delta_parser = subparsers.add_parser("delta")
    delta_parser.add_argument("--base-db", dest="base_db", default=None)
    delta_parser.add_argument("--head-db", dest="head_db", default=None)
    delta_parser.add_argument("--root", default=None)
    delta_parser.add_argument("--git-base", dest="git_base", default=None)
    delta_parser.add_argument("--spec", default=None)
    delta_parser.add_argument(
        "--account-id", dest="account_id", action="append", default=None
    )
    delta_parser.add_argument(
        "--fail-on", dest="fail_on", choices=("widening", "none"), default="none"
    )
    delta_parser.add_argument("--full", action="store_true")
    delta_parser.add_argument("--module-source", dest="module_source", action="append", default=[], metavar="PREFIX=LOCAL_DIR")
    delta_parser.add_argument("--tg-env", dest="tg_env", action="append", default=[], metavar="NAME=VALUE")
    delta_parser.add_argument(
        "--format", choices=("json", "markdown"), default="json"
    )


def _rule_id(text: str) -> str:
    from infragraph_slicer.exposure import _RULES  # pyright: ignore[reportPrivateUsage]
    if text.upper() not in _RULES:
        raise argparse.ArgumentTypeError(f"unknown rule id {safe_inline(text)} (known: {', '.join(_RULES)})")
    return text.upper()


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {safe_inline(text)}") from None
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _exposure_scope_options(args: argparse.Namespace) -> list[str]:
    parts = ["--spec", args.spec] if args.spec else []
    for acct in args.account_id or ():
        parts += ["--account-id", acct]
    for acct in args.prod or ():
        parts += ["--prod", acct] if acct else ["--prod"]
    if args.nonprod:
        parts.append("--nonprod")
    return parts


def _exposure_output_options(args: argparse.Namespace) -> list[str]:
    parts: list[str] = []
    if args.min_severity:
        parts += ["--min-severity", args.min_severity]
    if args.expand:
        parts += ["--expand", args.expand]
    if args.live:
        parts += ["--live", args.live]
    parts += ["--format", args.format]
    return parts


def _exposure_rest_cmd(args: argparse.Namespace) -> str:
    """The same exposure command without the narrowing filters (shell-quoted values)."""
    parts = [
        "infragraph-slicer", "exposure", "--db", args.db,
        *_exposure_scope_options(args), *_exposure_output_options(args),
    ]
    return " ".join(shlex.quote(str(p)) for p in parts)


def _add_exposure_parser(subparsers: argparse._SubParsersAction) -> None:
    exposure_parser = subparsers.add_parser("exposure")
    exposure_parser.add_argument("--db", required=True)
    _add_quiet_argument(exposure_parser)
    exposure_parser.add_argument("--spec", default=None)
    exposure_parser.add_argument(
        "--account-id", dest="account_id", action="append", default=None
    )
    exposure_parser.add_argument(
        "--live", default=None, metavar="SNAPSHOT.json",
        help="attach a live verdict to ACC001/ACC002 findings from the snapshot file drift writes; never calls AWS",
    )
    exposure_parser.add_argument(
        "--prod", action="append", nargs="?", const="", default=None, metavar="ACCT",
        help="markdown only: hide findings tagged nonprod (unknown stays). ACCT (repeatable) names a prod account and "
             "overrides path inference. JSON keeps every finding and its scope tag",
    )
    exposure_parser.add_argument(
        "--nonprod", action="store_true",
        help="markdown only: show only findings tagged nonprod (never unknown). JSON is unchanged",
    )
    exposure_parser.add_argument(
        "--min-severity", dest="min_severity", choices=SEVERITIES, default=None
    )
    exposure_parser.add_argument(
        "--format", choices=("markdown", "json", "sarif", "jsonl", "questions"), default="markdown"
    )
    exposure_parser.add_argument(
        "--expand", choices=("possible", "mitigated", "all"), default=None,
        help="markdown only: list the members of possible and/or mitigated groups instead of one line per group",
    )
    exposure_parser.add_argument(
        "--confidence", choices=("confirmed", "possible"), default=None,
        help="show only this confidence; the output states how many were left out (possible ones are unresolved, not safe)",
    )
    exposure_parser.add_argument(
        "--rule", action="append", type=_rule_id, default=None, metavar="RULE", help="show only this rule id (repeatable)",
    )
    exposure_parser.add_argument(
        "--anchor", action="append", default=None, metavar="ANCHOR", help="show only this anchor (repeatable)",
    )
    exposure_parser.add_argument(
        "--limit", type=_positive_int, default=None, metavar="N",
        help="show only the N worst findings (severity, then confirmed first); the rest are counted and a command shows them",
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
        "--strict-budget", action="store_true",
        help="fail with exit 2 when the targets alone exceed --max-tokens (default: degrade to stubs)",
    )
    slice_parser.add_argument(
        "--format", choices=("xml", "markdown", "json"), default="markdown"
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
        with progress.session(quiet=args.quiet):
            summary = sync_root(
                args.root,
                args.db,
                plan_path=args.plan,
                state_path=args.state,
                module_sources=args.module_source,
                tg_env=args.tg_env,
            )
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"sync failed: {safe_inline(exc)}", file=sys.stderr)
        return 2
    print(safe_json_dumps(summary))
    return 0


def _cmd_map(args: argparse.Namespace) -> int:
    db_path = Path(args.db)
    if not db_path.exists():
        print(
            f"error: database not found: {safe_inline(args.db)}",
            file=sys.stderr,
        )
        return 2
    conn = store.connect(db_path)
    try:
        root = store.get_meta(conn, "root")
        if root is None:
            print("error: database has no snapshot metadata", file=sys.stderr)
            return 2
        try:
            changed = [] if str(db_path.resolve()) in _VERIFIED_DBS else store.is_stale(conn, root)
            if changed:
                raise store.StaleSnapshotError(changed, root)
        except store.StaleSnapshotError as exc:
            print(f"StaleSnapshotError: {safe_inline(exc)}", file=sys.stderr)
            print(
                f"hint: rerun infragraph-slicer sync {safe_inline(root)} "
                f"--db {safe_inline(args.db)}",
                file=sys.stderr,
            )
            return 2
        if args.stacks:
            print(coverage_mod.render_stack_table(coverage_mod.stack_table(conn, args.stack), args.format), end="")
            return 0
        print(render_map(conn, args.format, args.max_tokens), end="")
        return 0
    finally:
        conn.close()


# Databases whose freshness this process has already verified (only `batch` fills it, and only for
# its own duration), so one check serves every query of a batch.
_VERIFIED_DBS: set[str] = set()


def _load_db(
    db_path_str: str,
) -> tuple[sqlite3.Connection | None, str | None]:
    db_path = Path(db_path_str)
    if not db_path.exists():
        print(
            f"error: database not found: {safe_inline(db_path_str)}",
            file=sys.stderr,
        )
        return None, None
    conn = store.connect(db_path)
    root = store.get_meta(conn, "root")
    if root is None:
        print("error: database has no snapshot metadata", file=sys.stderr)
        conn.close()
        return None, None
    changed = [] if str(db_path.resolve()) in _VERIFIED_DBS else store.is_stale(conn, root)
    if changed:
        print(
            "StaleSnapshotError: "
            f"{safe_inline(store.StaleSnapshotError(changed, root))}",
            file=sys.stderr,
        )
        print(
            f"hint: rerun infragraph-slicer sync {safe_inline(root)} "
            f"--db {safe_inline(db_path_str)}",
            file=sys.stderr,
        )
        conn.close()
        return None, None
    return conn, root


def _load_snapshot(
    args: argparse.Namespace,
) -> tuple[sqlite3.Connection | None, str | None]:
    return _load_db(args.db)


def _print_anchor_error(exc: AnchorError) -> None:
    print(f"error: {safe_inline(exc)}", file=sys.stderr)
    for suggestion in exc.suggestions:
        print(
            f"hint: did you mean: {safe_inline(suggestion)}", file=sys.stderr
        )


def _print_budget_overflow(args: argparse.Namespace, exc: BudgetOverflow) -> None:
    print(f"error: {safe_inline(exc)}", file=sys.stderr)
    anchors = " ".join(safe_inline(anchor) for anchor in args.anchors)
    print(
        f"rerun: infragraph-slicer slice --db {safe_inline(args.db)} {anchors} "
        f"--depth {args.depth} --format {safe_inline(args.format)} "
        f"--max-tokens {exc.needed}",
        file=sys.stderr,
    )


BATCH_COMMANDS = ("query", "show", "slice", "route", "exposure", "impact", "map")


def _add_batch_parser(subparsers: argparse._SubParsersAction) -> None:
    b = subparsers.add_parser(
        "batch",
        help="run many read-only commands in one process after one freshness check",
        description=(
            "Read one command per line (query, show, slice, route, exposure, impact, map; blank lines and "
            "# comments are skipped) from FILE or stdin, without --db. The snapshot is checked for staleness "
            "once; a stale snapshot stops the batch before any command runs. Each command's output sits between "
            "'=== [n] <line>' and '=== [n] rc=N' markers; the exit status is the highest command status."
        ),
    )
    b.add_argument("--db", required=True)
    b.add_argument("file", nargs="?", default="-", help="file of command lines (default: stdin)")


def _cmd_batch(args: argparse.Namespace) -> int:
    try:
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: {safe_inline(exc)}", file=sys.stderr)
        return 2
    lines = [ln.strip() for ln in text.splitlines()]
    lines = [ln for ln in lines if ln and not ln.startswith("#")]
    conn, _root = _load_db(args.db)  # the one freshness check
    if conn is None:
        return 2
    conn.close()
    key = str(Path(args.db).resolve())
    worst = 0
    _VERIFIED_DBS.add(key)
    try:
        for number, line in enumerate(lines, 1):
            try:
                words = shlex.split(line)
            except ValueError as exc:
                print(f"=== [{number}] {safe_inline(line)}\n=== [{number}] rc=2")
                print(f"error: {safe_inline(exc)}", file=sys.stderr)
                worst = max(worst, 2)
                continue
            if not words or words[0] not in BATCH_COMMANDS or "--db" in words:
                print(f"=== [{number}] {safe_inline(line)}\n=== [{number}] rc=2")
                print(
                    f"error: batch lines must start with one of {', '.join(BATCH_COMMANDS)} and must not name --db",
                    file=sys.stderr,
                )
                worst = max(worst, 2)
                continue
            print(f"=== [{number}] {safe_inline(line)}", flush=True)
            try:
                rc = main([words[0], "--db", args.db, *words[1:]])
            except SystemExit as exc:  # argparse rejected the line
                rc = exc.code if isinstance(exc.code, int) else 2
            print(f"=== [{number}] rc={rc}", flush=True)
            worst = max(worst, rc)
    finally:
        _VERIFIED_DBS.discard(key)
    return worst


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
            strict_budget=args.strict_budget,
        )
        if args.no_coverage:
            result.coverage = Coverage()
        text = render_slice(result, args.format)
        print(text, end="")
        if result.truncated_needed is not None:
            needed = result.truncated_needed
            print(
                f"warning: slice truncated, targets are stubs (needs ~{needed} tokens)",
                file=sys.stderr,
            )
            print(
                f"rerun: infragraph-slicer slice --db {safe_inline(args.db)} "
                f"{' '.join(safe_inline(a) for a in args.anchors)} "
                f"--depth {args.depth} --format {safe_inline(args.format)} --max-tokens {needed}",
                file=sys.stderr,
            )
            if slicer_token_cost(text) > args.max_tokens:
                return 2  # even the stubs do not fit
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
            print(render_route_json(payload), end="")
        else:
            print(render_route_markdown(payload), end="")
        return 0
    finally:
        conn.close()


def _apply_live_exposure(conn: sqlite3.Connection, result, args: argparse.Namespace) -> Any:
    if not args.live:
        return result
    from infragraph_slicer import exposure_live

    loaded = drift_cmd.load_snapshot_file(args.live)
    return exposure_live.attach_live(
        result, conn, loaded, spec_path=args.spec, owned_accounts=args.account_id,
    )


def _cmd_exposure(args: argparse.Namespace) -> int:
    if args.prod is not None and args.nonprod:
        print("error: --prod and --nonprod cannot be combined", file=sys.stderr)
        return 2
    prod_accounts = [a for a in (args.prod or []) if a]
    scope = "nonprod" if args.nonprod else "prod" if args.prod is not None else None
    conn, _root = _load_snapshot(args)
    if conn is None:
        return 2
    try:
        try:
            with progress.session(quiet=args.quiet):
                result = evaluate(
                    conn, args.spec, args.min_severity, args.account_id,
                    prod_accounts=prod_accounts,
                )
                result = _apply_live_exposure(conn, result, args)
        except (OSError, ValueError, RecursionError, SnapshotError) as exc:
            print(f"error: {safe_inline(exc)}", file=sys.stderr)
            return 2
        fail = has_finding_at_or_above(result, args.fail_on)  # decided on every finding, before any filter narrows the view
        result = apply_filters(result, args.confidence, args.rule, args.anchor, args.limit, _exposure_rest_cmd(args))
        print(render_exposure(result, args.format, args.expand, scope), end="")
        return 1 if fail else 0
    finally:
        conn.close()


def _cmd_impact(args: argparse.Namespace) -> int:
    conn, _root = _load_snapshot(args)
    if conn is None:
        return 2
    try:
        try:
            payload = impact(
                conn,
                args.anchor,
                max_depth=args.max_depth,
                max_nodes=args.max_nodes,
                owned_accounts=args.account_id,
                spec_path=args.spec,
            )
        except AnchorError as exc:
            _print_anchor_error(exc)
            return 2
        print(render_impact(payload, args.format), end="")
        return 0
    finally:
        conn.close()


def _git_archive(root: str, rev: str, dest: Path) -> None:
    archive = subprocess.run(
        ["git", "-C", root, "archive", rev],
        capture_output=True,
        timeout=60,
        check=False,
    )
    if archive.returncode != 0:
        message = archive.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git archive {rev} failed: {message}")
    extract = subprocess.run(
        ["tar", "-x", "-C", str(dest)],
        input=archive.stdout,
        capture_output=True,
        timeout=60,
        check=False,
    )
    if extract.returncode != 0:
        message = extract.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"tar extract failed: {message}")


def _delta_git(
    root: str,
    git_base: str,
    full: bool,
    owned_accounts: list[str] | None = None,
    spec_path: str | None = None,
    module_sources: list[str] | None = None,
    tg_env: list[str] | None = None,
) -> DeltaReport:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        base_tree = tmp_path / "base"
        base_tree.mkdir()
        _git_archive(root, git_base, base_tree)
        base_db = tmp_path / "base.db"
        head_db = tmp_path / "head.db"
        sync_root(base_tree, base_db, module_sources=module_sources, tg_env=tg_env)
        sync_root(root, head_db, module_sources=module_sources, tg_env=tg_env)
        base_conn = store.connect(base_db)
        head_conn = store.connect(head_db)
        try:
            return compute_delta(
                base_conn,
                head_conn,
                full=full,
                owned_accounts=owned_accounts,
                spec_path=spec_path,
            )
        finally:
            base_conn.close()
            head_conn.close()


def _delta_gateway_error(args: argparse.Namespace) -> str | None:
    has_db = args.base_db is not None or args.head_db is not None
    has_git = args.root is not None or args.git_base is not None
    if has_db == has_git:
        return "delta requires --base-db and --head-db, or --root and --git-base"
    if has_db:
        if args.base_db is None or args.head_db is None:
            return "delta requires both --base-db and --head-db"
        return None
    if args.root is None or args.git_base is None:
        return "delta requires both --root and --git-base"
    return None


def _delta_from_dbs(
    base_db: str,
    head_db: str,
    full: bool,
    owned_accounts: list[str] | None = None,
    spec_path: str | None = None,
) -> DeltaReport | None:
    base_conn, _base_root = _load_db(base_db)
    if base_conn is None:
        return None
    head_conn, _head_root = _load_db(head_db)
    if head_conn is None:
        base_conn.close()
        return None
    try:
        return compute_delta(
            base_conn,
            head_conn,
            full=full,
            owned_accounts=owned_accounts,
            spec_path=spec_path,
        )
    finally:
        base_conn.close()
        head_conn.close()


def _build_delta_report(args: argparse.Namespace) -> DeltaReport | None:
    if args.base_db is not None and args.head_db is not None:
        return _delta_from_dbs(
            args.base_db,
            args.head_db,
            args.full,
            args.account_id,
            args.spec,
        )
    if args.root is None or args.git_base is None:
        return None
    try:
        return _delta_git(
            args.root, args.git_base, args.full, args.account_id, args.spec,
            args.module_source, args.tg_env,
        )
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        print(f"error: {safe_inline(exc)}", file=sys.stderr)
        return None


def _cmd_delta(args: argparse.Namespace) -> int:
    error = _delta_gateway_error(args)
    if error is not None:
        print(f"error: {safe_inline(error)}", file=sys.stderr)
        return 2
    try:
        report = _build_delta_report(args)
    except DeltaIncomplete as exc:
        print(f"error: {safe_inline(exc)}", file=sys.stderr)
        return 2
    if report is None:
        return 2
    print(render_delta(report, args.format), end="")
    if args.fail_on == "widening" and report.widening:
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    set_pretty(bool(args.pretty))
    try:
        return _dispatch(parser, args)
    except sqlite3.DatabaseError as exc:  # a --db path that exists but is not a readable infragraph database
        db = getattr(args, "db", None)
        print(f"error: cannot read {safe_inline(str(db)) if db else 'the database'} as an infragraph database "
              f"({safe_inline(str(exc))}); rerun sync to build it", file=sys.stderr)
        return 2


def _dispatch(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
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
    if args.command == "impact":
        return _cmd_impact(args)
    if args.command == "delta":
        return _cmd_delta(args)
    if args.command == "query":
        return _cmd_query(args)
    if args.command == "wa":
        return run_wa(args)
    if args.command == "show":
        return _cmd_show(args)
    if args.command == "batch":
        return _cmd_batch(args)
    if args.command == "prepare-modules":
        return modules_prep.cmd(args)
    if args.command == "coverage":
        return _cmd_coverage(args)
    if args.command == "replay":
        return replay.cmd(args)
    if args.command == "drift":
        return drift_cmd.cmd(args, _load_db)
    if args.command == "settle-simulate":
        return settle_simulate.cmd(args)
    print("not implemented yet", file=sys.stderr)
    return 2
