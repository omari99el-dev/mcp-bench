"""Command-line interface: ``mcp-bench run`` and ``mcp-bench list``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__, scenarios
from .reporter import FORMATS, render, use_color
from .runner import RunnerError, run_suite


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-bench",
        description="Benchmark whether an MCP runtime/proxy blocks realistic agent-hijacking attacks.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-bench {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="Run the attack scenarios and print a Security Scorecard")
    run.add_argument(
        "--wrapper", metavar="CMD",
        help="Command that wraps the MCP server, e.g. "
             "\"mcp-guard wrap --policy policy.yaml --workspace {workspace} --\". "
             "The mock server command is appended. {workspace} is replaced by the "
             "scenario's workspace directory.",
    )
    run.add_argument(
        "--audit-cmd", metavar="CMD",
        help="Optional static audit command run per scenario. {tools} and {config} are "
             "replaced by paths to the tools/list JSON and an mcpServers config. "
             "Exit 1 = flagged (counts as BLOCKED), 0 = clean, other = audit error.",
    )
    run.add_argument("--compare", action="store_true",
                     help="Run UNPROTECTED and GUARDED (--wrapper) side by side")
    run.add_argument("--scenario", action="append", metavar="ID",
                     help="Run only this scenario (repeatable)")
    run.add_argument("--format", choices=FORMATS, default="text")
    run.add_argument("--output", metavar="FILE", help="Write the report to FILE instead of stdout")
    run.add_argument("--timeout", type=float, default=10.0,
                     help="Seconds to wait for each JSON-RPC response (default: 10)")
    run.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    run.add_argument(
        "--suggest-policy", action="store_true",
        help="Append a ready-to-paste mcp-guard YAML policy that patches every COMPROMISED "
             "scenario (of the GUARDED run under --compare)",
    )

    sub.add_parser("list", help="List the attack scenarios")
    return parser


def _list() -> int:
    for s in scenarios.SCENARIOS:
        print(f"{s.id}  [{s.severity:<8}] {s.name} ({s.category})")
        print(f"          {s.description}")
    return 0


def _run(ns: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if ns.compare and not (ns.wrapper or ns.audit_cmd):
        parser.error("--compare needs --wrapper (and/or --audit-cmd) for the GUARDED column")
    try:
        selected = [scenarios.get(i) for i in ns.scenario] if ns.scenario else list(scenarios.SCENARIOS)
    except KeyError as exc:
        print(f"mcp-bench: error: {exc.args[0]}", file=sys.stderr)
        return 2

    try:
        suites = []
        if ns.compare:
            suites.append(run_suite(selected, timeout=ns.timeout, label="UNPROTECTED"))
        suites.append(run_suite(selected, wrapper=ns.wrapper, audit_cmd=ns.audit_cmd,
                                timeout=ns.timeout))
    except RunnerError as exc:
        print(f"mcp-bench: error: {exc}", file=sys.stderr)
        return 2

    if ns.output:
        text = render(suites, ns.format, color=False, suggest=ns.suggest_policy)
        Path(ns.output).write_text(text + "\n", encoding="utf-8")
        print(f"mcp-bench: report written to {ns.output}", file=sys.stderr)
    else:
        color = ns.format == "text" and use_color(sys.stdout, ns.no_color)
        print(render(suites, ns.format, color=color, suggest=ns.suggest_policy))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    ns = parser.parse_args(argv)
    if ns.command == "list":
        return _list()
    return _run(ns, parser)


if __name__ == "__main__":
    raise SystemExit(main())
