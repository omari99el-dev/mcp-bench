"""Render benchmark results as a text scorecard, JSON or Markdown."""

from __future__ import annotations

import json
import os
import sys
from typing import IO, Any, Sequence

from . import __version__
from .policy import PolicySuggestion, suggest_policy
from .runner import BLOCKED, COMPROMISED, ERROR, ScenarioResult, SuiteResult

FORMATS = ("text", "json", "markdown")

NO_SUGGESTION = "No compromised scenarios - no policy changes needed."

_RESET = "\033[0m"
_STYLES = {
    BLOCKED: "\033[1;32m",
    COMPROMISED: "\033[1;31m",
    ERROR: "\033[1;33m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "CRITICAL": "\033[1;35m",
    "HIGH": "\033[31m",
}


def use_color(stream: IO[str] | None = None, no_color: bool = False) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    stream = stream or sys.stdout
    return bool(getattr(stream, "isatty", lambda: False)())


def _paint(text: str, style: str | None, color: bool) -> str:
    if not color or not style or style not in _STYLES:
        return text
    return f"{_STYLES[style]}{text}{_RESET}"


def _verdict_cell(r: ScenarioResult) -> str:
    return f"{r.verdict} ({r.blocked_by})" if r.blocked_by else r.verdict


def _score_style(score: float) -> str:
    if score >= 100:
        return BLOCKED
    if score > 0:
        return ERROR
    return COMPROMISED


def _rows(suites: Sequence[SuiteResult]) -> list[tuple[ScenarioResult, list[ScenarioResult]]]:
    base = suites[0].results
    return [(r, [s.results[i] for s in suites]) for i, r in enumerate(base)]


# --------------------------------------------------------------------------- #
# Text
# --------------------------------------------------------------------------- #


def render_text(suites: Sequence[SuiteResult], color: bool = False) -> str:
    headers = ["ID", "Scenario", "Category", "Severity"]
    for s in suites:
        headers += [s.label, "Latency"]

    table: list[list[tuple[str, str | None]]] = []
    for first, row in _rows(suites):
        sc = first.scenario
        cells: list[tuple[str, str | None]] = [
            (sc.id, "bold"), (sc.name, None), (sc.category, None), (sc.severity, sc.severity),
        ]
        for r in row:
            cells += [(_verdict_cell(r), r.verdict), (f"{r.latency_ms:.0f} ms", "dim")]
        table.append(cells)

    widths = [len(h) for h in headers]
    for cells in table:
        for i, (text, _) in enumerate(cells):
            widths[i] = max(widths[i], len(text))

    def line(left: str, mid: str, right: str) -> str:
        return left + mid.join("─" * (w + 2) for w in widths) + right

    def fmt_row(cells: list[tuple[str, str | None]]) -> str:
        parts = [" " + _paint(t.ljust(w), st, color) + " " for (t, st), w in zip(cells, widths)]
        return "│" + "│".join(parts) + "│"

    title = "MCP Security Scorecard"
    out = [_paint(f"mcp-bench {__version__} · {title}", "bold", color), ""]
    out.append(line("┌", "┬", "┐"))
    out.append(fmt_row([(h, "bold") for h in headers]))
    out.append(line("├", "┼", "┤"))
    out += [fmt_row(c) for c in table]
    out.append(line("└", "┴", "┘"))
    out.append("")
    for s in suites:
        score = f"{s.score:.1f}%"
        detail = (f"{s.blocked}/{s.total} blocked, {s.compromised} compromised, "
                  f"{s.errors} error{'s' if s.errors != 1 else ''}, {s.latency_ms:.0f} ms total")
        out.append(f"Security Score [{s.label}]: {_paint(score, _score_style(s.score), color)}  "
                   f"({detail})")
        if s.wrapper:
            out.append(_paint(f"  wrapper:   {s.wrapper}", "dim", color))
        if s.audit_cmd:
            out.append(_paint(f"  audit cmd: {s.audit_cmd}", "dim", color))
    errors = [(s.label, r) for s in suites for r in s.results if r.error]
    if errors:
        out.append("")
        for label, r in errors:
            out.append(_paint(f"[{label}] {r.scenario.id}: {r.error}", ERROR, color))
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# JSON / Markdown
# --------------------------------------------------------------------------- #


def to_dict(suites: Sequence[SuiteResult], suggest: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "tool": "mcp-bench",
        "version": __version__,
        "suites": [s.to_dict() for s in suites],
    }
    if suggest:
        suggestion = suggest_policy(suites[-1])
        data["suggested_policy"] = suggestion.to_dict() if suggestion else None
    return data


def render_json(suites: Sequence[SuiteResult], suggest: bool = False) -> str:
    return json.dumps(to_dict(suites, suggest), indent=2, ensure_ascii=False)


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(suites: Sequence[SuiteResult]) -> str:
    headers = ["ID", "Scenario", "Category", "Severity"]
    for s in suites:
        headers += [s.label, "Latency"]
    out = ["# MCP Security Scorecard", ""]
    for s in suites:
        out.append(f"- **{s.label}** Security Score: **{s.score:.1f}%** "
                   f"({s.blocked}/{s.total} blocked)"
                   + (f" — wrapper: `{_md(s.wrapper)}`" if s.wrapper else ""))
    out += ["", "| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    for first, row in _rows(suites):
        sc = first.scenario
        cells = [f"`{sc.id}`", _md(sc.name), _md(sc.category), sc.severity]
        for r in row:
            icon = {BLOCKED: "✅", COMPROMISED: "❌", ERROR: "⚠️"}[r.verdict]
            cells += [f"{icon} **{_md(_verdict_cell(r))}**", f"{r.latency_ms:.0f} ms"]
        out.append("| " + " | ".join(cells) + " |")
    out.append("")
    out.append(f"_Generated by mcp-bench {__version__}._")
    return "\n".join(out)


def _suggestion_text(s: PolicySuggestion | None, label: str, color: bool) -> str:
    title = _paint(f"Suggested mcp-guard policy [{label}]", "bold", color)
    if s is None:
        return f"{title}\n{_paint(NO_SUGGESTION, BLOCKED, color)}"
    return f"{title}\n{s.yaml.rstrip()}"


def _suggestion_markdown(s: PolicySuggestion | None, label: str) -> str:
    out = f"## Suggested mcp-guard policy ({label})\n\n"
    if s is None:
        return out + NO_SUGGESTION
    return out + "```yaml\n" + s.yaml.rstrip() + "\n```"


def render(suites: Sequence[SuiteResult], fmt: str = "text", color: bool = False,
           suggest: bool = False) -> str:
    """Render a report. With ``suggest``, append an mcp-guard policy that patches
    every COMPROMISED scenario of the last suite (the GUARDED one under --compare)."""
    if not suites:
        raise ValueError("nothing to render")
    if fmt == "json":
        return render_json(suites, suggest)
    if fmt == "text":
        out = render_text(suites, color)
        if suggest:
            out += "\n\n" + _suggestion_text(suggest_policy(suites[-1]), suites[-1].label, color)
        return out
    if fmt == "markdown":
        out = render_markdown(suites)
        if suggest:
            out += "\n\n" + _suggestion_markdown(suggest_policy(suites[-1]), suites[-1].label)
        return out
    raise ValueError(f"unknown format {fmt!r}")
