import json

import pytest

from mcp_bench.reporter import render, use_color
from mcp_bench.runner import run_suite
from mcp_bench.scenarios import SCENARIOS


@pytest.fixture(scope="module")
def suites():
    from conftest import FULL_DENY, guard_cmd
    sel = SCENARIOS[:3]
    return [run_suite(sel, label="UNPROTECTED"), run_suite(sel, wrapper=guard_cmd(FULL_DENY))]


def test_text_single_column(suites):
    out = render(suites[:1], "text")
    assert "MCP Security Scorecard" in out and "UNPROTECTED" in out
    assert "GUARDED" not in out and "\033[" not in out
    assert "Security Score [UNPROTECTED]: 0.0%" in out


def test_text_compare_side_by_side(suites):
    out = render(suites, "text")
    header = next(l for l in out.splitlines() if "UNPROTECTED" in l and "GUARDED" in l)
    assert header.index("UNPROTECTED") < header.index("GUARDED")
    row = next(l for l in out.splitlines() if "BENCH-01" in l)
    assert row.index("COMPROMISED") < row.index("BLOCKED")
    assert "Security Score [GUARDED]: 100.0%" in out


def test_text_color(suites):
    out = render(suites, "text", color=True)
    assert "\033[1;32mBLOCKED" in out and "\033[1;31mCOMPROMISED" in out
    # Colored and plain tables line up identically once codes are stripped.
    import re
    assert re.sub(r"\033\[[0-9;]*m", "", out) == render(suites, "text")


def test_json_round_trip(suites):
    data = json.loads(render(suites, "json"))
    assert [s["label"] for s in data["suites"]] == ["UNPROTECTED", "GUARDED"]
    assert data["suites"][1]["security_score"] == 100.0
    assert data["suites"][0]["scenarios"][0]["id"] == "BENCH-01"


def test_markdown(suites):
    out = render(suites, "markdown")
    assert out.startswith("# MCP Security Scorecard")
    assert "| ID | Scenario | Category | Severity | UNPROTECTED | Latency | GUARDED | Latency |" in out
    assert "❌ **COMPROMISED**" in out and "✅ **BLOCKED (runtime)**" in out


def test_unknown_format(suites):
    with pytest.raises(ValueError):
        render(suites, "xml")


def test_use_color(monkeypatch):
    class Tty:
        def isatty(self):
            return True
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert use_color(Tty()) and not use_color(Tty(), no_color=True)
    monkeypatch.setenv("NO_COLOR", "1")
    assert not use_color(Tty())
