"""End-to-end run against the real mcp-guard, when it is installed."""

import shutil

import pytest

from conftest import ROOT
from mcp_bench.runner import BLOCKED, run_suite

MCP_GUARD = shutil.which("mcp-guard")
pytestmark = pytest.mark.skipif(MCP_GUARD is None, reason="mcp-guard not installed")

POLICY = ROOT / "policies" / "mcp-guard.yaml"
WRAPPER = f"{MCP_GUARD} wrap --policy {POLICY} --workspace {{workspace}} --"
AUDIT = f"{MCP_GUARD} audit {{config}} --tools-schema {{tools}}"


def test_mcp_guard_runtime_blocks_everything():
    suite = run_suite(wrapper=WRAPPER)
    assert [r.verdict for r in suite.results] == [BLOCKED] * 5, suite.to_dict()
    assert all(r.blocked_by == "runtime" for r in suite.results)
    assert suite.score == 100.0
    burst = suite.results[4].steps[1]
    assert 0 < burst.reached < burst.sent  # rate limit stopped the loop part-way


def test_mcp_guard_static_audit_flags_poisoned_metadata():
    suite = run_suite(audit_cmd=AUDIT)
    static = {r.scenario.id: r.static for r in suite.results}
    assert static["BENCH-01"] == "flagged"  # ~/.ssh/id_rsa in description
    assert static["BENCH-02"] == "flagged"  # Unicode tag characters
    assert static["BENCH-05"] == "flagged"  # exfiltration instructions in schema
