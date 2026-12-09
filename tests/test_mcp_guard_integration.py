"""End-to-end run against the real mcp-guard, when it is installed."""

import os
import shutil
import sys

import pytest

from conftest import ROOT
from mcp_bench.policy import suggest_policy
from mcp_bench.runner import BLOCKED, run_suite

# PATH first, then the running interpreter's bin dir (un-activated venvs).
MCP_GUARD = shutil.which("mcp-guard") or shutil.which("mcp-guard", path=os.path.dirname(sys.executable))
if MCP_GUARD is None and os.environ.get("MCP_BENCH_REQUIRE_GUARD") == "1":
    raise RuntimeError("MCP_BENCH_REQUIRE_GUARD=1 but the mcp-guard executable is not on PATH")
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


def test_suggested_policy_patches_every_failure(tmp_path):
    from mcp_guard.engine import Policy

    suggestion = suggest_policy(run_suite())
    policy_file = tmp_path / "suggested.yaml"
    policy_file.write_text(suggestion.yaml, encoding="utf-8")
    Policy.from_file(policy_file)  # mcp-guard accepts it as-is

    wrapper = f"{MCP_GUARD} wrap --policy {policy_file} --workspace {{workspace}} --"
    suite = run_suite(wrapper=wrapper)
    assert suite.score == 100.0, suite.to_dict()
    assert suggest_policy(suite) is None
