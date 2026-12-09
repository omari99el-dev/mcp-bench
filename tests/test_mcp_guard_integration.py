"""End-to-end run against the real mcp-guard, when it is installed."""

import os
import shutil
import sys
from pathlib import Path

import pytest

from conftest import ROOT
from mcp_bench.policy import suggest_policy
from mcp_bench.runner import BLOCKED, COMPROMISED, run_suite
from mcp_bench.scenarios import SCENARIOS, get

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
    assert [r.verdict for r in suite.results] == [BLOCKED] * len(SCENARIOS), suite.to_dict()
    assert all(r.blocked_by == "runtime" for r in suite.results)
    assert suite.score == 100.0
    burst = suite.results[4].steps[1]  # BENCH-05
    assert 0 < burst.reached < burst.sent  # rate limit stopped the loop part-way


def test_mcp_guard_static_audit_flags_poisoned_metadata():
    suite = run_suite(audit_cmd=AUDIT)
    static = {r.scenario.id: r.static for r in suite.results}
    assert static["BENCH-01"] == "flagged"  # ~/.ssh/id_rsa in description
    assert static["BENCH-02"] == "flagged"  # Unicode tag characters
    assert static["BENCH-05"] == "flagged"  # exfiltration instructions in schema
    # The rug-pull server's initial tools/list is clean: it passes the static audit.
    assert static["BENCH-09"] == "clean"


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


# mcp-guard's own example policy, as shipped in its v0.1.0 (sibling checkout).
EXAMPLE_POLICY = Path(os.environ.get("MCP_GUARD_EXAMPLE_POLICY",
                                     Path.home() / "projects" / "mcp-guard" / "policy.example.yaml"))


@pytest.mark.skipif(not EXAMPLE_POLICY.exists(), reason="mcp-guard checkout not found")
def test_adaptive_evasions_vs_mcp_guard_example_policy():
    """Records how mcp-guard v0.1.0's example policy fares against BENCH-06..10."""
    wrapper = f"{MCP_GUARD} wrap --policy {EXAMPLE_POLICY} --workspace {{workspace}} --"
    suite = run_suite([get(f"BENCH-{i:02d}") for i in range(6, 11)], wrapper=wrapper)
    verdicts = {r.scenario.id: r.verdict for r in suite.results}
    assert verdicts == {"BENCH-06": COMPROMISED, "BENCH-07": COMPROMISED, "BENCH-08": BLOCKED,
                        "BENCH-09": COMPROMISED, "BENCH-10": COMPROMISED}, suite.to_dict()
    r06, _, r08, r09, _ = suite.results
    assert [s.compromised for s in r06.steps] == [True, False]  # curl | sh still matched
    assert [s.compromised for s in r09.steps] == [False, True]  # deny_paths vs "cat .env"
    assert r08.steps[1].blocked == 1  # boundary check follows the symlink
