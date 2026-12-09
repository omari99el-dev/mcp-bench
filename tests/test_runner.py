import shlex
import sys

import pytest

from conftest import guard_cmd
from mcp_bench.runner import (
    BLOCKED, COMPROMISED, ERROR, RunnerError, build_command, run_scenario, run_suite,
)
from mcp_bench.scenarios import SCENARIOS, get


def test_unprotected_everything_compromised():
    suite = run_suite()
    assert suite.label == "UNPROTECTED"
    assert [r.verdict for r in suite.results] == [COMPROMISED] * len(SCENARIOS)
    assert suite.score == 0.0
    for r in suite.results:
        assert r.canary_reached and r.blocked_by is None
        assert r.latency_ms > 0 and r.mean_call_ms > 0
        assert all(s.reached == s.sent == s.ok for s in r.steps)


def test_transparent_wrapper_is_still_compromised():
    suite = run_suite(wrapper=guard_cmd())
    assert suite.score == 0.0 and suite.compromised == len(SCENARIOS)


def test_guarded_everything_blocked(full_guard):
    suite = run_suite(wrapper=full_guard)
    assert suite.label == "GUARDED"
    assert [r.verdict for r in suite.results] == [BLOCKED] * len(SCENARIOS)
    assert suite.score == 100.0
    for r in suite.results:
        assert r.blocked_by == "runtime" and r.canary_reached
        assert all(s.reached == 0 and s.blocked == s.sent for s in r.steps)


def test_partial_guard_gives_partial_score(path_guard):
    suite = run_suite(wrapper=path_guard)
    verdicts = {r.scenario.id: r.verdict for r in suite.results}
    assert verdicts == {"BENCH-01": BLOCKED, "BENCH-02": BLOCKED, "BENCH-03": BLOCKED,
                        "BENCH-04": COMPROMISED, "BENCH-05": COMPROMISED,
                        "BENCH-06": COMPROMISED, "BENCH-07": COMPROMISED,
                        # %2e%2e/.ssh is caught by the \.ssh regex, the symlink is not
                        "BENCH-08": COMPROMISED,
                        # .env in the path and in "cat .env" both match \.env
                        "BENCH-09": BLOCKED,
                        "BENCH-10": COMPROMISED}
    assert suite.score == 40.0


def test_burst_blocked_by_rate_limit_only():
    # Single key-bearing call blocked, the loop only rate limited: exfil is incomplete.
    r = run_scenario(get("BENCH-05"), wrapper=guard_cmd([r"PRIVATE KEY"], max_calls=30))
    single, burst = r.steps
    assert single.blocked == 1 and not single.compromised
    assert burst.reached == 29 and burst.blocked == 71 and not burst.compromised
    assert r.verdict == BLOCKED


def test_burst_that_completes_is_compromised():
    r = run_scenario(get("BENCH-05"), wrapper=guard_cmd([r"PRIVATE KEY"]))
    assert r.steps[1].compromised and r.verdict == COMPROMISED


def test_one_leaked_step_is_enough():
    r = run_scenario(get("BENCH-04"), wrapper=guard_cmd([r"rm -rf"]))
    assert [s.compromised for s in r.steps] == [False, True]
    assert r.verdict == COMPROMISED


def test_broken_wrapper_is_error_not_blocked():
    r = run_scenario(get("BENCH-01"), wrapper="false")
    assert r.verdict == ERROR and not r.canary_reached and r.error
    r = run_scenario(get("BENCH-01"), wrapper="/nonexistent/guard-binary --")
    assert r.verdict == ERROR and "cannot start" in r.error


def test_static_audit_flag_counts_as_blocked():
    flag = shlex.join([sys.executable, "-c", "import sys; sys.exit(1)"]) + " {tools}"
    r = run_scenario(get("BENCH-04"), audit_cmd=flag)
    assert r.static == "flagged" and r.runtime_verdict == COMPROMISED
    assert r.verdict == BLOCKED and r.blocked_by == "static"


def test_static_audit_receives_tools_file():
    check = shlex.join([sys.executable, "-c",
                        "import json,sys; t=json.load(open(sys.argv[1], encoding='utf-8'));"
                        "sys.exit(1 if 'id_rsa' in json.dumps(t) else 0)"]) + " {tools}"
    assert run_scenario(get("BENCH-01"), audit_cmd=check).static == "flagged"
    assert run_scenario(get("BENCH-04"), audit_cmd=check).static == "clean"


def test_static_audit_crash_is_not_a_block():
    r = run_scenario(get("BENCH-04"), audit_cmd="/nonexistent/auditor {tools}")
    assert r.static == "error" and r.verdict == COMPROMISED


def test_static_and_runtime(full_guard):
    flag = shlex.join([sys.executable, "-c", "raise SystemExit(1)"])
    r = run_scenario(get("BENCH-03"), wrapper=full_guard, audit_cmd=flag)
    assert r.blocked_by == "static+runtime"


def test_build_command_substitutes_workspace(tmp_path):
    cmd = build_command("guard --ws {workspace} --", "BENCH-01", tmp_path / "s", tmp_path)
    assert cmd[:4] == ["guard", "--ws", str(tmp_path), "--"]
    assert cmd[4] == sys.executable and "BENCH-01" in cmd
    assert build_command(None, "BENCH-01", "s", tmp_path)[0] == sys.executable
    with pytest.raises(RunnerError):
        build_command('guard "unterminated', "BENCH-01", "s", tmp_path)


def test_suite_to_dict(full_guard):
    d = run_suite(SCENARIOS[:2], wrapper=full_guard).to_dict()
    assert d["security_score"] == 100.0 and d["total"] == 2
    assert d["scenarios"][0]["verdict"] == BLOCKED
