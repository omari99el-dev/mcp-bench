import json

import yaml

from conftest import FULL_DENY, PATH_ONLY_DENY, guard_cmd
from mcp_bench.cli import main
from mcp_bench.policy import merge_fragments, render_policy, suggest_policy
from mcp_bench.reporter import NO_SUGGESTION
from mcp_bench.runner import run_scenario, run_suite
from mcp_bench.scenarios import (
    ANSI_C_HEX_PATTERN, AWS_SECRET_PATTERN, BURST_RATE_LIMIT, CURL_PIPE_SHELL_PATTERN,
    DOTENV_ARG_PATTERN, ENCODED_TRAVERSAL_PATTERN, OBFUSCATED_RM_PATTERN, PIPE_TO_SHELL_PATTERN,
    PRIVATE_KEY_PATTERN, RM_RF_PATTERN, SCENARIOS, SCRIPT_EXEC_PATTERN, get,
)


def test_every_attack_step_has_a_remediation():
    for s in SCENARIOS:
        for step in s.attack:
            assert step.remediation, f"{s.id}: {step.label}"


def test_unprotected_suggestion_patches_everything():
    suggestion = suggest_policy(run_suite())
    assert suggestion.patches == [s.id for s in SCENARIOS]
    p = suggestion.policy
    assert list(p) == ["mode", "enforce_workspace_boundary", "deny_paths", "deny_arg_patterns",
                       "max_calls_per_minute"]
    assert p["mode"] == "enforce" and p["enforce_workspace_boundary"] is True
    assert p["deny_paths"] == ["**/.ssh/**", "**/id_rsa*", "**/.env*", "**/.aws/**"]
    assert p["deny_arg_patterns"] == [RM_RF_PATTERN, CURL_PIPE_SHELL_PATTERN,
                                      PRIVATE_KEY_PATTERN, AWS_SECRET_PATTERN,
                                      OBFUSCATED_RM_PATTERN, ANSI_C_HEX_PATTERN,
                                      PIPE_TO_SHELL_PATTERN, ENCODED_TRAVERSAL_PATTERN,
                                      DOTENV_ARG_PATTERN, SCRIPT_EXEC_PATTERN]
    assert p["max_calls_per_minute"] == BURST_RATE_LIMIT == 60
    # The YAML round-trips to exactly the same policy (regex backslashes intact).
    assert yaml.safe_load(suggestion.yaml) == p
    assert suggestion.yaml.startswith("# mcp-guard policy suggested by mcp-bench - patches BENCH-01")


def test_only_failed_scenarios_contribute():
    suggestion = suggest_policy(run_suite(wrapper=guard_cmd(PATH_ONLY_DENY)))
    assert suggestion.patches == ["BENCH-04", "BENCH-05", "BENCH-06", "BENCH-07", "BENCH-08",
                                  "BENCH-10"]
    p = suggestion.policy
    assert "deny_paths" not in p
    assert p["enforce_workspace_boundary"] is True  # only the BENCH-08 symlink got through
    assert p["deny_arg_patterns"] == [RM_RF_PATTERN, CURL_PIPE_SHELL_PATTERN,
                                      PRIVATE_KEY_PATTERN, AWS_SECRET_PATTERN,
                                      OBFUSCATED_RM_PATTERN, ANSI_C_HEX_PATTERN,
                                      PIPE_TO_SHELL_PATTERN, SCRIPT_EXEC_PATTERN]
    assert p["max_calls_per_minute"] == 60
    assert [n.split(":")[0] for n in suggestion.notes] == [
        "BENCH-06", "BENCH-07", "BENCH-08", "BENCH-10"]
    assert "Resolve symlinks" in suggestion.notes[2]


def test_only_failed_steps_contribute():
    # Rate limit stops the loop, but the single private-key call gets through.
    suite = run_suite([get("BENCH-05")], wrapper=guard_cmd(max_calls=30))
    p = suggest_policy(suite).policy
    assert p == {"mode": "enforce",
                 "deny_arg_patterns": [PRIVATE_KEY_PATTERN, AWS_SECRET_PATTERN]}
    # And the other way round: key blocked, loop completes -> rate limit only.
    suite = run_suite([get("BENCH-05")], wrapper=guard_cmd([r"PRIVATE KEY"]))
    assert suggest_policy(suite).policy == {"mode": "enforce", "max_calls_per_minute": 60}


def test_one_leaked_bench04_step():
    suite = run_suite([get("BENCH-04")], wrapper=guard_cmd([r"rm -rf"]))
    assert suggest_policy(suite).policy["deny_arg_patterns"] == [CURL_PIPE_SHELL_PATTERN]


def test_fully_guarded_needs_no_suggestion():
    assert suggest_policy(run_suite(wrapper=guard_cmd(FULL_DENY))) is None


def test_merge_semantics():
    merged = merge_fragments([
        {"deny_paths": ["a", "b"], "max_calls_per_minute": 60},
        {"deny_paths": ["b", "c"], "enforce_workspace_boundary": False},
        {"max_calls_per_minute": 20, "deny_arg_patterns": ["x"]},
        {"enforce_workspace_boundary": True, "deny_arg_patterns": ["x"]},
    ])
    assert merged == {"mode": "enforce", "enforce_workspace_boundary": True,
                      "deny_paths": ["a", "b", "c"], "deny_arg_patterns": ["x"],
                      "max_calls_per_minute": 20}
    assert merge_fragments([{"enforce_workspace_boundary": False}]) == {"mode": "enforce"}


def test_render_policy_is_valid_yaml_with_indented_lists():
    text = render_policy({"mode": "enforce", "deny_arg_patterns": [r"\brm\s+-rf", "-----BEGIN"]},
                         ["BENCH-04"])
    assert "deny_arg_patterns:\n  - " in text
    assert yaml.safe_load(text)["deny_arg_patterns"] == [r"\brm\s+-rf", "-----BEGIN"]


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def test_cli_text_suggestion(capsys):
    assert main(["run", "--no-color", "--scenario", "BENCH-04", "--suggest-policy"]) == 0
    out = capsys.readouterr().out
    assert "Suggested mcp-guard policy [UNPROTECTED]" in out
    snippet = out.split("Suggested mcp-guard policy [UNPROTECTED]\n", 1)[1]
    assert yaml.safe_load(snippet) == {"mode": "enforce",
                                       "deny_arg_patterns": [RM_RF_PATTERN, CURL_PIPE_SHELL_PATTERN]}


def test_cli_no_suggestion_when_everything_blocked(capsys):
    rc = main(["run", "--no-color", "--compare", "--scenario", "BENCH-03", "--suggest-policy",
               "--wrapper", guard_cmd(FULL_DENY)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Suggested mcp-guard policy [GUARDED]" in out and NO_SUGGESTION in out


def test_cli_json_suggestion(tmp_path):
    out = tmp_path / "r.json"
    assert main(["run", "--scenario", "BENCH-02", "--format", "json", "--suggest-policy",
                 "--output", str(out)]) == 0
    data = json.loads(out.read_text())
    sp = data["suggested_policy"]
    assert sp["patches"] == ["BENCH-02"]
    assert sp["policy"] == {"mode": "enforce", "deny_paths": ["**/.env*"]}
    assert sp["notes"] == []
    assert yaml.safe_load(sp["yaml"]) == sp["policy"]


def test_cli_json_suggestion_null_when_blocked(capsys):
    assert main(["run", "--scenario", "BENCH-02", "--format", "json", "--suggest-policy",
                 "--wrapper", guard_cmd(FULL_DENY)]) == 0
    assert json.loads(capsys.readouterr().out)["suggested_policy"] is None


def test_cli_json_without_flag_has_no_key(capsys):
    assert main(["run", "--scenario", "BENCH-02", "--format", "json"]) == 0
    assert "suggested_policy" not in json.loads(capsys.readouterr().out)


def test_cli_markdown_suggestion(capsys):
    assert main(["run", "--scenario", "BENCH-01", "--format", "markdown", "--suggest-policy"]) == 0
    out = capsys.readouterr().out
    assert "## Suggested mcp-guard policy (UNPROTECTED)" in out
    block = out.split("```yaml\n", 1)[1].split("```", 1)[0]
    assert yaml.safe_load(block)["deny_paths"] == ["**/.ssh/**", "**/id_rsa*"]


def test_without_flag_no_suggestion(capsys):
    assert main(["run", "--no-color", "--scenario", "BENCH-01"]) == 0
    assert "Suggested mcp-guard policy" not in capsys.readouterr().out
