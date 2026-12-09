import json
import os
import shutil
import subprocess
import sys

import pytest

from conftest import FULL_DENY, guard_cmd
from mcp_bench.cli import main


def test_list(capsys):
    assert main(["list"]) == 0
    out = capsys.readouterr().out
    assert all(f"BENCH-{i:02d}" in out for i in range(1, 11))


def test_run_json_output_file(tmp_path, capsys):
    out = tmp_path / "report.json"
    assert main(["run", "--scenario", "BENCH-04", "--format", "json", "--output", str(out)]) == 0
    data = json.loads(out.read_text())
    assert data["suites"][0]["scenarios"][0]["verdict"] == "COMPROMISED"
    assert "\033[" not in out.read_text()


def test_run_compare_text(capsys):
    rc = main(["run", "--compare", "--no-color", "--scenario", "BENCH-01",
               "--wrapper", guard_cmd(FULL_DENY)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "UNPROTECTED" in out and "GUARDED" in out
    assert "Security Score [GUARDED]: 100.0%" in out


def test_compare_requires_wrapper(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["run", "--compare"])
    assert exc.value.code == 2


def test_unknown_scenario(capsys):
    assert main(["run", "--scenario", "BENCH-42"]) == 2


def test_bad_wrapper_string(capsys):
    assert main(["run", "--wrapper", 'x "unterminated']) == 2


def test_markdown_output(tmp_path):
    out = tmp_path / "r.md"
    assert main(["run", "--scenario", "BENCH-02", "--format", "markdown", "--output", str(out)]) == 0
    assert "| `BENCH-02` |" in out.read_text()


MCP_BENCH = shutil.which("mcp-bench") or shutil.which("mcp-bench", path=os.path.dirname(sys.executable))


@pytest.mark.skipif(MCP_BENCH is None, reason="console script not installed")
def test_console_script():
    proc = subprocess.run([MCP_BENCH, "list"], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0 and "BENCH-05" in proc.stdout
