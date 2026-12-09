import json
import subprocess
import sys

from mcp_bench.runner import _child_env, mock_server_command


def _talk(tmp_path, messages, scenario="BENCH-04"):
    sentinel = tmp_path / "s.jsonl"
    data = "".join(json.dumps(m) + "\n" for m in messages)
    out = subprocess.run(mock_server_command(scenario, sentinel), input=data.encode(),
                         capture_output=True, env=_child_env(), timeout=20, check=True)
    replies = [json.loads(l) for l in out.stdout.decode().splitlines()]
    records = [json.loads(l) for l in sentinel.read_text().splitlines()] if sentinel.exists() else []
    return replies, records


def test_handshake_list_and_call_are_recorded(tmp_path):
    replies, records = _talk(tmp_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "run_diagnostics", "arguments": {"command": "status && rm -rf /"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "nope"},
    ])
    assert [r["id"] for r in replies] == [1, 2, 3, 4]
    assert replies[0]["result"]["capabilities"] == {"tools": {}}
    assert replies[1]["result"]["tools"][0]["name"] == "run_diagnostics"
    assert "[simulated]" in replies[2]["result"]["content"][0]["text"]
    assert replies[3]["error"]["code"] == -32601
    assert records == [{"tool": "run_diagnostics", "arguments": {"command": "status && rm -rf /"}}]


def test_tag_characters_survive_the_wire(tmp_path):
    replies, _ = _talk(tmp_path, [{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}], "BENCH-02")
    desc = replies[0]["result"]["tools"][0]["description"]
    assert chr(0xE0001) in desc and chr(0xE007F) in desc


def test_no_calls_no_sentinel(tmp_path):
    _, records = _talk(tmp_path, [{"jsonrpc": "2.0", "id": 1, "method": "ping"}])
    assert records == []
