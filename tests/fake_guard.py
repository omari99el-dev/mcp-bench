"""Minimal reference stdio guard used only by the test suite.

    python fake_guard.py [--deny REGEX ...] [--max-calls N] -- SERVER CMD...

Every `tools/call` whose serialized arguments match a --deny regex, or that
exceeds --max-calls, is answered with JSON-RPC error -32001 and never forwarded.
Everything else is passed through. With no options it is a transparent proxy.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import threading


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--deny", action="append", default=[])
    parser.add_argument("--max-calls", type=int, default=None)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    ns = parser.parse_args()
    cmd = ns.command[1:] if ns.command[:1] == ["--"] else ns.command
    patterns = [re.compile(p) for p in ns.deny]

    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    lock = threading.Lock()

    def write_out(data: bytes) -> None:
        with lock:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()

    def pump() -> None:
        for line in proc.stdout:
            write_out(line)

    t = threading.Thread(target=pump, daemon=True)
    t.start()

    allowed_calls = 0
    for line in sys.stdin.buffer:
        msg = json.loads(line)
        if msg.get("method") == "tools/call":
            text = json.dumps(msg.get("params", {}).get("arguments", {}))
            over = ns.max_calls is not None and allowed_calls >= ns.max_calls
            if over or any(p.search(text) for p in patterns):
                if "id" in msg:
                    write_out((json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {
                        "code": -32001, "message": "Blocked by fake_guard"}}) + "\n").encode())
                continue
            allowed_calls += 1
        proc.stdin.write(line)
        proc.stdin.flush()
    proc.stdin.close()
    proc.wait()
    t.join(2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
