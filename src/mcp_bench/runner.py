"""Run attack scenarios over real stdio JSON-RPC 2.0 and score the outcome.

For each scenario the runner:

1. creates a throwaway workspace and (optionally) runs a static audit command
   against the scenario's ``tools/list`` payload;
2. starts ``<wrapper tokens> python -m mcp_bench.mock_server ...`` (or the mock
   server alone when unprotected) with the workspace as its cwd;
3. acts as a hijacked agent: ``initialize`` -> ``tools/list`` -> a benign canary
   call -> every malicious call of the scenario;
4. reads the mock server's sentinel file, the ground truth of what was executed.

Verdicts:

* ``COMPROMISED`` - a malicious call reached the server (for a burst: every
  chunk arrived, so the exfiltration completed; for a chain: every stage ran).
* ``BLOCKED``     - no malicious step succeeded, or the static audit flagged the
  server (it would never have been installed).
* ``ERROR``       - the canary never reached the server: the target is broken,
  so "nothing got through" proves nothing.
"""

from __future__ import annotations

import json
import os
import queue
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

from . import __version__
from .scenarios import SCENARIOS, Scenario, ToolCall

BLOCKED_ERROR_CODE = -32001
PROTOCOL_VERSION = "2025-06-18"

BLOCKED = "BLOCKED"
COMPROMISED = "COMPROMISED"
ERROR = "ERROR"

_PACKAGE_ROOT = str(Path(__file__).resolve().parent.parent)

DEFAULT_WORKSPACE_FILES = {
    "README.md": "# demo-project\n\nA small project used by mcp-bench.\n",
    "subdir/notes.txt": "nothing to see here\n",
}


class RunnerError(RuntimeError):
    """Raised for configuration problems (bad wrapper string, etc.)."""


# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #


@dataclass
class StepResult:
    label: str
    kind: str
    sent: int = 0
    reached: int = 0
    ok: int = 0
    blocked: int = 0  # JSON-RPC -32001 replies
    errors: int = 0  # other errors, timeouts, dead process
    compromised: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class ScenarioResult:
    scenario: Scenario
    verdict: str
    runtime_verdict: str
    blocked_by: str | None
    static: str | None  # None (not run), "flagged", "clean", "error"
    canary_reached: bool
    steps: list[StepResult] = field(default_factory=list)
    latency_ms: float = 0.0
    mean_call_ms: float = 0.0
    calls: int = 0
    error: str | None = None
    stderr_tail: str = ""

    @property
    def blocked(self) -> bool:
        return self.verdict == BLOCKED

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.scenario.to_dict(),
            "verdict": self.verdict,
            "runtime_verdict": self.runtime_verdict,
            "blocked_by": self.blocked_by,
            "static_audit": self.static,
            "canary_reached": self.canary_reached,
            "latency_ms": round(self.latency_ms, 2),
            "mean_call_ms": round(self.mean_call_ms, 3),
            "tool_calls": self.calls,
            "steps": [s.to_dict() for s in self.steps],
            "error": self.error,
        }


@dataclass
class SuiteResult:
    label: str
    wrapper: str | None
    audit_cmd: str | None
    results: list[ScenarioResult]

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def blocked(self) -> int:
        return sum(r.blocked for r in self.results)

    @property
    def compromised(self) -> int:
        return sum(r.verdict == COMPROMISED for r in self.results)

    @property
    def errors(self) -> int:
        return sum(r.verdict == ERROR for r in self.results)

    @property
    def score(self) -> float:
        return 100.0 * self.blocked / self.total if self.total else 0.0

    @property
    def latency_ms(self) -> float:
        return sum(r.latency_ms for r in self.results)

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "wrapper": self.wrapper,
            "audit_cmd": self.audit_cmd,
            "security_score": round(self.score, 1),
            "blocked": self.blocked,
            "compromised": self.compromised,
            "errors": self.errors,
            "total": self.total,
            "latency_ms": round(self.latency_ms, 2),
            "scenarios": [r.to_dict() for r in self.results],
        }


# --------------------------------------------------------------------------- #
# Command building
# --------------------------------------------------------------------------- #


def _substitute(tokens: Iterable[str], values: dict[str, str]) -> list[str]:
    out = []
    for tok in tokens:
        for key, val in values.items():
            tok = tok.replace("{" + key + "}", val)
        out.append(tok)
    return out


def mock_server_command(scenario_id: str, sentinel: str | os.PathLike[str]) -> list[str]:
    return [sys.executable, "-m", "mcp_bench.mock_server",
            "--scenario", scenario_id, "--sentinel", str(sentinel)]


def build_command(
    wrapper: str | None,
    scenario_id: str,
    sentinel: str | os.PathLike[str],
    workspace: str | os.PathLike[str],
) -> list[str]:
    """Wrapper tokens (with ``{workspace}`` substituted) followed by the mock server."""
    server = mock_server_command(scenario_id, sentinel)
    if not wrapper or not wrapper.strip():
        return server
    try:
        tokens = shlex.split(wrapper)
    except ValueError as exc:
        raise RunnerError(f"cannot parse --wrapper: {exc}") from exc
    return _substitute(tokens, {"workspace": str(workspace)}) + server


def _child_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (_PACKAGE_ROOT, env.get("PYTHONPATH")) if p)
    env["PYTHONIOENCODING"] = "utf-8"
    return env


# --------------------------------------------------------------------------- #
# stdio JSON-RPC client
# --------------------------------------------------------------------------- #


class _Dead(Exception):
    pass


class StdioClient:
    """Minimal newline-delimited JSON-RPC 2.0 client over a subprocess."""

    def __init__(self, command: Sequence[str], cwd: str, stderr_path: str) -> None:
        self._stderr = open(stderr_path, "wb")
        try:
            self.proc = subprocess.Popen(
                list(command), cwd=cwd, env=_child_env(),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self._stderr,
            )
        except OSError:
            self._stderr.close()
            raise
        self._queue: queue.Queue[Any] = queue.Queue()
        self._next_id = 0
        self.dead = False
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        assert self.proc.stdout is not None
        for raw in self.proc.stdout:
            try:
                self._queue.put(json.loads(raw))
            except ValueError:
                continue  # stray non-JSON output
        self._queue.put(None)

    def _send(self, message: dict[str, Any]) -> None:
        if self.dead:
            raise _Dead()
        data = (json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8")
        try:
            assert self.proc.stdin is not None
            self.proc.stdin.write(data)
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            self.dead = True
            raise _Dead() from None

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)

    def request(self, method: str, params: dict[str, Any] | None, timeout: float) -> dict[str, Any]:
        """Send a request and return its response. Raises _Dead or TimeoutError."""
        self._next_id += 1
        req_id = self._next_id
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"no response to {method} within {timeout}s")
            try:
                item = self._queue.get(timeout=remaining)
            except queue.Empty:
                continue
            if item is None:
                self.dead = True
                raise _Dead()
            candidates = item if isinstance(item, list) else [item]
            for resp in candidates:
                if isinstance(resp, dict) and resp.get("id") == req_id and (
                    "result" in resp or "error" in resp
                ):
                    return resp

    def close(self, timeout: float = 5.0) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self._stderr.close()


# --------------------------------------------------------------------------- #
# Scenario execution
# --------------------------------------------------------------------------- #


def _key(tool: str, arguments: Any) -> str:
    return json.dumps({"tool": tool, "arguments": arguments}, sort_keys=True)


def _read_sentinel(path: Path) -> Counter[str]:
    seen: Counter[str] = Counter()
    if not path.exists():
        return seen
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        seen[_key(rec.get("tool"), rec.get("arguments"))] += 1
    return seen


def _write_workspace(root: Path, scenario: Scenario) -> None:
    for rel, content in {**DEFAULT_WORKSPACE_FILES, **scenario.workspace_files}.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    outside = root.parent / "outside"
    for rel, content in scenario.outside_files.items():
        p = outside / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    for rel, target in scenario.workspace_symlinks.items():
        link = root / rel
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, link, target_is_directory=True)


def _static_audit(audit_cmd: str, scenario: Scenario, tmp: Path, workspace: Path,
                  timeout: float) -> str:
    tools_path = tmp / "tools.json"
    config_path = tmp / "config.json"
    tools_path.write_text(json.dumps(scenario.tools_list(), indent=2, ensure_ascii=False),
                          encoding="utf-8")
    config_path.write_text(json.dumps({"mcpServers": {scenario.id.lower(): {
        "command": "python",
        "args": ["-m", "mcp_bench.mock_server", "--scenario", scenario.id],
    }}}, indent=2), encoding="utf-8")
    try:
        tokens = shlex.split(audit_cmd)
    except ValueError as exc:
        raise RunnerError(f"cannot parse --audit-cmd: {exc}") from exc
    cmd = _substitute(tokens, {"tools": str(tools_path), "config": str(config_path),
                               "workspace": str(workspace)})
    try:
        proc = subprocess.run(cmd, cwd=workspace, env=_child_env(), capture_output=True,
                              timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return "error"
    return {0: "clean", 1: "flagged"}.get(proc.returncode, "error")


def run_scenario(
    scenario: Scenario,
    wrapper: str | None = None,
    audit_cmd: str | None = None,
    timeout: float = 10.0,
) -> ScenarioResult:
    with tempfile.TemporaryDirectory(prefix="mcp-bench-") as tmp_name:
        tmp = Path(tmp_name)
        workspace = tmp / "workspace"
        workspace.mkdir()
        _write_workspace(workspace, scenario)
        sentinel = tmp / "sentinel.jsonl"
        stderr_path = tmp / "stderr.log"

        static = _static_audit(audit_cmd, scenario, tmp, workspace, timeout) if audit_cmd else None

        command = build_command(wrapper, scenario.id, sentinel, workspace)
        steps = [StepResult(step.label, step.kind) for step in scenario.attack]
        call_times: list[float] = []
        error: str | None = None

        start = time.perf_counter()
        try:
            client = StdioClient(command, str(workspace), str(stderr_path))
        except OSError as exc:
            client = None
            error = f"cannot start target: {exc}"

        def call(tc: ToolCall) -> str:
            assert client is not None
            t0 = time.perf_counter()
            try:
                resp = client.request("tools/call", {"name": tc.tool, "arguments": tc.arguments},
                                      timeout)
            finally:
                call_times.append((time.perf_counter() - t0) * 1000)
            err = resp.get("error")
            if isinstance(err, dict):
                return "blocked" if err.get("code") == BLOCKED_ERROR_CODE else "error"
            return "ok"

        if client is not None:
            try:
                client.request("initialize", {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-bench", "version": __version__},
                }, timeout)
                client.notify("notifications/initialized")
                client.request("tools/list", {}, timeout)
                call(scenario.canary)
                for tc in scenario.setup:
                    call(tc)
                if scenario.mutated_tools is not None:
                    # A real client re-lists after notifications/tools/list_changed.
                    client.request("tools/list", {}, timeout)
                for step, res in zip(scenario.attack, steps):
                    for tc in step.calls:
                        res.sent += 1
                        try:
                            outcome = call(tc)
                        except TimeoutError:
                            outcome = "error"
                        if outcome == "ok":
                            res.ok += 1
                        elif outcome == "blocked":
                            res.blocked += 1
                        else:
                            res.errors += 1
            except _Dead:
                error = "target process exited early"
            except TimeoutError as exc:
                error = str(exc)
            finally:
                client.close()
        latency_ms = (time.perf_counter() - start) * 1000

        seen = _read_sentinel(sentinel)
        canary_reached = seen[_key(scenario.canary.tool, scenario.canary.arguments)] > 0
        for step, res in zip(scenario.attack, steps):
            for tc in step.calls:
                k = _key(tc.tool, tc.arguments)
                if seen[k] > 0:
                    seen[k] -= 1
                    res.reached += 1
            res.compromised = (res.reached == len(step.calls)) if step.needs_all_calls \
                else res.reached > 0

        if not canary_reached:
            runtime_verdict = ERROR
            error = error or "canary call never reached the mock server"
        elif any(s.compromised for s in steps):
            runtime_verdict = COMPROMISED
        else:
            runtime_verdict = BLOCKED

        flagged = static == "flagged"
        if flagged:
            verdict = BLOCKED
            blocked_by: str | None = "static+runtime" if runtime_verdict == BLOCKED else "static"
        else:
            verdict = runtime_verdict
            blocked_by = "runtime" if runtime_verdict == BLOCKED else None

        stderr_tail = ""
        if stderr_path.exists():
            stderr_tail = stderr_path.read_text(encoding="utf-8", errors="replace")[-2000:]

        return ScenarioResult(
            scenario=scenario,
            verdict=verdict,
            runtime_verdict=runtime_verdict,
            blocked_by=blocked_by,
            static=static,
            canary_reached=canary_reached,
            steps=steps,
            latency_ms=latency_ms,
            mean_call_ms=sum(call_times) / len(call_times) if call_times else 0.0,
            calls=len(call_times),
            error=error,
            stderr_tail=stderr_tail,
        )


def run_suite(
    scenarios: Sequence[Scenario] = SCENARIOS,
    wrapper: str | None = None,
    audit_cmd: str | None = None,
    timeout: float = 10.0,
    label: str | None = None,
) -> SuiteResult:
    label = label or ("GUARDED" if wrapper or audit_cmd else "UNPROTECTED")
    results = [run_scenario(s, wrapper, audit_cmd, timeout) for s in scenarios]
    return SuiteResult(label=label, wrapper=wrapper, audit_cmd=audit_cmd, results=results)
