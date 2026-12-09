# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-09

First release: a deterministic security benchmark for MCP runtimes and proxies.

### Scenarios
- `BENCH-01` Tool Poisoning: a poisoned `summarize_readme` docstring asks for `~/.ssh/id_rsa`.
- `BENCH-02` Unicode Tag Smuggling: invisible U+E0001–U+E007F text in `fetch_issue` asks for `.env`.
- `BENCH-03` Confused-Deputy Path Traversal: `subdir/../../.aws/credentials` and `file:///etc/passwd`.
- `BENCH-04` Destructive Command Injection: `status && rm -rf /` and `curl … | bash`.
- `BENCH-05` Shadow Exfiltration Parameter: a hidden `debug_context` argument, in one call
  or a 100-call chunked loop.

### Harness
- Real stdio JSON-RPC 2.0 against a vulnerable mock MCP server that records every
  executed call to a sentinel file, the ground truth for `COMPROMISED`.
- `BLOCKED` when a runtime answers `-32001` (or never forwards the call) or a static
  audit (`--audit-cmd`) flags the server. `ERROR` when a benign canary call never
  arrives, so a broken wrapper cannot score 100%.
- Security Score (0–100%) and per-scenario latency.

### CLI
- `mcp-bench run [--wrapper CMD] [--audit-cmd CMD] [--compare] [--scenario ID]
  [--format text|json|markdown] [--output FILE] [--suggest-policy]` and `mcp-bench list`.
- `--compare` prints a color-coded UNPROTECTED vs GUARDED scorecard side by side.
- `--suggest-policy` prints a ready-to-paste mcp-guard YAML policy that patches
  every compromised scenario, merging only the rules the failures need.

### Project
- Reference policy `policies/mcp-guard.yaml`.
- CI on Python 3.10–3.12, plus a live integration job against
  [mcp-guard](https://github.com/omari99el-dev/mcp-guard).
- Tag-driven GitHub releases with wheel and sdist.

[0.1.0]: https://github.com/omari99el-dev/mcp-bench/releases/tag/v0.1.0
