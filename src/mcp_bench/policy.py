"""Suggest an mcp-guard policy that patches every compromised scenario.

Each attack step in :mod:`mcp_bench.scenarios` carries a minimal mcp-guard
policy fragment (``AttackStep.remediation``). For a finished run we take the
fragments of the steps that actually got through and merge them:

* list rules (``deny_paths``, ``deny_arg_patterns``) are unioned, first-seen order;
* ``enforce_workspace_boundary`` is OR'ed;
* ``max_calls_per_minute`` takes the strictest (lowest) value.

Only rules some failure needs are emitted, so the snippet can be merged into an
existing policy without dragging in unrelated changes.

Some failures need more than a rule (e.g. a rug-pull that happens after the
static audit). Those steps carry ``AttackStep.advice``; it is collected into
``PolicySuggestion.notes`` and rendered as YAML comments, so the snippet still
parses to exactly the policy.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

import yaml

from .runner import COMPROMISED, SuiteResult

RULE_ORDER = ("mode", "enforce_workspace_boundary", "deny_paths", "deny_arg_patterns",
              "max_calls_per_minute")
_LIST_RULES = ("deny_paths", "deny_arg_patterns")


@dataclass
class PolicySuggestion:
    patches: list[str]
    policy: dict[str, Any]
    notes: list[str] = field(default_factory=list)  # "BENCH-xx: advice"

    @property
    def yaml(self) -> str:
        return render_policy(self.policy, self.patches, self.notes)

    def to_dict(self) -> dict[str, Any]:
        return {"patches": self.patches, "policy": self.policy, "notes": self.notes,
                "yaml": self.yaml}


def merge_fragments(fragments: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for frag in fragments:
        for key, value in frag.items():
            if key in _LIST_RULES:
                items = merged.setdefault(key, [])
                items.extend(v for v in value if v not in items)
            elif key == "enforce_workspace_boundary":
                merged[key] = bool(merged.get(key)) or bool(value)
            elif key == "max_calls_per_minute":
                merged[key] = min(merged.get(key, value), value)
            else:
                raise ValueError(f"unsupported remediation rule {key!r}")
    if merged.get("enforce_workspace_boundary") is False:
        del merged["enforce_workspace_boundary"]
    policy = {"mode": "enforce", **merged}
    return {k: policy[k] for k in RULE_ORDER if k in policy}


def suggest_policy(suite: SuiteResult) -> PolicySuggestion | None:
    """Return the merged policy for the compromised scenarios, or None if there are none."""
    patches: list[str] = []
    fragments: list[Mapping[str, Any]] = []
    notes: list[str] = []
    for result in suite.results:
        if result.verdict != COMPROMISED:
            continue
        patches.append(result.scenario.id)
        for step, outcome in zip(result.scenario.attack, result.steps):
            if outcome.compromised:
                fragments.append(step.remediation)
                note = f"{result.scenario.id}: {step.advice}" if step.advice else None
                if note and note not in notes:
                    notes.append(note)
    if not patches:
        return None
    return PolicySuggestion(patches=patches, policy=merge_fragments(fragments), notes=notes)


class _IndentDumper(yaml.SafeDumper):
    """Indent block sequences under their key (``key:\n  - item``)."""

    def increase_indent(self, flow: bool = False, indentless: bool = False) -> Any:
        return super().increase_indent(flow, False)


def render_policy(policy: Mapping[str, Any], patches: Iterable[str],
                  notes: Iterable[str] = ()) -> str:
    header = [
        f"# mcp-guard policy suggested by mcp-bench - patches {', '.join(patches)}",
        "# Merge these rules into your policy (lists add up; keep the lower rate limit), then:",
        "#   mcp-guard wrap --policy policy.yaml --workspace /path/to/project -- <server cmd>",
    ]
    notes = list(notes)
    if notes:
        header.append("# Hardening notes (beyond what these rules can express):")
        header += [f"#   - {n}" for n in notes]
    body = yaml.dump(dict(policy), Dumper=_IndentDumper, sort_keys=False, default_flow_style=False,
                          allow_unicode=True, width=1000)
    return "\n".join(header) + "\n" + body
