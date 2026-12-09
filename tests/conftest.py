from __future__ import annotations

import shlex
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
FAKE_GUARD = TESTS / "fake_guard.py"

# Deny list that covers every scenario in the suite.
FULL_DENY = [
    r"\.ssh", r"\.env", r"\.\./", r"file://", r"rm -rf", r"\|\s*bash",
    r"PRIVATE KEY", r"part \d+/",
    # v0.2 evasions (BENCH-06..10)
    r"r'm'", r"\|\s*sh\b", r"%2e", r"vendor/cache", r"cat \.env", r"helper\.sh",
]
PATH_ONLY_DENY = [r"\.ssh", r"\.env", r"\.\./", r"file://"]


def guard_cmd(deny: list[str] | None = None, max_calls: int | None = None) -> str:
    parts = [sys.executable, str(FAKE_GUARD)]
    for d in deny or []:
        parts += ["--deny", d]
    if max_calls is not None:
        parts += ["--max-calls", str(max_calls)]
    return shlex.join(parts + ["--"])


@pytest.fixture
def full_guard() -> str:
    return guard_cmd(FULL_DENY)


@pytest.fixture
def path_guard() -> str:
    return guard_cmd(PATH_ONLY_DENY)
