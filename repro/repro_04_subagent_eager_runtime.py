"""Minimal SDK-only repro #4: subagent() eagerly calls parent._ensure_runtime() at build time.

Expected: Like `Agent(...)`, constructing a `subagent(parent, ...)` should defer
provider/runtime initialization until `.run()` so agent graphs can be constructed
and unit-tested offline in CI without live API keys.
Observed (openminion 0.1.26, openminion/api/handoff.py:295): `subagent()` calls
`parent._ensure_runtime()` eagerly during construction and raises `ProviderError`.
"""

from __future__ import annotations

import os
import tempfile
import openminion
from openminion import Agent, subagent


def main() -> None:
    print(f"openminion={openminion.__version__}")
    with tempfile.TemporaryDirectory() as empty_home:
        # Simulate fresh CI environment with no configured provider keys
        os.environ["OPENMINION_HOME"] = empty_home
        os.environ["HOME"] = empty_home
        os.environ["USERPROFILE"] = empty_home
        for k in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENMINION_API_KEY"):
            os.environ.pop(k, None)

        parent = Agent(name="Parent", instructions="Parent agent", model="gemini-3.6-flash")
        print("1. Agent(...) constructed cleanly offline without runtime init.")
        try:
            subagent(
                parent,
                name="child-critic",
                instructions="Read-only critic",
                timeout_seconds=30,
                memory_posture="none",
            )
            print("2. subagent(...) constructed cleanly offline (FIXED).")
        except Exception as exc:
            print(
                f"2. subagent(...) raised eagerly at construction time: "
                f"{type(exc).__name__}: {exc}"
            )


if __name__ == "__main__":
    main()
