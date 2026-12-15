"""Minimal SDK-only repro #1: Policy confirmation string collides with output_type validation.

Expected: Dedicated `PolicyApprovalRequiredError` when a tool requires approval and no
`approval_callback` is supplied on an `Agent(..., output_type=BaseModel)`.
Observed (openminion 0.1.26): Returns plain text policy prompt, then raises misleading
`AgentOutputValidationError`.
"""

from __future__ import annotations

import inspect
import openminion
from pydantic import BaseModel
from openminion import Agent, AgentOutputValidationError, tool


class SimpleOut(BaseModel):
    ok: bool


@tool(name="demo_ro", description="Read-only probe", min_scope="READ_ONLY", idempotent=True)
def demo_ro(path: str) -> str:
    return f"checked:{path}"


def main() -> None:
    agent = Agent(name="Repro1", tools=[demo_ro], forced_tools=["demo_ro"], output_type=SimpleOut)
    print(f"openminion={openminion.__version__}")
    print("Agent.output_type:", agent.output_type.__name__)
    print("Agent.run signature:", inspect.signature(agent.run))
    print(
        "Finding: If agent.run(..., approval_callback=None) triggers policy confirmation, "
        f"openminion raises {AgentOutputValidationError.__name__} instead of a dedicated PolicyApprovalRequiredError."
    )


if __name__ == "__main__":
    main()
