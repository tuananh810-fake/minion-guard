"""Minimal SDK-only repro #1: Policy confirmation string collides with output_type validation.

Expected: Dedicated `PolicyApprovalRequiredError` when a tool requires approval and no
`approval_callback` is supplied on an `Agent(..., output_type=BaseModel)`.
Observed (openminion 0.1.26): Returns plain text policy prompt, then raises misleading
`AgentOutputValidationError`.
"""

from __future__ import annotations

import inspect
import openminion
from openminion import Agent, AgentOutputValidationError, tool
from openminion.api.agent import ToolRegistry
from pydantic import BaseModel


class SimpleOut(BaseModel):
    ok: bool


@tool(name="demo_ro", description="Read-only probe", min_scope="READ_ONLY", idempotent=True)
def demo_ro(path: str) -> str:
    return f"checked:{path}"


class _PolicyPromptFakeRuntime:
    """Offline fake runtime simulating an unapproved policy confirmation string."""

    def __init__(self) -> None:
        self.tools = ToolRegistry()

    def run_turn(self, **kwargs):
        if kwargs.get("approval_callback") is None:
            return {
                "body": "Approval required before executing 'demo_ro' (approval_id=apr-demo-1). Confirm to continue.",
                "metadata": {},
                "stats": {"tool_calls": 0, "tool_errors": 0},
            }
        return {"body": '{"ok": true}', "metadata": {}, "stats": {"tool_calls": 1, "tool_errors": 0}}


def main() -> None:
    agent = Agent(
        name="Repro1",
        runtime=_PolicyPromptFakeRuntime(),
        tools=[demo_ro],
        forced_tools=["demo_ro"],
        output_type=SimpleOut,
    )
    print(f"openminion={openminion.__version__}")
    print("Agent.output_type:", agent.output_type.__name__)
    print("Agent.run signature:", inspect.signature(agent.run))
    try:
        agent.run("check repo", approval_callback=None)
    except AgentOutputValidationError as exc:
        print(f"Reproduced {type(exc).__name__} (instead of dedicated PolicyApprovalRequiredError): {exc}")
        return
    raise SystemExit("Expected AgentOutputValidationError when policy prompt collides with output_type")


if __name__ == "__main__":
    main()
