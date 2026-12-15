"""Minimal SDK-only repro #2: Public typing gap for _ApprovalCallback on OpenMinion 0.1.26.

Maintainer-confirmed contract (openminion/openminion#1178):
  _ApprovalCallback = Callable[[str, dict[str, Any], str], bool | Awaitable[bool]]
  where the 3rd positional argument is `approval_id: str` (not tool_call_id).

Observed (openminion 0.1.26): `_ApprovalCallback` is private to `openminion.api.agent`
and not exported in `openminion._LAZY_EXPORTS`, so downstream typed callers of
`Agent.run(..., approval_callback=...)` / `Agent.run_stream(..., approval_callback=...)`
cannot import the official alias from top-level `openminion`.
"""

from __future__ import annotations

import openminion
from openminion.api import agent as api_agent


def main() -> None:
    exports = sorted(getattr(openminion, "_LAZY_EXPORTS", {}).keys())
    internal_alias = getattr(api_agent, "_ApprovalCallback", None)
    print(f"openminion={openminion.__version__}")
    print("Public lazy exports:", exports)
    print("ApprovalCallback exported at top-level?:", "ApprovalCallback" in exports)
    print("Internal openminion.api.agent._ApprovalCallback:", internal_alias)
    print("Bridge signature: (tool_name: str, tool_args: dict[str, Any], approval_id: str) -> bool | Awaitable[bool]")


if __name__ == "__main__":
    main()
