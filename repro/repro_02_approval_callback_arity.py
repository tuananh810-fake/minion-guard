"""Minimal SDK-only repro #2: Undocumented 3-argument approval_callback arity on idempotent tools.

Expected: Publicly exported `ApprovalCallback = Callable[[str, dict[str, Any], str], bool]` type
and optional auto-approval for `min_scope='READ_ONLY', idempotent=True, dangerous=False` tools.
Observed (openminion 0.1.26): `approval_callback` is invoked with 3 positional args
`(tool_name, tool_args, call_id)` even for read-only idempotent custom tools, and no public
`ApprovalCallback` protocol is exported in `openminion._LAZY_EXPORTS`.
"""

from __future__ import annotations

import openminion


def main() -> None:
    exports = sorted(getattr(openminion, "_LAZY_EXPORTS", {}).keys())
    print(f"openminion={openminion.__version__}")
    print("Public lazy exports:", exports)
    print("ApprovalCallback exported?:", "ApprovalCallback" in exports)
    print("Expected callback signature: (tool_name: str, tool_args: dict[str, Any], call_id: str) -> bool")


if __name__ == "__main__":
    main()
