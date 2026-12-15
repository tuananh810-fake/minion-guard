"""Minimal SDK-only repro #3: Need `--check-tools` probe for open-weight models (Gemma 4).

Observed (openminion 0.1.26): `gemma-4-26b-a4b-it` passes basic chat health check
(`openminion setup --check-provider` in 2.8s), but stalls under strict `forced_tools` +
Pydantic `output_type` until `TurnTimeoutError`. A dedicated `--check-tools` readiness probe
would catch tool-calling incompatibility during setup before production runs.
"""

from __future__ import annotations

import openminion
from openminion import APIRuntime


def main() -> None:
    diag_methods = [m for m in dir(APIRuntime) if "tool" in m or "capab" in m]
    print(f"openminion={openminion.__version__}")
    print("APIRuntime tool/capability inspection methods:", sorted(diag_methods))
    print("Recommendation: Add `openminion setup --check-tools` executing 1 trivial @tool + output_type round-trip.")


if __name__ == "__main__":
    main()
