# Upstream OpenMinion 0.1.26 Filed Issues & Maintainer Dialogue (`openminion/openminion`)

Four concrete SDK findings were discovered and reproduced while building **MinionGuard v2.1** on `openminion==0.1.26` (Python 3.14.6 on Windows 11 + Python 3.12 on Ubuntu CI). Minimal standalone repro scripts live in `repro/`, and the top defects were filed upstream with active maintainer review:

- **Filed Issue #1177 (CONFIRMED by maintainer `@wireindevice` on dev `9240d6d7`):** https://github.com/openminion/openminion/issues/1177
  - *Maintainer confirmation & lifecycle review:* https://github.com/openminion/openminion/issues/1177#issuecomment-7734732164 and https://github.com/openminion/openminion/issues/1177#issuecomment-7742084280
  - *Revised bounded proposal (preserving owned/injected reuse, `_runtime_lock`, delayed `#1151` deadlines):* https://github.com/openminion/openminion/issues/1177#issuecomment-7743751885
- **Filed Issue #1178 (CONFIRMED contract & concrete typed-callback proposal by `@wireindevice` on dev `9240d6d7`; outcome collision linked to `#883`):** https://github.com/openminion/openminion/issues/1178
  - *Maintainer confirmation (`approval_id` + `bool | Awaitable[bool]` & concrete export request):* https://github.com/openminion/openminion/issues/1178#issuecomment-7742085326

---

## Finding 1 — `subagent()` Eagerly Bootstraps `APIRuntime` at Construction Time (`#1177` — Confirmed)
- **Repro:** `python repro/repro_04_subagent_eager_runtime.py`
- **Observed (`openminion/api/handoff.py:295`):** Unlike `Agent(...)` (and `Handoff(...)`), which defer `_ensure_runtime()` until `.run()` / `.run_stream()`, `subagent(parent, ...)` immediately invokes `parent._ensure_runtime()` during construction, raising `ConfigManagerError` / `ProviderError` in offline CI tests.
- **Maintainer Status:** Confirmed on dev commit `9240d6d7` by `@wireindevice` (`#7734732164`, `#7742084280`); brain/core remains on hold while design review tracks bounded lifecycle constraints.
- **Revised Bounded Lifecycle Proposal (`#7743751885`):** Keep all synchronous validation eager (`has_delegated_ancestor`, `memory_posture`, `_bounded_timeout_seconds` / `#1151` `deadline_iso`, `SubagentRunContext`), preserve existing owned/injected `Agent.close()` reuse semantics (no permanent `_closed` flag), delegate `child._ensure_runtime()` via `_parent_runtime_owner` guarded by a per-Agent `_runtime_lock` for concurrent sibling first-use and clean failure propagation, and re-evaluate `#1151` `deadline_iso` at `_run_once()` entry across both `run()` and `run_stream()`.

## Finding 2 — Export Public `ApprovalCallback` Alias & Document `(tool_name, tool_args, approval_id)` (`#1178` — Confirmed)
- **Repro:** `python repro/repro_02_approval_callback_arity.py`
- **Observed:** `openminion.api.agent._ApprovalCallback` is `Callable[[str, dict[str, Any], str], bool | Awaitable[bool]]` (3rd arg is `approval_id`), but is not re-exported in `openminion._LAZY_EXPORTS`. Downstream typed callers of `Agent.run` / `Agent.run_stream` must either import a private symbol or hand-write the alias.
- **Maintainer Status (`#7742085326`):** `@wireindevice` confirmed on dev `9240d6d7` that `approval_id` + `bool | Awaitable[bool]` matches `_ApprovalCallback`, validated reusing `#883` + explicit read-only confirmation, and noted that our downstream typed-callback consumer makes the separate export/docs request concrete for `run`/`run_stream` (sync & async) as a bounded API proposal while core hold is active.

## Finding 3 — Policy Confirmation String Collides with `output_type` Validation (Tracked Upstream in `#883`)
- **Repro:** `python repro/repro_01_policy_output_collision.py`
- **Observed:** When `Agent(..., output_type=AuditReport)` triggers policy confirmation without `approval_callback`, the confirmation prompt text is coerced into `output_type.model_validate_json(...)`, raising `AgentOutputValidationError`. MinionGuard installs an explicit 3-arg `approval_callback` and a deterministic fallback guard.

## Finding 4 — Need `openminion setup --check-tools` & Per-Step Timeouts for Thinking / Open-Weight Models
- **Repro:** `python repro/repro_03_gemma4_forced_tools_probe.py`
- **Observed:**
  - `gemma-4-26b-a4b-it` passes `--check-provider` (`2.8s`) but stalls on strict `forced_tools` + `output_type` until `TurnTimeoutError` (`25s`).
  - `gemini-3.6-flash` (thinking) executes all tools cleanly (`tool_errors: 0`) but hits single-turn wall-clock `TurnTimeoutError` at `40s`.
- **Proposed Fix:** Add `openminion setup --check-tools` (1 trivial `@tool` + Pydantic schema round-trip) and a `step_timeout_seconds` option distinct from total `timeout_seconds`, plus opt-in `--retries` / `--fallback-provider` for `cortensor-portal`.
