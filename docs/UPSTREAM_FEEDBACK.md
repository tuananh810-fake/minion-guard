# Upstream OpenMinion 0.1.26 Filed Issues & Maintainer Dialogue (`openminion/openminion`)

Four concrete SDK findings were discovered and reproduced while building **MinionGuard v2.1** on `openminion==0.1.26` (Python 3.14.6 on Windows 11 + Python 3.12 on Ubuntu CI). Minimal standalone repro scripts live in `repro/`, and the top defects were filed upstream with active maintainer review:

- **Filed Issue #1177 (CONFIRMED by maintainer `@wireindevice` on dev `9240d6d7`):** https://github.com/openminion/openminion/issues/1177
  - *Maintainer confirmation & lifecycle reviews:* https://github.com/openminion/openminion/issues/1177#issuecomment-7734732164, https://github.com/openminion/openminion/issues/1177#issuecomment-7742084280, and https://github.com/openminion/openminion/issues/1177#issuecomment-7766684830 (agreed to drop `_runtime_lock`, preserve `sequential-use`, and split pre/post-bootstrap)
  - *Unified `#1151` private absolute-deadline proposal (`Agent._subagent_deadline`, sub-second `0.25s` no-`ceil` clamp & grant expiry cap):* https://github.com/openminion/openminion/issues/1177#issuecomment-7767134641
- **Filed Issue #1178 (CONFIRMED contract & concrete typed-callback proposal by `@wireindevice` on dev `9240d6d7`; outcome collision linked to `#883`):** https://github.com/openminion/openminion/issues/1178
  - *Maintainer confirmation (`approval_id` + `bool | Awaitable[bool]` & concrete export request):* https://github.com/openminion/openminion/issues/1178#issuecomment-7742085326

---

## Finding 1 — `subagent()` Eagerly Bootstraps `APIRuntime` at Construction Time (`#1177` — Confirmed)
- **Repro:** `python repro/repro_04_subagent_eager_runtime.py`
- **Observed (`openminion/api/handoff.py:295`):** Unlike `Agent(...)` (and `Handoff(...)`), which defer `_ensure_runtime()` until `.run()` / `.run_stream()`, `subagent(parent, ...)` immediately invokes `parent._ensure_runtime()` during construction, raising `ConfigManagerError` / `ProviderError` in offline CI tests.
- **Maintainer Status:** Confirmed on dev commit `9240d6d7` by `@wireindevice` (`#7734732164`, `#7742084280`, `#7766684830`); maintainer agreed on dropping `_runtime_lock`, keeping the explicit `sequential-use` boundary, and separating pre-bootstrap vs. post-bootstrap validation while `brain/core` remains held.
- **Unified `#1151` Absolute-Deadline Proposal (`#7767134641`):** Keep all synchronous validation eager (`has_delegated_ancestor`, `memory_posture`, `deadline_iso` parse), preserve owned/injected `Agent.close()` reuse semantics (no `_closed` flag, no `_runtime_lock`), delegate `child._ensure_runtime()` via `_parent_runtime_owner`, and join `#1151`'s single private UTC carrier `Agent._subagent_deadline` across pre/post-bootstrap admission, repeated/nested child runs, float `payload["timeout_seconds"]` (fixing `_bounded_timeout_seconds` `ceil` widening `0.25s -> 1s`), and `materialize_subagent_run_context` grant `expires_at` capping with outer `finally:` revocation.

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
