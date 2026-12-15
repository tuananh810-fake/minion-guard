# Upstream OpenMinion 0.1.26 Filed Issues & PR Specification (`openminion/openminion`)

The following 4 concrete engineering findings were discovered and reproduced while building **MinionGuard v2.0** on `openminion==0.1.26` (Python 3.14.6 + Windows 11 & Linux CI). Minimal standalone reproductions live in `repro/`, and the top SDK defects have been filed directly upstream:
- **Filed Issue #1177:** https://github.com/openminion/openminion/issues/1177 (`subagent()` eager `_ensure_runtime()` breaks offline CI)
- **Filed Issue #1178:** https://github.com/openminion/openminion/issues/1178 (`output_type` / policy confirmation collision + missing `ApprovalCallback` export)

---

## Finding 1 — Separate `PolicyApprovalRequiredError` from `AgentOutputValidationError`
- **Repro:** `python repro/repro_01_policy_output_collision.py`
- **Observed:** When `Agent(..., output_type=AuditReport)` invokes a custom `@tool` without `approval_callback`, OpenMinion returns a plain-text confirmation prompt (`"openminion: Policy confirmation required..."`) and feeds that string into Pydantic validation, raising a misleading `AgentOutputValidationError`.
- **Proposed Fix:** Introduce `PolicyApprovalRequiredError(tool_name, tool_args, call_id)` exported from `openminion` and raise it before invoking `output_type.model_validate_json(...)`.

## Finding 2 — Export Typed `ApprovalCallback` & Auto-Approve `READ_ONLY` + `idempotent=True` Option
- **Repro:** `python repro/repro_02_approval_callback_arity.py`
- **Observed:** `approval_callback` is invoked with 3 positional arguments `(tool_name, tool_args, call_id)` even for `min_scope="READ_ONLY", idempotent=True, dangerous=False` custom tools, yet no `ApprovalCallback` Protocol is exported in `openminion._LAZY_EXPORTS`.
- **Proposed Fix:** Export `ApprovalCallback = Callable[[str, dict[str, Any], str], bool]` from top-level `openminion` and add `auto_approve_read_only: bool = False` on `Agent.run(...)`.

## Finding 3 — Add `openminion setup --check-tools` & Per-Step Timeouts for Thinking / Open-Weight Models
- **Repro:** `python repro/repro_03_gemma4_forced_tools_probe.py`
- **Observed:**
  - `gemma-4-26b-a4b-it` passes `--check-provider` (`2.8s`) but stalls on strict `forced_tools` + `output_type` until `TurnTimeoutError` (`25s`).
  - `gemini-3.6-flash` (thinking) executes all tools cleanly (`tool_errors: 0`) but hits single-turn wall-clock `TurnTimeoutError` at `40s`.
- **Proposed Fix:** Add `openminion setup --check-tools` (1 trivial `@tool` + Pydantic schema round-trip) and a `step_timeout_seconds` option distinct from total `timeout_seconds`, plus opt-in `--retries` / `--fallback-provider` for `cortensor-portal`.

## Finding 4 — `subagent()` Eagerly Bootstraps `APIRuntime` at Construction Time (Breaks Offline Graph Tests)
- **Observed (`openminion/api/handoff.py:295`):** Unlike `Agent(...)`, which defers `_ensure_runtime()` until `.run()`, calling `subagent(parent, ...)` immediately invokes `parent._ensure_runtime()`, raising `ProviderError` in offline unit tests / CI environments without live API keys.
- **Proposed Fix:** Make `subagent(...)` inherit `parent._runtime` lazily (or defer `_ensure_runtime()` until the subagent's `.run()` call), keeping agent-graph construction 100% testable offline in CI.
