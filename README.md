# MinionGuard v2.1 — Pre-Release Security, Cortensor Config & 3-Miner BFT PoI Quorum Agent (OpenMinion 0.1.26)

Built for **Cortensor Hackathon #5** on `openminion==0.1.26` — exercising **all 10/10 OpenMinion 0.1.26 building blocks** with **27/27 automated tests**, **4 standalone SDK bug repros**, and **maintainer-confirmed upstream collaboration** (`openminion/openminion#1177` & `#1178` verified on dev `9240d6d7` by `@wireindevice`).

- **Live Interactive Sandbox (Auditor + Live 3-Miner BFT PoI Simulator + 1080p Video):** https://tuananh810-fake.github.io/minion-guard/
- **Direct 1080p Walkthrough MP4 (v2.1.0 Release):** https://github.com/tuananh810-fake/minion-guard/releases/download/v2.1.0/minionguard_v21_demo.mp4
- **Automated Test Suite (`27/27 PASS` + GitHub Actions CI):** `python -m unittest discover -s . -p "test_*.py" -v`
- **Filed Upstream Issues & Maintainer Dialogue (`docs/UPSTREAM_FEEDBACK.md`):**
  - [`openminion/openminion#1177`](https://github.com/openminion/openminion/issues/1177) — **Confirmed on dev `9240d6d7`** by `@wireindevice` ([initial confirmation](https://github.com/openminion/openminion/issues/1177#issuecomment-7734732164), [lifecycle review](https://github.com/openminion/openminion/issues/1177#issuecomment-7742084280)): `subagent()` eagerly calls `parent._ensure_runtime()` at construction. `@wireindevice` agreed to drop `_runtime_lock`, keep the explicit `sequential-use` boundary, and split pre/post-bootstrap ([`#issuecomment-7766684830`](https://github.com/openminion/openminion/issues/1177#issuecomment-7766684830)); we posted a single unified private absolute-deadline design joining `#1151` ([`#issuecomment-7767134641`](https://github.com/openminion/openminion/issues/1177#issuecomment-7767134641): eliminating sub-second `ceil` widening `0.25s -> 1s` and capping grant expiry via `Agent._subagent_deadline`).
  - [`openminion/openminion#1178`](https://github.com/openminion/openminion/issues/1178) — **Contract confirmed on dev `9240d6d7`** by `@wireindevice` ([`#issuecomment-7742085326`](https://github.com/openminion/openminion/issues/1178#issuecomment-7742085326)): verified 3rd arg `approval_id` + `bool | Awaitable[bool]` matches `_ApprovalCallback`, acknowledged the concrete downstream typed-callback export/docs proposal for `run`/`run_stream` (sync & async) while brain/core hold is active, and kept policy-outcome collision linked to `#883`.

---

## Architecture (`openminion==0.1.26` — 10/10 Building Blocks)

```mermaid
flowchart LR
    REPO["Target Repo or Git Diff"] --> SCANNERS["5 Forced READ_ONLY Scanners (forced_tools): Secrets, SAST, Hygiene, Deps, Cortensor Config"]
    SCANNERS --> GATE{"Smart Cost Guard / Offline CI Gate ($0.00)"}
    GATE -->|"Structured AuditReport + 3-arg approval_callback"| CRITIC["remediation-critic subagent / Peer Handoff (verify_evidence_claims)"]
    CRITIC -->|"write_audit_markdown (WRITE_SAFE)"| MEM["OpenMinion MemoryBundle Delta (memory_bundle.v1 + SARIF 2.1.0)"]
    GATE -->|"Zero-LLM Fast Path"| MEM
    MEM --> POI["3-Miner BFT PoI Quorum (Pairwise Cosine + JSD + Outlier Isolation)"]
    POI -->|"2/3 Agreement -> SHA-256 Attestation"| PASS["PASS / BLOCK Verdict"]
    POI -->|"3-Way Disagreement"| FAIL["Fail-Closed SPLIT_FAIL"]
```

---

## Quick Start (15-Second Verification)

```bash
# 1. Create venv & install pinned dependencies
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate
pip install -r requirements.txt

# 2. Run full automated suite (27/27 PASS — includes anti-monolith <=350 LOC & version parity gates)
python -m unittest discover -s . -p "test_*.py" -v

# 3. Inspect live OpenMinion 0.1.26 SDK & APIRuntime diagnostics
python minion_guard.py --doctor

# 4. Run 3-Miner BFT Proof-of-Inference (PoI) Quorum check (Cosine + JSD + Byzantine outlier isolation)
python minion_guard.py --poi-demo

# 5. Deterministic zero-cost CI gate + OpenMinion MemoryBundle delta tracking + SARIF 2.1.0
python minion_guard.py sample_vulnerable_repo --offline-audit --memory-out baseline.json --sarif minionguard.sarif --fail-on block
python minion_guard.py . --offline-audit --memory-in baseline.json --fail-on block

# 6. Full OpenMinion Agent + Streaming + Peer Handoff + Critic Subagent + Session Continuity
$env:GEMINI_API_KEY="YOUR_GEMINI_API_KEY"
openminion setup --provider gemini
python minion_guard.py . --smart-gate --stream --with-handoff --with-critic --session-id release-audit-1 --html-report audit_report.html --fail-on block
```

---

## OpenMinion 0.1.26 Building Blocks Tested (10/10 Covered)

| # | OpenMinion 0.1.26 Building Block | How MinionGuard v2.1 Uses / Tests It | Observed Status |
|---:|---|---|---|
| 1 | **Agent Execution & `forced_tools`** | `Agent(..., forced_tools=[5 read-only scanners], timeout_seconds=...)` | PASS (`gemini-3.5-flash-lite`: 8.4–9.2s, `tool_errors: 0`) |
| 2 | **Structured Output (`output_type`)** | Strict Pydantic `AuditReport`, `CriticReview`, `PoIConsensusReport`, `AuditDelta` | PASS (with fallback guard for `#883` policy-string collision) |
| 3 | **Models & Provider Matrix** | Live tested `gemini-3.5-flash-lite`, `gemini-3.6-flash`, `gemma-4-26b-a4b-it`, and `--list-providers` (`cortensor-portal`) | Documented in Benchmark table + `repro/repro_03` |
| 4 | **Tools & Scope Separation** | 7 typed `@tool` functions separating `min_scope="READ_ONLY"` (idempotent) vs `WRITE_SAFE` (`dangerous=True`, path-traversal guarded) | PASS |
| 5 | **Permissions & `approval_callback`** | Explicit 3-arg `(tool_name, tool_args, approval_id) -> bool` gate blocking `write_audit_markdown` unless `MINIONGUARD_AUTO_APPROVE=1` | PASS (contract verified with `@wireindevice` in `#1178`) |
| 6 | **Bounded Delegation (`subagent`)** | Read-only `subagent(parent, name="remediation-critic", output_type=CriticReview, memory_posture="none")` checking claims via `verify_evidence_claims` | PASS (`#1177` eager bootstrap confirmed upstream) |
| 7 | **Peer Delegation (`Handoff`)** | Offline-constructible `Handoff(target=remediation-critic-peer, name="transfer_to_remediation_critic")` via `--with-handoff` | PASS (`test_peer_handoff_agent_constructs_offline_without_api_keys`) |
| 8 | **Portable Memory (`MemoryBundle`)** | Serializes/loads `openminion.MemoryBundle` (`memory_bundle.v1`) via `--memory-out` / `--memory-in` to compute `AuditDelta` (`IMPROVED` / `REGRESSED`) | PASS (`test_memory_bundle_roundtrip_and_delta_tracking`) |
| 9 | **Sessions, `resume=True` & Streaming (`run_stream`)** | Explicit `--session-id`, `--resume`, and `--stream` (`Agent.run_stream(..., on_delta=..., cancel_event=threading.Event())`) | PASS (`test_cli_stream_flag_dispatches_agent_run_stream_with_cancel_event`) |
| 10 | **Diagnostics (`APIRuntime` / `--doctor`)** | Live capability probe (`--doctor`) reporting `APIRuntime` diagnostics methods (`capability_report`, `runtime_posture`, `durable_audit_log`, `submit_turn`) | PASS |

---

## Key SDK Findings & Reproducible Evidence (`repro/` & `docs/UPSTREAM_FEEDBACK.md`)

1. **Confirmed Bug (`#1177` — `repro/repro_04_subagent_eager_runtime.py`):** `subagent(parent, ...)` eagerly calls `parent._ensure_runtime()` at construction time (`openminion/api/handoff.py:295`), breaking offline CI tests even though `Agent(...)` and `Handoff(...)` construct lazily. Confirmed on dev `9240d6d7` by `@wireindevice` ([`#7742084280`](https://github.com/openminion/openminion/issues/1177#issuecomment-7742084280)); maintainer agreed on dropping `_runtime_lock`, keeping the `sequential-use` boundary, and splitting pre/post-bootstrap ([`#7766684830`](https://github.com/openminion/openminion/issues/1177#issuecomment-7766684830)), and we proposed a unified private `Agent._subagent_deadline` path joining `#1151` ([`#7767134641`](https://github.com/openminion/openminion/issues/1177#issuecomment-7767134641): no sub-second `ceil` widening `0.25s -> 1s`, grant expiry capped to absolute deadline).
2. **Confirmed Public Typing Proposal (`#1178` — `repro/repro_02_approval_callback_arity.py`):** `openminion.api.agent._ApprovalCallback` (`Callable[[str, dict[str, Any], str], bool | Awaitable[bool]]`, 3rd arg `approval_id`) is private and missing from `_LAZY_EXPORTS`. Maintainer `@wireindevice` confirmed on dev `9240d6d7` ([`#7742085326`](https://github.com/openminion/openminion/issues/1178#issuecomment-7742085326)) that the corrected contract matches `_ApprovalCallback` and that the downstream typed-callback consumer makes the public export/docs request concrete while core hold is active.
3. **Policy Confirmation vs `output_type` Collision (`repro/repro_01_policy_output_collision.py`, tracked in `#883`):** Plain-text policy prompts are passed into Pydantic `output_type` validation, raising `AgentOutputValidationError` unless an explicit `approval_callback` is installed.
4. **Provider Tool-Readiness Probe (`repro/repro_03_gemma4_forced_tools_probe.py`):** `gemma-4-26b-a4b-it` passes `--check-provider` (`2.8s`) but stalls on strict `forced_tools` + `output_type`, motivating `openminion setup --check-tools` and per-step timeouts.

### Verified Live Multi-Model Benchmark (OpenMinion 0.1.26)

| Model (via native `gemini` provider) | `--check-provider` | Tool Execution (`forced_tools`) | Full `AuditReport` Run | Key Observation |
| :--- | :--- | :--- | :--- | :--- |
| **`gemini-3.5-flash-lite`** *(default)* | `Connection verified (2.0s)` | 100% (`tool_errors: 0`) | **PASS (`8.4–9.2s`)** | Best latency/reliability for multi-step `forced_tools` + Pydantic `output_type`. |
| **`gemini-3.6-flash`** *(thinking)* | Verified | Approved & executed | `TurnTimeoutError` at `40.0s` | Per-step timeouts (vs. single-turn wall clock) would prevent thinking-model timeouts. |
| **`gemma-4-26b-a4b-it`** *(open weights)* | `Connection verified (2.8s)` | Stalled before dispatch | `TurnTimeoutError` at `25.0s` | Motivates `openminion setup --check-tools`. |

---

## What Actually Runs & Known Limits

| Component | Status | Notes |
|---|---|---|
| 5 Forced `@tool` Scanners (`--diff`/`--staged`) + SARIF 2.1.0 + Smart Cost Guard + CI Gate | **100% Live & Tested** | Verified via `27/27` unit tests (`<= 350 LOC` per module) and GitHub Actions CI. |
| OpenMinion `Agent`, `subagent`, `Handoff`, `MemoryBundle`, `run_stream`, `session_id`/`resume`, `--doctor` | **100% Live SDK Wiring** | Tested directly against installed `openminion==0.1.26`. Live LLM calls require user's API key (`GEMINI_API_KEY` or configured OpenMinion provider). |
| 3-Miner BFT PoI Consensus Engine (CLI `--poi-demo` + Browser Playground on GitHub Pages) | **Deterministic Math Engine Live** | Computes real Cosine Similarity, normalized Jensen-Shannon Divergence, Byzantine outlier isolation & SHA-256 attestation over miner JSON payloads; does not hardcode live Cortensor Portal API keys. |
| `repro/` SDK Suite (4 scripts) & Upstream Issues (`#1177`, `#1178`) | **100% Live & Maintainer-Confirmed** | Runs zero-cost in CI; `#1177` & `#1178` verified on dev `9240d6d7` by `@wireindevice` (`#7742084280`, `#7742085326`). |
