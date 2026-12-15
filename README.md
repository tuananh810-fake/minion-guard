# MinionGuard v2.0 — Modular Pre-Release Security, Cortensor Config & PoI Quorum Agent (OpenMinion 0.1.26)

Built for **Cortensor Hackathon #5** using the local-first **OpenMinion 0.1 Python SDK** (`openminion==0.1.26`).

**MinionGuard v2.0** protects AI/Web3 repositories and Cortensor agent workspaces before public release:
- **Modular Python Architecture (`minionguard/`, every module ≤ 280 LOC):** Cleanly separated `models.py`, `scanners.py`, `cortensor_tools.py`, `agent_runtime.py`, `reporters.py`, and `cli.py` (with backward-compatible `minion_guard.py` entrypoint).
- **5 Forced `READ_ONLY` `@tool` Scanners + 1 `WRITE_SAFE` Approval-Gated Remediation Tool:**
  1. `scan_secrets` (API keys, DB URIs, PEM keys, inline redaction, `--diff` / `--staged`, `.minionguardignore`, `# minionguard: ignore`)
  2. `scan_code_risks` (SAST for `shell=True`, `eval`/`exec`, unsafe `yaml.load`, TLS `verify=False`)
  3. `check_repo_hygiene` (`README`, `LICENSE`, `.gitignore`, git-tracked `.env` detection)
  4. `inspect_dependencies` (Python `requirements.txt` / `pyproject.toml` + Node `package.json` pinning)
  5. `scan_cortensor_config` (**New in v2.0:** catches `OPENMINION_DISABLE_SECURITY_POLICY=true`, plaintext `cortensor.api_key`, legacy `/api/v1/` URLs, and `api_mode="auto"` routing pitfalls)
  6. `write_audit_markdown` (`min_scope="WRITE_SAFE", dangerous=True`, gated by `approval_callback`)
- **3-Miner BFT Proof-of-Inference (PoI) Quorum Engine (`--poi-demo` / `verify_poi_quorum`):** Computes pairwise Cosine Similarity + normalized **Jensen-Shannon Divergence ($D_{JS} \in [0, 1]$)**, isolates Byzantine outlier miners (`2/3` quorum), fails closed on `SPLIT_FAIL`, and emits a SHA-256 attestation hash.
- **Read-Only `remediation-critic` Subagent (`--with-critic`) & Session Continuity (`--session-id` / `--resume`):** Uses real `openminion.subagent(...)` with `output_type=CriticReview` to cross-check primary `AuditReport` claims against raw tool ground truth (`verify_evidence_claims`), catching hallucinated findings before release.
- **Smart Cost Guard (`--smart-gate`), Runtime Diagnostics (`--doctor`), & SARIF 2.1.0 CI Gate:** Short-circuits obvious critical leaks with `0` LLM / `$COR` tokens, exports JSON + Notion-style HTML + SARIF 2.1.0 (`--sarif`), and gates PRs via `.github/workflows/minion-guard.yml`.

- **Interactive Browser Sandbox + 1080p Video:** https://tuananh810-fake.github.io/minion-guard/
- **Direct 1080p MP4 Video (v2.0.0 Release):** https://github.com/tuananh810-fake/minion-guard/releases/download/v2.0.0/minionguard_v20_demo.mp4
- **Automated Test Suite (`18/18 PASS`):** `python -m unittest test_tools.py -v`
- **Standalone SDK Bug Repros (`repro/`, 4 scripts) & Filed Upstream Issues:**
  - [`openminion/openminion#1177`](https://github.com/openminion/openminion/issues/1177) — `subagent()` eagerly calls `parent._ensure_runtime()` at build time, breaking offline CI tests
  - [`openminion/openminion#1178`](https://github.com/openminion/openminion/issues/1178) — policy confirmation string raises `AgentOutputValidationError` with `output_type`; `ApprovalCallback` not exported
  - Full engineering write-up: [`docs/UPSTREAM_FEEDBACK.md`](./docs/UPSTREAM_FEEDBACK.md)

---

## Quick Start (1-Command Verification, Diagnostics, PoI Quorum, or Full Agent Run)

```bash
# 1. Create and activate Python 3.11+ venv & install pinned dependencies
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate
pip install -r requirements.txt

# 2. Run full automated test suite (18/18 PASS)
python -m unittest test_tools.py -v

# 3. Inspect live OpenMinion 0.1.26 SDK & APIRuntime diagnostics
python minion_guard.py --doctor

# 4. Run 3-Miner BFT Proof-of-Inference (PoI) Quorum check (isolates Byzantine outlier)
python minion_guard.py --poi-demo

# 5. Instant zero-key deterministic CI/CD gate + SARIF 2.1.0 export
python minion_guard.py sample_vulnerable_repo --offline-audit --json --fail-on block --sarif minionguard.sarif
python minion_guard.py . --offline-audit --fail-on block

# 6. Full OpenMinion Agent + Critic Subagent + Session Continuity + Smart Cost Guard
$env:GEMINI_API_KEY="YOUR_GEMINI_API_KEY"
openminion setup --provider gemini
python minion_guard.py . --smart-gate --with-critic --session-id release-audit-1 --html-report audit_report.html --fail-on block
```

---

## OpenMinion 0.1.26 Building Blocks Tested (8/10 Covered)

| OpenMinion 0.1.26 Building Block | How MinionGuard v2.0 Uses / Tests It | Observed Status |
|---|---|---|
| **1. Agent Execution & `forced_tools`** | `Agent(..., forced_tools=[5 read-only scanners], timeout_seconds=...)` | PASS (`gemini-3.5-flash-lite`: 8.4–9.2s, `tool_errors: 0`) |
| **2. Structured Output (`output_type`)** | Strict Pydantic `AuditReport`, `CriticReview`, `PoIConsensusReport` | PASS (with fallback guard against policy-string collision) |
| **3. Models & Provider Matrix** | Live tested `gemini-3.5-flash-lite`, `gemini-3.6-flash`, `gemma-4-26b-a4b-it`, and `--list-providers` (`cortensor-portal`) | Mixed — documented in Benchmark table + `repro/repro_03` |
| **4. Tools & Scope Separation** | 7 typed `@tool` functions with explicit `min_scope="READ_ONLY"` vs `"WRITE_SAFE"`, `idempotent`, `dangerous`, `tags` | PASS |
| **5. Permissions & `approval_callback`** | Explicit 3-arg `(tool_name, tool_args, call_id)` gate blocking `write_audit_markdown` unless `MINIONGUARD_AUTO_APPROVE=1` | Works, but arity is undocumented (`repro/repro_02`) |
| **6. Delegation (`subagent`)** | Bounded read-only `subagent(parent, name="remediation-critic", output_type=CriticReview, memory_posture="none")` | PASS (`test_build_agent_and_critic_subagent_wiring`) |
| **7. Sessions & `resume=True`** | Explicit `--session-id` and `--resume` forwarded into `Agent(..., session_id=...)` and `agent.run(..., resume=...)` | PASS |
| **8. Diagnostics (`APIRuntime` / `doctor`)** | Live runtime capability inspection (`--doctor`) checking `APIRuntime` diagnostics methods (`capability_report`, `runtime_posture`, `durable_audit_log`, `submit_turn`) | PASS |

---

## What We Learned (4 Reproducible SDK Findings — See `repro/` & `docs/UPSTREAM_FEEDBACK.md`)

1. **Policy confirmation strings collide with `output_type` validation (`repro/repro_01_policy_output_collision.py`):** When `Agent(..., output_type=BaseModel)` triggers policy confirmation without `approval_callback`, OpenMinion returns a plain-text prompt and feeds it into Pydantic validation, raising a misleading `AgentOutputValidationError` instead of a dedicated `PolicyApprovalRequiredError`.
2. **Undocumented 3-argument `approval_callback` signature (`repro/repro_02_approval_callback_arity.py`):** `approval_callback` is invoked with `(tool_name, tool_args, call_id)` even for `min_scope="READ_ONLY", idempotent=True, dangerous=False` tools, while `ApprovalCallback` is not exported in `openminion._LAZY_EXPORTS`.
3. **Need `openminion setup --check-tools` + per-step timeouts (`repro/repro_03_gemma4_forced_tools_probe.py`):** `gemma-4-26b-a4b-it` passes `--check-provider` (`2.8s`) but stalls on strict `forced_tools` + `output_type`; `gemini-3.6-flash` thinking runs exceed single-turn wall-clock timeout (`40s`); and `cortensor-portal` lacks built-in `--retries` / `--fallback-provider`.
4. **`subagent()` eagerly bootstraps `APIRuntime` at construction (`openminion/api/handoff.py:295`):** Unlike `Agent(...)`, which lazily defers `_ensure_runtime()` until `.run()`, `subagent(parent, ...)` immediately triggers provider bootstrap at construction time, raising `ProviderError` in offline CI unit tests without live API keys. Deferring `_ensure_runtime()` until `.run()` makes delegation graphs cleanly unit-testable offline.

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
| 5 Forced `@tool` Scanners + SARIF 2.1.0 + Smart Cost Guard + CI Gate | **100% Live & Tested** | Verified via `18/18` unit tests and GitHub Actions CI. |
| OpenMinion `Agent` + `subagent` Critic + `session_id`/`resume` + `--doctor` | **100% Live SDK Wiring** | Tested against installed `openminion==0.1.26`. Live LLM execution requires user's API key (`GEMINI_API_KEY` or configured OpenMinion provider). |
| 3-Miner BFT PoI Consensus Engine (`--poi-demo` / `verify_poi_quorum`) | **Deterministic Math Engine Live** | Computes real Cosine Similarity + Jensen-Shannon Divergence + SHA-256 attestation over miner JSON payloads; does not hardcode live Cortensor Portal API keys. |
| `repro/` SDK Bug Suite (4 scripts) & Upstream Issues (`#1177`, `#1178`) | **100% Live & Verified** | Executes directly against installed `openminion==0.1.26` with zero paid API calls; issues filed directly on `openminion/openminion`. |
