# DoraHacks BUIDL `#54300` — Ready-to-Paste Update for **MinionGuard v2.0**

> **Portal URL:** https://dorahacks.io/build/54300  
> **GitHub Repo:** https://github.com/tuananh810-fake/minion-guard  
> **Interactive Sandbox:** https://tuananh810-fake.github.io/minion-guard/  
> **1080p Demo Video (v2.0.0):** https://github.com/tuananh810-fake/minion-guard/releases/download/v2.0.0/minionguard_v20_demo.mp4

---

## Short Tagline (Copy-Paste)
`Modular pre-release DevSecOps, Cortensor Config & 3-Miner BFT PoI Quorum agent built on OpenMinion 0.1.26 (8/10 SDK blocks, 18/18 tests, 2 upstream SDK bug issues filed).`

## Full BUIDL Description (Copy-Paste)

**MinionGuard v2.0** is a local-first pre-release security, Cortensor workspace hygiene, and **3-Miner BFT Proof-of-Inference (PoI) Quorum** auditor built directly on `openminion==0.1.26`.

### What's New in v2.0 (Upgraded from v1.2)
1. **Clean Modular Architecture (`minionguard/`, every module ≤ 280 LOC):** Refactored from a single-file prototype into 6 focused modules (`models.py`, `scanners.py`, `cortensor_tools.py`, `agent_runtime.py`, `reporters.py`, `cli.py`) with **`18/18` automated unit tests PASS** and GitHub Actions CI.
2. **8/10 OpenMinion 0.1.26 Building Blocks Tested in Production Code:**
   - **Agent Execution + `forced_tools`:** 5 `READ_ONLY` scanners (`scan_secrets`, `scan_code_risks`, `check_repo_hygiene`, `inspect_dependencies`, `scan_cortensor_config`) + 1 `WRITE_SAFE, dangerous=True` remediation tool (`write_audit_markdown`).
   - **Structured Output (`output_type`):** Strict Pydantic `AuditReport`, `CriticReview`, and `PoIConsensusReport`.
   - **Subagent Delegation (`openminion.subagent`):** Read-only `remediation-critic` subagent (`--with-critic`) that cross-checks LLM claims against deterministic ground-truth tool output via `verify_evidence_claims`.
   - **Sessions & Resume:** `--session-id` and `--resume` forwarded directly into `Agent` and `agent.run(...)`.
   - **Runtime Diagnostics (`--doctor`):** Live `APIRuntime` capability & posture probe.
   - **Multi-Model Benchmark:** Verified live across `gemini-3.5-flash-lite` (PASS `8.4–9.2s`), `gemini-3.6-flash` (thinking), and `gemma-4-26b-a4b-it` (open weights).
3. **Cortensor-Native Security & 3-Miner BFT PoI Consensus:**
   - `scan_cortensor_config` catches plaintext `cortensor.api_key`, `OPENMINION_DISABLE_SECURITY_POLICY=true`, legacy `/api/v1/` endpoints, and `api_mode="auto"` routing traps.
   - `verify_poi_quorum` (`--poi-demo`) computes pairwise Cosine Similarity + normalized Jensen-Shannon Divergence ($D_{JS}$), isolates Byzantine outlier miners (`2/3` quorum), fails closed on `SPLIT_FAIL`, and emits a SHA-256 attestation hash.
4. **2 Live Upstream Bug Issues Filed on `openminion/openminion` + 4 Standalone Repro Scripts (`repro/`):**
   - **Issue #1177:** https://github.com/openminion/openminion/issues/1177 — `subagent()` eagerly calls `parent._ensure_runtime()` at build time (`openminion/api/handoff.py:295`), breaking offline CI unit tests.
   - **Issue #1178:** https://github.com/openminion/openminion/issues/1178 — Policy confirmation string collides with `Agent(output_type=BaseModel)` raising misleading `AgentOutputValidationError`, and `ApprovalCallback` is missing from `_LAZY_EXPORTS`.
   - Plus `repro/repro_03_gemma4_forced_tools_probe.py` motivating `openminion setup --check-tools` and per-step timeouts.

### Instant 15-Second Verification
```bash
git clone https://github.com/tuananh810-fake/minion-guard.git && cd minion-guard
python -m venv .venv && .venv/Scripts/pip install -r requirements.txt
python -m unittest test_tools.py -v          # 18/18 PASS
python minion_guard.py --doctor              # Live OpenMinion 0.1.26 APIRuntime diagnostics
python minion_guard.py --poi-demo            # 3-Miner BFT PoI Quorum (Cosine + JSD + SHA-256)
python minion_guard.py . --offline-audit --fail-on block  # PASS 0/100
```
