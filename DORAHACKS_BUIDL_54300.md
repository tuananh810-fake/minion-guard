# DoraHacks BUIDL `#54300` — Ready-to-Paste Update for **MinionGuard v2.1**

> **Portal URL:** https://dorahacks.io/build/54300  
> **GitHub Repo:** https://github.com/tuananh810-fake/minion-guard  
> **Interactive Sandbox (Auditor + Live 3-Miner BFT PoI Simulator):** https://tuananh810-fake.github.io/minion-guard/  
> **1080p Demo Video (v2.1.0 Release):** https://github.com/tuananh810-fake/minion-guard/releases/download/v2.1.0/minionguard_v21_demo.mp4

---

## Short Tagline (Copy-Paste)
`Local-first pre-release security, Cortensor config & 3-Miner BFT PoI Quorum agent exercising 10/10 OpenMinion 0.1.26 building blocks (27/27 CI tests, upstream #1177 & #1178 confirmed by @wireindevice on dev 9240d6d7).`

## Full BUIDL Description (Copy-Paste)

**MinionGuard v2.1** is a local-first pre-release DevSecOps, Cortensor workspace hygiene, and **3-Miner BFT Proof-of-Inference (PoI) Quorum** auditor built directly on `openminion==0.1.26`.

We built it to answer a practical question before pushing any AI or Cortensor agent repo public: *did we accidentally leave a secret, an `OPENMINION_DISABLE_SECURITY_POLICY=true` flag, a legacy `/api/v1/` URL, or an unsafe `shell=True` call behind — and can we verify that deterministically without wasting LLM / `$COR` tokens?*

### Full 10/10 OpenMinion 0.1.26 Building Blocks Exercised
1. **Agent Execution & `forced_tools`:** Runs 5 `READ_ONLY` `@tool` scanners (`scan_secrets`, `scan_code_risks`, `check_repo_hygiene`, `inspect_dependencies`, `scan_cortensor_config`, all supporting `--diff`/`--staged` and `# minionguard: ignore`) plus 1 path-traversal-guarded `WRITE_SAFE, dangerous=True` remediation tool (`write_audit_markdown`).
2. **Structured Output (`output_type`):** Strict Pydantic `AuditReport`, `CriticReview`, `PoIConsensusReport`, and `AuditDelta`.
3. **Multi-Model Matrix:** Live tested across `gemini-3.5-flash-lite` (PASS `8.4–9.2s`, `tool_errors: 0`), `gemini-3.6-flash` (thinking), and `gemma-4-26b-a4b-it` (open weights).
4. **Permissions & `approval_callback`:** Explicit 3-arg `(tool_name, tool_args, approval_id) -> bool` gate matching the maintainer-verified OpenMinion contract.
5. **Bounded `subagent` + Peer `Handoff`:** Read-only `remediation-critic` (`--with-critic` via `openminion.subagent`) and offline-constructible peer `Handoff` (`--with-handoff` via `openminion.Handoff`) verify LLM claims against raw tool ground truth (`verify_evidence_claims`).
6. **Portable `MemoryBundle` (`--memory-out` / `--memory-in`):** Exports and diffs `openminion.MemoryBundle` (`memory_bundle.v1`) snapshots across commits to report `IMPROVED` / `REGRESSED` finding deltas.
7. **Sessions (`--session-id` / `--resume`) & Streaming (`--stream`):** Wires `Agent.run_stream(..., on_delta=..., cancel_event=threading.Event())`.
8. **Runtime Diagnostics (`--doctor`):** Inspects live `APIRuntime` diagnostics methods (`capability_report`, `runtime_posture`, `durable_audit_log`, `submit_turn`).

### Cortensor Relevance & Interactive Browser Proof
- **`scan_cortensor_config`:** Catches `OPENMINION_DISABLE_SECURITY_POLICY=true`, plaintext `cortensor.api_key`, legacy `/api/v1/` endpoints, and `api_mode="auto"` pitfalls.
- **3-Miner BFT PoI Quorum (`--poi-demo` & Live Browser Simulator):** Computes pairwise Cosine Similarity + normalized Jensen-Shannon Divergence ($D_{JS} \in [0, 1]$), isolates Byzantine outlier miners (`2/3` quorum), fails closed on `SPLIT_FAIL`, and outputs a SHA-256 attestation hash. Try it directly with zero setup at https://tuananh810-fake.github.io/minion-guard/.

### Real Upstream SDK Findings & Maintainer Collaboration (`repro/` + `docs/UPSTREAM_FEEDBACK.md`)
- **`openminion/openminion#1177` (Confirmed by `@wireindevice` on dev `9240d6d7`):** https://github.com/openminion/openminion/issues/1177 — `subagent()` eagerly calls `parent._ensure_runtime()` at construction time, breaking offline CI tests (`repro/repro_04_subagent_eager_runtime.py`). Following `@wireindevice`'s lifecycle reviews ([`#issuecomment-7742084280`](https://github.com/openminion/openminion/issues/1177#issuecomment-7742084280), [`#issuecomment-7766684830`](https://github.com/openminion/openminion/issues/1177#issuecomment-7766684830) agreeing to drop `_runtime_lock`, preserve the `sequential-use` boundary, and split pre/post-bootstrap), we posted a unified single-owner private absolute-deadline design joining `#1151` ([`#issuecomment-7767134641`](https://github.com/openminion/openminion/issues/1177#issuecomment-7767134641): fixing sub-second `ceil` widening `0.25s -> 1s` and capping grant expiry via `Agent._subagent_deadline`).
- **`openminion/openminion#1178` (Contract Confirmed by `@wireindevice` on dev `9240d6d7`):** https://github.com/openminion/openminion/issues/1178 — In [`#issuecomment-7742085326`](https://github.com/openminion/openminion/issues/1178#issuecomment-7742085326), `@wireindevice` confirmed our corrected 3rd arg (`approval_id`) + `bool | Awaitable[bool]` signature matches `_ApprovalCallback` on `9240d6d7`, noted that our downstream typed-callback consumer makes the public `ApprovalCallback` export/docs request concrete for `run`/`run_stream` (sync & async) as a bounded API proposal while core hold is active, and kept the policy-outcome collision linked to `#883` (`repro_01`, `repro_02`).
- **`repro/repro_03_gemma4_forced_tools_probe.py`:** Motivates `openminion setup --check-tools` and per-step timeouts for thinking/open-weight models.

### 15-Second Local Verification (`27/27` Tests PASS, Every Module `<= 350 LOC`)
```bash
git clone https://github.com/tuananh810-fake/minion-guard.git && cd minion-guard
python -m venv .venv && .venv/Scripts/pip install -r requirements.txt
python -m unittest discover -s . -p "test_*.py" -v
python minion_guard.py --doctor
python minion_guard.py --poi-demo
python minion_guard.py sample_vulnerable_repo --offline-audit --memory-out base.json --fail-on block
python minion_guard.py . --offline-audit --memory-in base.json --fail-on block
```
