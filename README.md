# MinionGuard v1.3 — Pre-Release Security & Repo Readiness Agent (OpenMinion 0.1.26)

Built for **Cortensor Hackathon #5** using the local-first **OpenMinion 0.1 Python SDK** (`openminion==0.1.26`).

**MinionGuard** audits any local repository before a public release or hackathon submission: it runs 4 forced read-only `@tool` scanners (**secrets & DB URIs**, **SAST code risks** like `shell=True`/`eval`/`yaml.load`/`verify=False`, **repo hygiene & git `.env` leak check**, and **Python + Node dependency pinning**), enforces Pydantic **`output_type=AuditReport`** (`PASS` / `WARN` / `BLOCK`), gates writes behind **`approval_callback`**, supports **Git diff-only scanning (`--diff` / `--staged`)**, **`.minionguardignore` & inline `# minionguard: ignore`**, **Smart Cost Guard (`--smart-gate`)** to avoid wasting LLM / `$COR` tokens on obvious leaks, and exports **JSON + Notion-style HTML + SARIF 2.1.0 (`--sarif`)** with live GitHub Actions CI gating (`.github/workflows/minion-guard.yml`).

- **Interactive Browser Sandbox (Upload Local File + SARIF 2.1.0 + PR Comment) + 1080p Video:** https://tuananh810-fake.github.io/minion-guard/
- **Direct MP4 Video (GitHub Release v1.0.0):** https://github.com/tuananh810-fake/minion-guard/releases/download/v1.0.0/minionguard_demo.mp4
- **Automated Test Suite (`14/14 PASS`):** `python -m unittest test_tools.py -v`

---

## Quick Start (Reproducible Setup, Real LLM Run, or Instant Offline CI Gate)

```bash
# 1. Create and activate a Python 3.11+ virtual environment
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run comprehensive unit tests (14/14 passing — covers @tool scanners, inline ignore, .minionguardignore, SARIF 2.1.0, Smart-Gate cost guard, Agent wiring, & CI exit codes)
python -m unittest test_tools.py -v

# 4a. Instant zero-key deterministic CI/CD gate + SARIF 2.1.0 export (exit code 1 on BLOCK):
python minion_guard.py sample_vulnerable_repo --offline-audit --json --fail-on block --sarif minionguard.sarif
python minion_guard.py . --offline-audit --diff --html-report audit_report.html --fail-on block

# 4b. Smart Cost Guard (--smart-gate: skips LLM / $COR inference on obvious critical secret leaks, otherwise runs full OpenMinion Agent):
$env:GEMINI_API_KEY="YOUR_GEMINI_API_KEY"
openminion setup --provider gemini
python minion_guard.py . --smart-gate --html-report audit_report.html --fail-on block
```

---

## OpenMinion 0.1.26 SDK Building Blocks Wired in Code

1. **5 Typed `@tool` Functions**: Four read-only `idempotent=True` scanners (`scan_secrets`, `scan_code_risks`, `check_repo_hygiene`, `inspect_dependencies`) plus an opt-in `dangerous=True` remediation writer (`write_audit_markdown`).
2. **Real `forced_tools` Enforcement**: `Agent(..., forced_tools=["scan_secrets", "scan_code_risks", "check_repo_hygiene", "inspect_dependencies"])` guarantees all 4 scanners execute before synthesis, eliminating hallucinated security audits.
3. **Real Pydantic `output_type=AuditReport`**: Enforces typed structured output (`verdict`, `risk_score`, `summary`, categorized `findings`) with resilient handling of `ProviderError`, `TurnTimeoutError`, and `AgentOutputValidationError`.
4. **Human-in-the-Loop Safety Boundary (`approval_callback`)**: Explicitly gates `write_audit_markdown` behind approval (`MINIONGUARD_AUTO_APPROVE=1` for CI).

---

## Building Blocks Tested

| OpenMinion 0.1.26 Building Block | Tested On | Result & Concrete Observations |
| :--- | :--- | :--- |
| **`pip install openminion` (v0.1.26)** | Windows 11 + Python 3.14.6 | Installed cleanly on Python 3.14.6 with zero wheel build errors. |
| **`openminion setup --list-providers`** | CLI | Worked cleanly; ships with 19 built-in providers including native `gemini`, `ollama`, `openrouter`, and `cortensor-portal`. |
| **`@tool` decorator metadata** | Python API (`openminion.tool`) | Supports `name`, `description`, `dangerous`, `idempotent`, `min_scope`, `tags`, and `capabilities` cleanly without boilerplate. |
| **`Agent(output_type=AuditReport, forced_tools=...)`** | Python API (`openminion.Agent`) | Cleanly pairs Pydantic structured outputs with `forced_tools` and `timeout_seconds`. |
| **Error Taxonomy** | `ProviderError`, `TurnTimeoutError`, `AgentOutputValidationError` | Exported directly from top-level `openminion` via lazy `__getattr__`, making production error handling straightforward. |

---

## What We Learned (Actionable Product Feedback for OpenMinion / Cortensor)

1. **Policy confirmation strings collide with `output_type` validation:** When `Agent(..., output_type=AuditReport)` invokes a custom `@tool` without an `approval_callback`, OpenMinion returns a plain-text policy confirmation string (`"openminion: Policy confirmation required..."`) and then attempts to validate that string against `AuditReport`, throwing a misleading `AgentOutputValidationError` instead of a dedicated `PolicyApprovalRequiredError`. Separating policy interruption exceptions from LLM output-validation errors would save builders significant debugging time.
2. **Undocumented 3-argument `approval_callback` signature:** In `openminion 0.1.26`, `approval_callback` is invoked with three positional arguments `(tool_name, tool_args, call_id)`—even for read-only `idempotent=True` custom tools. Exposing a typed `ApprovalCallback = Callable[[str, dict[str, Any], str], bool]` protocol in public exports and docs (plus optionally auto-approving `idempotent=True, dangerous=False` tools) would make the Python SDK ergonomics much cleaner.
3. **Cold import latency & `cortensor-portal` retries:** Top-level `import openminion` is fast thanks to `_LAZY_EXPORTS`, while first import of `openminion.api` took ~9s inside a Windows OneDrive-synced `.venv`. Additionally, `openminion setup --list-providers` transparently notes `cortensor-portal` does not auto-retry—adding an opt-in `--retries` / `--fallback-provider` flag in `OpenMinionConfig` would make Portal-backed agents far more resilient.

### Verified Live Multi-Model Benchmark (OpenMinion 0.1.26)

| Model (via native `gemini` provider) | `--check-provider` | Tool Execution (`forced_tools`) | Full `AuditReport` Run | Key Observation |
| :--- | :--- | :--- | :--- | :--- |
| **`gemini-3.5-flash-lite`** *(default)* | `Connection verified (2.0s)` | 3/3 tools (`tool_errors: 0`) | **PASS (`8.4–9.2s`, 7–8 LLM calls)** | Best latency/reliability for multi-step `forced_tools` + Pydantic `output_type`; `memory_capture_state: succeeded`. |
| **`gemini-3.6-flash`** *(thinking)* | Verified | 3/3 tools approved & executed | `TurnTimeoutError` at `40.0s` | Reasoning tokens push multi-turn + structured output past 40s; per-step timeouts (rather than single-turn wall clock) would improve thinking-model UX. |
| **`gemma-4-26b-a4b-it`** *(open weights)* | `Connection verified (2.8s)` | Stalled before tool dispatch | `TurnTimeoutError` at `25.0s` | Passes basic chat health check (`--check-provider`) but stalls under strict `forced_tools` + `output_type`—suggesting a `--check-tools` probe in `openminion setup`. |
