# MinionGuard — Pre-Release Security & Repo Readiness Agent (OpenMinion 0.1.26)

Built for **Cortensor Hackathon #5** using the local-first **OpenMinion 0.1 Python SDK** (`openminion==0.1.26`).

**MinionGuard** audits any local repository before a public release or hackathon submission: it scans for leaked API keys/private keys, verifies open-source repo hygiene (`README`, `LICENSE`, `.gitignore` `.env` protection), checks dependency pinning, and returns a validated structured **`AuditReport`** (`PASS` / `WARN` / `BLOCK`) with optional human-approved remediation writes and Notion-style HTML reporting (`--html-report`).

- **Live Demo & 1080p Walkthrough Video:** https://tuananh810-fake.github.io/minion-guard/
- **Direct MP4 Video (GitHub Release v1.0.0):** https://github.com/tuananh810-fake/minion-guard/releases/download/v1.0.0/minionguard_demo.mp4
- **Before/After Demo (`.\run_demo.ps1`):** Audits `sample_vulnerable_repo/` (`BLOCK | Risk 95/100`) then the clean repo `.` (`PASS | Risk 0/100` + `audit_report.html`).

---

## Quick Start (Reproducible Setup & Real Model-Backed Run)

```bash
# 1. Create and activate a Python 3.11+ virtual environment
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure a real LLM provider (e.g., Gemini, OpenRouter, Ollama, or Cortensor Portal)
# Example with Gemini (free tier via Google AI Studio):
$env:GEMINI_API_KEY="YOUR_GEMINI_API_KEY"
openminion setup --provider gemini

# 4. Run offline unit tests for all @tool functions & schema
python -m unittest test_tools.py -v

# 5. Run a real model-backed audit on any local directory
python minion_guard.py .
```

---

## OpenMinion SDK Workflow

1. **Tool Registration (`@tool`)**: Defines three read-only, `idempotent=True` inspection tools (`scan_secrets`, `check_repo_hygiene`, `inspect_dependencies`) plus an opt-in `dangerous=True` remediation tool (`write_audit_markdown`).
2. **Deterministic Tool Enforcement (`forced_tools`)**: Forces `scan_secrets` and `check_repo_hygiene` to run before the agent synthesizes its final verdict, preventing hallucinated security audits.
3. **Structured Output (`output_type=AuditReport`)**: Enforces strict Pydantic validation (`verdict`, `risk_score`, categorized `findings`) and handles `AgentOutputValidationError`, `TurnTimeoutError`, and `ProviderError` cleanly.
4. **Safety Boundary (`approval_callback`)**: Gates file-writing actions behind explicit approval when `--write-report` is enabled.

---

## Building Blocks Tested

| OpenMinion 0.1.26 Building Block | Tested On | Result & Concrete Observations |
| :--- | :--- | :--- |
| **`pip install openminion` (v0.1.26)** | Windows 11 + Python 3.14.6 | Installed cleanly on Python 3.14.6 with zero wheel build errors. |
| **`openminion setup --list-providers`** | CLI | Worked cleanly; ships with 19 built-in providers including native `gemini` (`generativelanguage.googleapis.com/v1beta/openai/`), `ollama`, `openrouter`, and `cortensor-portal`. |
| **`@tool` decorator metadata** | Python API (`openminion.tool`) | Supports `name`, `description`, `dangerous`, `idempotent`, `min_scope`, `tags`, and `capabilities` cleanly without boilerplate. |
| **`Agent(output_type=..., forced_tools=...)`** | Python API (`openminion.Agent`) | Cleanly pairs Pydantic structured outputs with `forced_tools` and `timeout_seconds`. |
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
