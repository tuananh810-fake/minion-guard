# AGENTS.md — MinionGuard v2.1.0 Memory Bank

## Purpose
Local-first pre-release security, Cortensor config & 3-Miner BFT PoI Quorum agent on `openminion==0.1.26` (10/10 building blocks, 27/27 tests, GitHub Pages sandbox in `docs/`).

## Key Files
- `minion_guard.py` — Backward-compatible CLI entrypoint & public exports.
- `minionguard/{models,scanners,cortensor_tools,agent_runtime,reporters,cli}.py` — Modular core (all `<= 350 LOC`).
- `docs/{index.html,styles.css,sandbox.js,poi-sim.js,minionguard_v21_demo.mp4}` — Live GitHub Pages auditor, BFT PoI simulator & 1080p walkthrough.
- `docs/UPSTREAM_FEEDBACK.md`, `repro/repro_01..04*.py` — Standalone SDK repros & `#1177`/`#1178` maintainer dialogue.
- `test_tools.py`, `test_v21_blocks.py` — Full `27/27` automated unit, anti-monolith & parity suite.
- `.github/workflows/minion-guard.yml` — CI workflow (`unittest` + `--doctor` + `--poi-demo` + repros + self-scan + SARIF).

## Run, Test & Self-Scan Commands
```bash
python -m unittest discover -s . -p "test_*.py" -v          # Full 27/27 suite (includes <=350 LOC & parity gates)
python minion_guard.py --doctor                             # OpenMinion 0.1.26 APIRuntime diagnostics
python minion_guard.py --poi-demo                           # 3-Miner BFT PoI Quorum (Cosine + JSD + SHA-256)
python minion_guard.py sample_vulnerable_repo --offline-audit --memory-out base.json --fail-on block
python minion_guard.py . --offline-audit --memory-in base.json --sarif minionguard.sarif --fail-on block
```

## Hard Boundaries & Constraints
- **Anti-Monolith (`<= 350 LOC`):** Every module in `minionguard/`, `docs/{index.html,styles.css,sandbox.js,poi-sim.js}`, and `test_*.py` MUST stay `<= 350 LOC` (enforced by `test_v21_blocks.py`).
- **Zero Drift:** Keep version (`v2.1` / `2.1.0`), `10/10` blocks, `27/27` tests, Release `v2.1.0` MP4 URL, and `#1177`/`#1178` maintainer evidence (`@wireindevice` on dev `9240d6d7`: `#7742084280`, `#7766684830`, `#7767134641`, `#7742085326`) synced across `README.md`, `AGENTS.md`, `DORAHACKS_BUIDL_54300.md`, `DEMO_SCRIPT.md`, `docs/index.html`, `docs/UPSTREAM_FEEDBACK.md`, and `test_v21_blocks.py`.
- **Media & Release Gate:** `docs/minionguard_v21_demo.mp4` MUST be H.264 `avc1` + `faststart` (`moov < mdat`), `<= 5 MB`, `preload="metadata"`, same-origin on Pages, and uploaded to Release `v2.1.0` with exact filename (never `gh release upload old#new`). Bump `?v=` on modified CSS/JS.
- **OpenMinion Contract & Hygiene:** Preserve 3-arg `approval_callback(tool_name, tool_args, approval_id) -> bool | Awaitable[bool]` (`#1178`); never commit `.env`, secrets, local user-home paths, `__pycache__/`, or temp artifacts (`audit_memory.json`, `minionguard.sarif`).
