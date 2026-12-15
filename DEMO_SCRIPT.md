# Kịch bản Demo 75–90 giây — Cortensor Hackathon #5 (MinionGuard v2.1)

1. Mở PowerShell tại thư mục `Project/cortensor-agent/` và trình duyệt mở sẵn `https://tuananh810-fake.github.io/minion-guard/`.
2. Chạy nhanh 4 lệnh thực tế (0:00 – 1:15):
   - **0:00–0:15 (Diagnostics & 10/10 Building Blocks):**
     ```powershell
     .\.venv\Scripts\python.exe minion_guard.py --doctor
     ```
   - **0:15–0:35 (25/25 Tests + Anti-Monolith & Parity Gates):**
     ```powershell
     .\.venv\Scripts\python.exe -m unittest discover -s . -p "test_*.py" -v
     ```
   - **0:35–0:55 (3-Miner BFT PoI Quorum + MemoryBundle Delta + Vulnerable BLOCK):**
     ```powershell
     .\.venv\Scripts\python.exe minion_guard.py --poi-demo
     .\.venv\Scripts\python.exe minion_guard.py sample_vulnerable_repo --offline-audit --memory-out base.json --fail-on block
     .\.venv\Scripts\python.exe minion_guard.py . --offline-audit --memory-in base.json --fail-on block
     ```
   - **0:55–1:15 (Live Browser PoI Simulator + Maintainer-Confirmed Upstream Issues `#1177` & `#1178`):**
     Chuyển qua `https://tuananh810-fake.github.io/minion-guard/`, bấm preset `2. Cortensor Config Hazard (BLOCK)` và bấm thử `3-Miner BFT PoI Simulator` (`Split-Brain` → `2/3 Quorum`), rồi mở nhanh `openminion/openminion#1177`.
