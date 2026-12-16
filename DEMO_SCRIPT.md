# Kịch bản Demo 75–90 giây — Cortensor Hackathon #5 (MinionGuard v2.1.0)

> **Video 1080p đã xuất bản (`83.84s`, `2.89 MB`, H.264 `avc1` + `faststart`):** `docs/minionguard_v21_demo.mp4` & Release [`v2.1.0`](https://github.com/tuananh810-fake/minion-guard/releases/download/v2.1.0/minionguard_v21_demo.mp4)  
> **Live Interactive Sandbox:** https://tuananh810-fake.github.io/minion-guard/

1. Mở PowerShell tại gốc repo (`minion-guard` / `cortensor-agent`) và trình duyệt mở sẵn `https://tuananh810-fake.github.io/minion-guard/`.
2. Chạy nhanh 4 bước thực tế (`0:00` – `1:24`):
   - **0:00–0:28 (Hook, 10/10 OpenMinion 0.1.26 Building Blocks & `--doctor`):**
     ```powershell
     .\.venv\Scripts\python.exe minion_guard.py --doctor
     ```
   - **0:28–0:42 (Zero-Cost Offline CI Gate + `MemoryBundle` Delta + SARIF 2.1.0):**
     ```powershell
     .\.venv\Scripts\python.exe minion_guard.py sample_vulnerable_repo --offline-audit --memory-out base.json --sarif minionguard.sarif --fail-on block
     .\.venv\Scripts\python.exe minion_guard.py . --offline-audit --memory-in base.json --fail-on block
     ```
   - **0:42–0:57 (3-Miner BFT PoI Quorum — CLI `--poi-demo` + Live Browser Simulator):**
     ```powershell
     .\.venv\Scripts\python.exe minion_guard.py --poi-demo
     ```
     Chuyển qua `https://tuananh810-fake.github.io/minion-guard/`, bấm preset `2. Cortensor Config (BLOCK)` → `Save MemoryBundle Baseline` → `5. Clean Release (PASS)` và thử `3-Miner BFT PoI Simulator` (`3. Split-Brain (Fail-Closed)` → `1. 2/3 Quorum + Byzantine Outlier`).
   - **0:57–1:24 (`27/27` CI Tests `<= 350 LOC` + Maintainer-Confirmed `#1177` & `#1178`):**
     ```powershell
     .\.venv\Scripts\python.exe -m unittest discover -s . -p "test_*.py" -v
     ```
     Mở nhanh bằng chứng `@wireindevice` xác nhận trên dev `9240d6d7`: `openminion/openminion#1177` (`#7742084280`, đồng thuận bỏ `_runtime_lock` / giữ `sequential-use` & tách pre/post-bootstrap `#7766684830`, thiết kế `Agent._subagent_deadline` nối `#1151` tại `#7767134641`) và `#1178` (`#7742085326`, hợp đồng `ApprovalCallback`).
