# Kịch bản quay Video Demo 75–90 giây — Cortensor Hackathon #5 (MinionGuard v2.0)

1. Mở PowerShell tại thư mục `Project/cortensor-agent/`.
2. Bật quay màn hình (`Win + Alt + R` hoặc OBS — không cần lộ mặt, chữ to rõ).
3. Chạy nhanh 4 lệnh thực tế (0:00 – 1:15):
   - **0:00–0:15 (Hook & Diagnostics):**
     ```powershell
     .\.venv\Scripts\python.exe minion_guard.py --doctor
     ```
     *(Hiển thị live OpenMinion `0.1.26` + `subagent`, `APIRuntime` diagnostics).*
   - **0:15–0:35 (18/18 Tests & Modular Package):**
     ```powershell
     .\.venv\Scripts\python.exe -m unittest test_tools.py -v
     ```
     *(Hiển thị 18/18 PASS: 5 forced `@tool`, Cortensor config hazard scanner, BFT PoI quorum, `remediation-critic` subagent, SARIF 2.1.0, Smart-Gate).*
   - **0:35–0:55 (3-Miner BFT PoI Quorum + Vulnerable Repo BLOCK):**
     ```powershell
     .\.venv\Scripts\python.exe minion_guard.py --poi-demo
     .\.venv\Scripts\python.exe minion_guard.py sample_vulnerable_repo --smart-gate --fail-on block
     ```
   - **0:55–1:15 (Live OpenMinion Run + SDK Repros):**
     ```powershell
     .\.venv\Scripts\python.exe repro\repro_01_policy_output_collision.py
     .\run_demo.ps1
     ```
4. **1:15–1:30 (Proof & Close):** Cuộn qua bảng **8/10 Building Blocks Tested**, **What We Learned**, và **`docs/UPSTREAM_FEEDBACK.md`** trong `README.md` rồi dừng quay → cập nhật link YouTube/Release lên DoraHacks `#54300`!
