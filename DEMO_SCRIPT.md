# Kịch bản quay Video Demo 60–90 giây — Cortensor Hackathon #5 (MinionGuard)

1. Mở PowerShell tại thư mục `Project/cortensor-agent/`.
2. Bật quay màn hình (`Win + G` hoặc OBS) — có thể nói tiếng Anh ngắn hoặc để màn hình chạy rõ chữ (không cần lộ mặt).
3. Gõ đúng **1 lệnh duy nhất** (an toàn tuyệt đối, không bao giờ in API key lên màn hình):
   ```powershell
   .\run_demo.ps1
   ```
4. Đợi ~10 giây cho chạy xong cả 3 phần:
   - Hiện `openminion 0.1.26`
   - Hiện `3/3 tests OK` (`scan_secrets`, `check_repo_hygiene`, `inspect_dependencies`, `AuditReport`)
   - Hiện 3 dòng `[Tool Approved]` + báo cáo kiểm toán thật từ Gemini (`Verdict: PASS | Risk Score: 0/100`) + `[OpenMinion Run Stats]` (`tool_calls: 3, tool_errors: 0`).
5. Mở nhanh file `README.md` cuộn qua 2 mục **`Building Blocks Tested`** và **`What We Learned`** (5 giây) rồi dừng quay → upload lên YouTube (Unlisted/Public) hoặc Google Drive công khai để dán vào form DoraHacks!
