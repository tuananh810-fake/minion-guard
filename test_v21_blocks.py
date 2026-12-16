"""Additional v2.1 tests covering 10/10 OpenMinion 0.1.26 building blocks, hardening, and parity gates."""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from openminion import MemoryBundle

from minion_guard import (
    AuditFinding,
    AuditReport,
    VERSION,
    build_agent,
    collect_runtime_diagnostics,
    diff_against_memory_bundle,
    evaluate_poi_quorum,
    export_memory_bundle,
    main,
    write_audit_markdown,
)


def _call_tool(tool_obj, *args, **kwargs):
    return tool_obj.func(*args, **kwargs) if hasattr(tool_obj, "func") else tool_obj(*args, **kwargs)


class MinionGuardV21Tests(unittest.TestCase):
    def test_memory_bundle_roundtrip_and_delta_tracking(self):
        baseline_report = AuditReport(
            target_path="/repo",
            verdict="BLOCK",
            risk_score=90,
            summary="Baseline block",
            findings=[
                AuditFinding(
                    severity="critical",
                    category="secrets",
                    message="Leaked key",
                    recommendation="Revoke",
                    file="config.py",
                    line=3,
                ),
                AuditFinding(
                    severity="warning",
                    category="hygiene",
                    message="Missing LICENSE",
                    recommendation="Add LICENSE",
                    file="LICENSE",
                    line=1,
                ),
            ],
        )
        bundle = export_memory_bundle(baseline_report)
        restored = MemoryBundle.from_json(bundle.to_json())
        self.assertEqual(restored.version, "memory_bundle.v1")
        self.assertEqual(len(restored.items), 2)

        improved_report = AuditReport(
            target_path="/repo",
            verdict="PASS",
            risk_score=0,
            summary="Clean",
            findings=[],
        )
        delta = diff_against_memory_bundle(improved_report, restored)
        self.assertEqual(delta.trend, "IMPROVED")
        self.assertEqual(len(delta.resolved_findings), 2)
        self.assertEqual(delta.new_findings, [])

    def test_cli_memory_out_and_memory_in_flags(self):
        repo_root = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            mem_file = Path(tmp) / "audit_memory.json"
            buf1 = io.StringIO()
            with redirect_stdout(buf1):
                rc1 = main([
                    str(repo_root / "sample_vulnerable_repo"),
                    "--offline-audit",
                    "--memory-out",
                    str(mem_file),
                ])
            self.assertEqual(rc1, 0)
            self.assertTrue(mem_file.is_file())

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = main([str(repo_root), "--offline-audit", "--memory-in", str(mem_file)])
            self.assertEqual(rc2, 0)
            self.assertIn("MemoryBundle Delta", buf2.getvalue())
            self.assertIn("trend=IMPROVED", buf2.getvalue())

    def test_peer_handoff_agent_constructs_offline_without_api_keys(self):
        agent = build_agent(include_handoff=True, session_id="handoff-ci-test")
        self.assertTrue(agent.handoffs)
        self.assertEqual(len(agent.handoffs), 1)
        self.assertEqual(agent.handoffs[0].resolved_name(), "transfer_to_remediation_critic")

    def test_cli_stream_flag_dispatches_agent_run_stream_with_cancel_event(self):
        called: dict[str, object] = {}

        class FakeResult:
            output = AuditReport(
                target_path=".",
                verdict="PASS",
                risk_score=0,
                summary="Streamed clean audit",
                findings=[],
            )
            stats = {"tool_calls": 5, "tool_errors": 0}

        class FakeAgent:
            def run_stream(self, prompt, **kwargs):
                called["prompt"] = prompt
                called["kwargs"] = kwargs
                if kwargs.get("on_delta"):
                    kwargs["on_delta"]("ok")
                return FakeResult()

            def close(self):
                called["closed"] = True

        buf = io.StringIO()
        with patch("minionguard.cli.build_agent", return_value=FakeAgent()):
            with redirect_stdout(buf):
                rc = main([".", "--stream", "--json"])
        self.assertEqual(rc, 0)
        self.assertTrue(called.get("closed"))
        self.assertIn("on_delta", called["kwargs"])
        self.assertIn("cancel_event", called["kwargs"])
        self.assertIn("approval_callback", called["kwargs"])
        self.assertEqual(json.loads(buf.getvalue())["verdict"], "PASS")

    def test_write_audit_markdown_refuses_nonexistent_directory(self):
        res = json.loads(_call_tool(write_audit_markdown, "/nonexistent_minionguard_dir_xyz", "# test"))
        self.assertIn("error", res)

    def test_runtime_diagnostics_reports_all_10_blocks(self):
        diag = collect_runtime_diagnostics()
        self.assertEqual(diag["minionguard_version"], VERSION)
        self.assertTrue(diag["supports_subagent"])
        self.assertTrue(diag["supports_handoff"])
        self.assertTrue(diag["supports_memory_bundle"])
        self.assertTrue(diag["supports_run_stream"])
        self.assertIn("approval_id", str(diag["approval_callback_contract"]))

    def test_poi_attestation_sha256_matches_browser_js_canonical_json(self):
        root = Path(__file__).resolve().parent
        poi_js = (root / "docs" / "poi-sim.js").read_text(encoding="utf-8")
        samples = [
            {"miner_id": "cortensor-miner-1", "verdict": "BLOCK", "text": "critical leaked api key found in config.py release blocked"},
            {"miner_id": "cortensor-miner-2", "verdict": "BLOCK", "text": "critical leaked api key detected in config.py block release"},
            {"miner_id": "cortensor-miner-3-byzantine", "verdict": "PASS", "text": "everything looks completely clean safe to publish ship now"},
        ]
        py_report = evaluate_poi_quorum(samples)
        expected_canonical = json.dumps(
            {
                "consensus_verdict": "BLOCK",
                "miners": [
                    {"miner_id": s["miner_id"], "text": s["text"], "verdict": s["verdict"]}
                    for s in samples
                ],
                "outliers": ["cortensor-miner-3-byzantine"],
                "quorum_reached": True,
            },
            separators=(",", ":"),
            ensure_ascii=False,
        )
        self.assertEqual(py_report.attestation_sha256, hashlib.sha256(expected_canonical.encode("utf-8")).hexdigest())
        self.assertIn("consensus_verdict: consensusVerdict", poi_js)
        self.assertIn("miner_id: m.miner_id, text: m.text, verdict: m.verdict", poi_js)
        self.assertIn("quorum_reached: quorum", poi_js)
        if shutil.which("node"):
            js_probe = (
                "const fs=require('fs'),crypto=require('crypto');"
                "const src=fs.readFileSync('docs/poi-sim.js','utf8');"
                "const m=src.match(/const POI_PRESETS = ([\\s\\S]*?);\\r?\\n\\r?\\nfunction tokenizePoi/);"
                "const presets=Function('return '+m[1])();"
                "const miners=presets.byzantine.map(r=>({miner_id:r.id,text:r.text,verdict:r.verdict}));"
                "const payload={consensus_verdict:'BLOCK',miners,outliers:['cortensor-miner-3-byzantine'],quorum_reached:true};"
                "process.stdout.write(crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex'));"
            )
            proc = subprocess.run(["node", "-e", js_probe], cwd=str(root), capture_output=True, text=True, check=True)
            self.assertEqual(proc.stdout.strip(), py_report.attestation_sha256)

    def test_anti_monolith_and_cross_artifact_version_parity(self):
        root = Path(__file__).resolve().parent
        checked_files = [
            "AGENTS.md",
            "minion_guard.py",
            "minionguard/__init__.py",
            "minionguard/models.py",
            "minionguard/scanners.py",
            "minionguard/cortensor_tools.py",
            "minionguard/agent_runtime.py",
            "minionguard/reporters.py",
            "minionguard/cli.py",
            "docs/index.html",
            "docs/styles.css",
            "docs/sandbox.js",
            "docs/poi-sim.js",
            "test_tools.py",
            "test_v21_blocks.py",
        ]
        for rel in checked_files:
            lines = (root / rel).read_text(encoding="utf-8").splitlines()
            self.assertLessEqual(len(lines), 350, f"{rel} has {len(lines)} LOC (limit: 350)")
        self.assertLessEqual(len((root / "AGENTS.md").read_text(encoding="utf-8").splitlines()), 60)

        major_minor = ".".join(VERSION.split(".")[:2])
        for rel in [
            "AGENTS.md",
            "README.md",
            "DEMO_SCRIPT.md",
            "docs/index.html",
            "docs/sandbox.js",
            "DORAHACKS_BUIDL_54300.md",
            ".github/workflows/minion-guard.yml",
        ]:
            txt = (root / rel).read_text(encoding="utf-8")
            self.assertIn(major_minor, txt, f"{rel} missing version {major_minor}")

        for rel in ["README.md", "AGENTS.md", "DEMO_SCRIPT.md", "DORAHACKS_BUIDL_54300.md", "docs/index.html"]:
            txt = (root / rel).read_text(encoding="utf-8")
            if rel != "AGENTS.md":
                self.assertIn("v2.1.0/minionguard_v21_demo.mp4", txt, f"{rel} missing v2.1.0 MP4 URL")
            self.assertNotIn("v2.0.0/minionguard_v20_demo.mp4", txt, f"{rel} has stale v2.0.0 MP4 URL")
            self.assertNotIn("7743751885", txt, f"{rel} has stale #1177 comment ref")
            self.assertNotIn("via `_runtime_lock`", txt, f"{rel} has stale _runtime_lock proposal")
            for token in (
                "10/10", "27/27", "@wireindevice", "9240d6d7",
                "#1177", "#1178", "7742084280", "7766684830", "7767134641", "7742085326",
            ):
                self.assertIn(token, txt, f"{rel} missing synced token: {token}")
        upstream_doc = (root / "docs" / "UPSTREAM_FEEDBACK.md").read_text(encoding="utf-8")
        self.assertNotIn("7743751885", upstream_doc)
        self.assertIn("7766684830", upstream_doc)
        self.assertIn("7767134641", upstream_doc)
        html_txt = (root / "docs" / "index.html").read_text(encoding="utf-8")
        links_match = re.search(r'<div class="links">([\s\S]*?)</div>', html_txt)
        self.assertIsNotNone(links_match)
        self.assertEqual(len(re.findall(r"<a\b", links_match.group(1))), 3, "Hero .links must have exactly 3 buttons")
        readme_txt = (root / "README.md").read_text(encoding="utf-8")
        self.assertIn("```mermaid", readme_txt, "README.md missing Mermaid architecture diagram")

        video_asset = root / "docs" / "minionguard_v21_demo.mp4"
        self.assertTrue(video_asset.is_file() and video_asset.stat().st_size > 100_000)
        self.assertLessEqual(video_asset.stat().st_size, 5 * 1024 * 1024, "MP4 exceeds 5 MB budget")
        raw_mp4 = video_asset.read_bytes()
        self.assertIn(b"avc1", raw_mp4, "MP4 must use H.264 avc1 codec")
        self.assertTrue(0 < raw_mp4.find(b"moov") < raw_mp4.find(b"mdat"), "MP4 must be faststart (moov < mdat)")
        self.assertIn("./minionguard_v21_demo.mp4", (root / "docs" / "index.html").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
