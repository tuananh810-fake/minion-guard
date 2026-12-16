"""Comprehensive offline test suite for MinionGuard v2.1 (OpenMinion 0.1.26)."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from minion_guard import (
    AuditFinding,
    AuditReport,
    CriticReview,
    FORCED_AUDIT_TOOLS,
    PoIConsensusReport,
    build_agent,
    build_critic_subagent,
    check_repo_hygiene,
    collect_runtime_diagnostics,
    evaluate_poi_quorum,
    inspect_dependencies,
    main,
    render_notion_html_report,
    render_sarif_report,
    scan_code_risks,
    scan_cortensor_config,
    scan_secrets,
    synthesize_deterministic_report,
    verify_evidence_claims,
    verify_poi_quorum,
    write_audit_markdown,
)


def _call_tool(tool_obj, *args, **kwargs):
    if callable(tool_obj):
        return tool_obj(*args, **kwargs)
    if hasattr(tool_obj, "func"):
        return tool_obj.func(*args, **kwargs)
    raise TypeError(f"Unsupported tool wrapper: {type(tool_obj)}")


class TestMinionGuardTools(unittest.TestCase):
    def test_scan_secrets_detects_keys_db_uris_and_redacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "leak.py"
            fake_key = "AIza" + "A" * 35
            fake_db = "postgres://" + "admin:SuperSecret99@db.example.com:5432/prod"
            sample.write_text(f'API_KEY = "{fake_key}"\nDB = "{fake_db}"\n', encoding="utf-8")

            data = json.loads(_call_tool(scan_secrets, tmp))
            self.assertEqual(data["scanned_files"], 1)
            self.assertEqual(len(data["secret_hits"]), 2)
            for hit in data["secret_hits"]:
                self.assertIn("[REDACTED]", hit["preview"])

    def test_scan_secrets_skips_binary_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "image.png").write_bytes(b"\x89PNG\r\nAIza" + b"A" * 35)
            data = json.loads(_call_tool(scan_secrets, tmp))
            self.assertEqual(data["scanned_files"], 0)
            self.assertEqual(data["secret_hits"], [])

    def test_scan_code_risks_catches_shell_true_eval_and_unsafe_yaml(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text(
                "import subprocess, yaml\n"
                "subprocess.run(cmd, shell=True)\n"
                "eval(user_input)\n"
                "yaml.load(raw)\n",
                encoding="utf-8",
            )
            data = json.loads(_call_tool(scan_code_risks, tmp))
            self.assertEqual(data["scanned_code_files"], 1)
            self.assertEqual(len(data["code_risks"]), 3)

    def test_scan_cortensor_config_catches_policy_bypass_and_legacy_v1(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "agents.json").write_text(
                json.dumps(
                    {
                        "cortensor_api_key": "ct_live_1234567890abcdef",
                        "endpoint": "https://router.cortensor.network/api/v1/completions",
                        "api_mode": "auto",
                    }
                ),
                encoding="utf-8",
            )
            (Path(tmp) / "run.sh").write_text("export OPENMINION_DISABLE_SECURITY_POLICY=true\n", encoding="utf-8")
            data = json.loads(_call_tool(scan_cortensor_config, tmp))
            self.assertEqual(len(data["cortensor_hazards"]), 4)
            severities = [h["severity"] for h in data["cortensor_hazards"]]
            self.assertEqual(severities.count("critical"), 2)

    def test_poi_quorum_reaches_bft_consensus_and_isolates_byzantine_outlier(self):
        samples = [
            {"miner_id": "m1", "verdict": "BLOCK", "text": "critical leaked api key found in config.py release blocked"},
            {"miner_id": "m2", "verdict": "BLOCK", "text": "critical leaked api key detected in config.py block release"},
            {"miner_id": "m3-rogue", "verdict": "PASS", "text": "completely clean safe publish immediately"},
        ]
        res = evaluate_poi_quorum(samples)
        self.assertIsInstance(res, PoIConsensusReport)
        self.assertTrue(res.quorum_reached)
        self.assertEqual(res.consensus_verdict, "BLOCK")
        self.assertEqual(res.outlier_miners, ["m3-rogue"])
        self.assertEqual(len(res.attestation_sha256), 64)

        raw = json.loads(_call_tool(verify_poi_quorum, json.dumps(samples)))
        self.assertEqual(raw["consensus_verdict"], "BLOCK")

    def test_poi_quorum_split_fail_blocks_unsafe_write(self):
        split_samples = [
            {"miner_id": "m1", "verdict": "PASS", "text": "zero issues clean"},
            {"miner_id": "m2", "verdict": "WARN", "text": "unpinned requirements warning"},
            {"miner_id": "m3", "verdict": "BLOCK", "text": "critical leaked secret key"},
        ]
        res = evaluate_poi_quorum(split_samples)
        self.assertFalse(res.quorum_reached)
        self.assertEqual(res.consensus_verdict, "SPLIT_FAIL")

    def test_repo_hygiene_and_python_plus_node_dependencies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Demo\n", encoding="utf-8")
            (root / ".gitignore").write_text(".env\n.venv/\n", encoding="utf-8")
            (root / "requirements.txt").write_text("openminion==0.1.26\nrequests\n", encoding="utf-8")
            (root / "package.json").write_text(
                json.dumps({"dependencies": {"express": "latest", "zod": "^3.23.0"}}),
                encoding="utf-8",
            )

            hygiene = json.loads(_call_tool(check_repo_hygiene, tmp))
            self.assertTrue(hygiene["has_readme"])
            self.assertFalse(hygiene["has_license"])
            self.assertTrue(hygiene["gitignore_blocks_env"])

            deps = json.loads(_call_tool(inspect_dependencies, tmp))
            self.assertEqual(deps["python_dep_count"], 2)
            self.assertEqual(deps["unpinned_python_deps"], ["requests"])
            self.assertEqual(deps["unpinned_node_deps"], ["express@latest"])

    def test_build_agent_and_critic_subagent_wiring(self):
        from unittest.mock import MagicMock

        fake_runtime = MagicMock()
        agent = build_agent(allow_write=True, structured_output=True, session_id="sess-test-1")
        self.assertIs(agent.output_type, AuditReport)
        self.assertEqual(list(agent.forced_tools), FORCED_AUDIT_TOOLS)
        self.assertEqual(len(agent.tools), 6)

        # OpenMinion 0.1.26 Finding #4: subagent() eagerly calls parent._ensure_runtime() at construction.
        agent._runtime = fake_runtime
        critic = build_critic_subagent(agent)
        self.assertIs(critic.output_type, CriticReview)
        self.assertEqual(len(critic.tools), 1)

    def test_verify_evidence_claims_catches_hallucinated_finding(self):
        repo_root = str(Path(__file__).resolve().parent)
        fake_report = AuditReport(
            target_path=repo_root,
            verdict="BLOCK",
            risk_score=95,
            summary="Hallucinated leak",
            findings=[
                AuditFinding(
                    severity="critical",
                    category="secrets",
                    message="Invented secret",
                    recommendation="N/A",
                    file="nonexistent.py",
                    line=42,
                )
            ],
        )
        review = CriticReview.model_validate_json(
            _call_tool(verify_evidence_claims, repo_root, fake_report.model_dump_json())
        )
        self.assertFalse(review.grounded)
        self.assertIn("secrets:nonexistent.py:42", review.hallucinated_claims)

    def test_runtime_diagnostics_reports_openminion_capabilities(self):
        diag = collect_runtime_diagnostics()
        self.assertTrue(diag["supports_subagent"])
        self.assertTrue(diag["supports_api_runtime"])
        self.assertIn("capability_report", diag["api_runtime_diagnostics_methods"])

    def test_render_html_does_not_misclassify_gitignore_blocks_env_as_block(self):
        clean_report = AuditReport(
            target_path="/tmp/clean",
            verdict="PASS",
            risk_score=0,
            summary="All clear; gitignore_blocks_env is true and no blocking issues exist.",
            findings=[],
        )
        html_out = render_notion_html_report("/tmp/clean", clean_report)
        self.assertIn("<title>MinionGuard Audit Report — PASS</title>", html_out)
        self.assertIn('<span class="pill">PASS</span>', html_out)

    def test_write_audit_markdown_writes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            msg = _call_tool(write_audit_markdown, tmp, "# Audit OK\n")
            self.assertIn("RELEASE_AUDIT.md", msg)
            self.assertEqual((Path(tmp) / "RELEASE_AUDIT.md").read_text(encoding="utf-8"), "# Audit OK\n")

    def test_sample_vulnerable_repo_blocks_and_clean_repo_passes(self):
        repo_root = Path(__file__).resolve().parent
        vuln = synthesize_deterministic_report(str(repo_root / "sample_vulnerable_repo"))
        self.assertEqual(vuln.verdict, "BLOCK")
        self.assertGreaterEqual(vuln.risk_score, 85)

        clean = synthesize_deterministic_report(str(repo_root))
        self.assertEqual(clean.verdict, "PASS")
        self.assertEqual(clean.risk_score, 0)

    def test_cli_offline_doctor_and_poi_demo(self):
        repo_root = Path(__file__).resolve().parent
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_vuln = main([str(repo_root / "sample_vulnerable_repo"), "--offline-audit", "--json", "--fail-on", "block"])
        self.assertEqual(rc_vuln, 1)
        self.assertEqual(json.loads(buf.getvalue())["verdict"], "BLOCK")

        buf_doc = io.StringIO()
        with redirect_stdout(buf_doc):
            rc_doc = main(["--doctor"])
        self.assertEqual(rc_doc, 0)
        self.assertTrue(json.loads(buf_doc.getvalue())["supports_subagent"])

        buf_poi = io.StringIO()
        with redirect_stdout(buf_poi):
            rc_poi = main(["--poi-demo"])
        self.assertEqual(rc_poi, 0)
        self.assertTrue(json.loads(buf_poi.getvalue())["quorum_reached"])

    def test_inline_ignore_and_minionguardignore_suppress_intentional_fixtures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_key = "AIza" + "B" * 35
            (root / "fixture.py").write_text(
                f'SYNTH = "{fake_key}"  # minionguard: ignore\n'
                'subprocess.run(cmd, shell=True)  # minionguard: ignore\n',
                encoding="utf-8",
            )
            (root / ".minionguardignore").write_text("ignored_dir/*\n", encoding="utf-8")
            (root / "ignored_dir").mkdir()
            (root / "ignored_dir" / "secret.py").write_text(f'KEY = "{fake_key}"\n', encoding="utf-8")

            sec = json.loads(_call_tool(scan_secrets, tmp))
            code = json.loads(_call_tool(scan_code_risks, tmp))
            self.assertEqual(sec["secret_hits"], [])
            self.assertEqual(sec["suppressed_count"], 1)
            self.assertEqual(code["code_risks"], [])
            self.assertEqual(code["suppressed_count"], 1)

    def test_sarif_210_export_matches_github_code_scanning_schema(self):
        repo_root = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            sarif_path = Path(tmp) / "out.sarif"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main([
                    str(repo_root / "sample_vulnerable_repo"),
                    "--offline-audit",
                    "--json",
                    "--fail-on", "block",
                    "--sarif", str(sarif_path),
                ])
            self.assertEqual(rc, 1)
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)

    def test_smart_gate_short_circuits_critical_block_with_zero_llm_calls(self):
        repo_root = Path(__file__).resolve().parent
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([
                str(repo_root / "sample_vulnerable_repo"),
                "--smart-gate",
                "--json",
                "--fail-on", "block",
            ])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(buf.getvalue())["verdict"], "BLOCK")

    def test_external_repo_models_py_not_skipped_by_self_scan_exclusions(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "models.py").write_text(
                'import subprocess\n'
                'subprocess.run(x, shell=True)\n'
                'OPENMINION_DISABLE_SECURITY_POLICY = "true"\n',
                encoding="utf-8",
            )
            code = json.loads(_call_tool(scan_code_risks, tmp))
            cortensor = json.loads(_call_tool(scan_cortensor_config, tmp))
            self.assertGreaterEqual(len(code["code_risks"]), 1)
            self.assertGreaterEqual(len(cortensor["cortensor_hazards"]), 1)
            self.assertEqual(code["code_risks"][0]["file"], "models.py")
            self.assertEqual(cortensor["cortensor_hazards"][0]["file"], "models.py")

    def test_docs_sandbox_and_repro_parity(self):
        root = Path(__file__).resolve().parent
        docs_html = (root / "docs" / "index.html").read_text(encoding="utf-8")
        docs_js = (root / "docs" / "sandbox.js").read_text(encoding="utf-8")
        poi_js = (root / "docs" / "poi-sim.js").read_text(encoding="utf-8")
        self.assertIn("styles.css?v=2.1.4", docs_html)
        self.assertIn("sandbox.js?v=2.1.4", docs_html)
        self.assertIn("poi-sim.js?v=2.1.4", docs_html)
        self.assertIn('href="#upstream"', docs_html)
        self.assertIn('id="upstream"', docs_html)
        self.assertIn("video-poster.svg", docs_html)
        self.assertIn("v2.1.0/minionguard_v21_demo.mp4", docs_html)
        self.assertNotIn("v2.0.0/minionguard_v20_demo.mp4", docs_html)
        self.assertIn("saveMemoryBaseline", docs_html)
        self.assertIn("aria-live=\"polite\"", docs_html)
        self.assertIn("Slack Token", docs_js)
        self.assertIn("CORTENSOR_RULES", docs_js)
        self.assertIn("INLINE_IGNORE_RE", docs_js)
        self.assertIn("downloadSarif", docs_js)
        self.assertIn("copyPrComment", docs_js)
        self.assertIn("runPoiSimulation", poi_js)
        self.assertTrue((root / "docs" / "video-poster.svg").is_file())
        self.assertTrue((root / "repro" / "repro_01_policy_output_collision.py").is_file())
        self.assertTrue((root / "repro" / "repro_04_subagent_eager_runtime.py").is_file())
        self.assertTrue((root / "docs" / "UPSTREAM_FEEDBACK.md").is_file())


if __name__ == "__main__":
    unittest.main()
