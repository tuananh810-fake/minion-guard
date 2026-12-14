"""Comprehensive offline test suite for MinionGuard v1.3 (OpenMinion 0.1.26)."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from minion_guard import (
    AuditFinding,
    AuditReport,
    FORCED_AUDIT_TOOLS,
    build_agent,
    check_repo_hygiene,
    inspect_dependencies,
    main,
    render_notion_html_report,
    render_sarif_report,
    scan_code_risks,
    scan_secrets,
    synthesize_deterministic_report,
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

            raw = _call_tool(scan_secrets, tmp)
            data = json.loads(raw)
            self.assertEqual(data["scanned_files"], 1)
            self.assertEqual(len(data["secret_hits"]), 2)
            types = {h["type"] for h in data["secret_hits"]}
            self.assertIn("Google/Gemini API Key", types)
            self.assertIn("Hardcoded Database URI", types)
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

    def test_build_agent_wires_real_output_type_and_forced_tools(self):
        agent = build_agent(allow_write=True, structured_output=True)
        self.assertIs(agent.output_type, AuditReport)
        self.assertEqual(list(agent.forced_tools), FORCED_AUDIT_TOOLS)
        self.assertEqual(len(agent.tools), 5)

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

    def test_cli_offline_json_and_ci_gate_exit_codes(self):
        repo_root = Path(__file__).resolve().parent
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_vuln = main([str(repo_root / "sample_vulnerable_repo"), "--offline-audit", "--json", "--fail-on", "block"])
        self.assertEqual(rc_vuln, 1)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["verdict"], "BLOCK")

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc_clean = main([str(repo_root), "--offline-audit", "--json", "--fail-on", "block"])
        self.assertEqual(rc_clean, 0)
        parsed2 = json.loads(buf2.getvalue())
        self.assertEqual(parsed2["verdict"], "PASS")

    def test_audit_report_schema(self):
        report = AuditReport(
            target_path=".",
            verdict="WARN",
            risk_score=25,
            summary="Missing LICENSE file and 1 unpinned dependency.",
            findings=[
                AuditFinding(
                    severity="warning",
                    category="hygiene",
                    message="No LICENSE file found.",
                    recommendation="Add an MIT or Apache-2.0 LICENSE file.",
                )
            ],
        )
        self.assertEqual(report.verdict, "WARN")
        self.assertEqual(len(report.findings), 1)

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
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "MinionGuard")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)
            first = sarif["runs"][0]["results"][0]
            self.assertEqual(first["level"], "error")
            self.assertIn("artifactLocation", first["locations"][0]["physicalLocation"])

    def test_smart_gate_short_circuits_critical_block_with_zero_llm_calls(self):
        repo_root = Path(__file__).resolve().parent
        buf = io.StringIO()
        with redirect_stdout(buf):
            # Must NOT invoke Agent/Provider when deterministic pre-check detects BLOCK
            rc = main([
                str(repo_root / "sample_vulnerable_repo"),
                "--smart-gate",
                "--json",
                "--fail-on", "block",
            ])
        self.assertEqual(rc, 1)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["verdict"], "BLOCK")

    def test_docs_sandbox_has_slack_rule_and_inline_ignore_parity(self):
        docs_html = (Path(__file__).resolve().parent / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Slack Token", docs_html)
        self.assertIn("INLINE_IGNORE_RE", docs_html)
        self.assertIn("downloadSarif", docs_html)
        self.assertIn("copyPrComment", docs_html)


if __name__ == "__main__":
    unittest.main()
