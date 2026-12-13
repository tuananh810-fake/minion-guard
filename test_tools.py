"""Offline deterministic tests for MinionGuard tools & AuditReport schema."""

import json
import tempfile
import unittest
from pathlib import Path

from minion_guard import (
    AuditFinding,
    AuditReport,
    check_repo_hygiene,
    inspect_dependencies,
    scan_secrets,
)


def _call_tool(tool_obj, *args, **kwargs):
    if callable(tool_obj):
        return tool_obj(*args, **kwargs)
    if hasattr(tool_obj, "func"):
        return tool_obj.func(*args, **kwargs)
    raise TypeError(f"Unsupported tool wrapper: {type(tool_obj)}")


class TestMinionGuardTools(unittest.TestCase):
    def test_scan_secrets_detects_key_and_redacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "leak.py"
            fake_key = "AIza" + "A" * 35
            sample.write_text(f'API_KEY = "{fake_key}"\n', encoding="utf-8")

            raw = _call_tool(scan_secrets, tmp)
            data = json.loads(raw)
            self.assertEqual(data["scanned_files"], 1)
            self.assertEqual(len(data["secret_hits"]), 1)
            self.assertEqual(data["secret_hits"][0]["type"], "Google/Gemini API Key")
            self.assertIn("[REDACTED]", data["secret_hits"][0]["preview"])

    def test_repo_hygiene_and_dependencies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Demo\n", encoding="utf-8")
            (root / ".gitignore").write_text(".env\n.venv/\n", encoding="utf-8")
            (root / "requirements.txt").write_text("openminion==0.1.26\nrequests\n", encoding="utf-8")

            hygiene = json.loads(_call_tool(check_repo_hygiene, tmp))
            self.assertTrue(hygiene["has_readme"])
            self.assertFalse(hygiene["has_license"])
            self.assertTrue(hygiene["gitignore_blocks_env"])

            deps = json.loads(_call_tool(inspect_dependencies, tmp))
            self.assertEqual(deps["python_dep_count"], 2)
            self.assertEqual(deps["unpinned_python_deps"], ["requests"])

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


if __name__ == "__main__":
    unittest.main()
