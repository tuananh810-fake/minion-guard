"""Markdown, Notion-style HTML, and SARIF 2.1.0 report exporters for MinionGuard v2.1."""

from __future__ import annotations

import html as _html
import re

import openminion

from .models import AuditReport, VERSION


def render_sarif_report(report: AuditReport) -> dict[str, object]:
    """Emit standards-compliant SARIF 2.1.0 JSON for GitHub Code Scanning / Security tab."""
    level_map = {"critical": "error", "warning": "warning", "info": "note"}
    rules_seen: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for idx, f in enumerate(report.findings, start=1):
        rule_id = f"MG-{f.category.upper()}-{idx:02d}"
        if rule_id not in rules_seen:
            rules_seen[rule_id] = {
                "id": rule_id,
                "name": f"MinionGuard.{f.category}",
                "shortDescription": {"text": f.message[:120]},
                "help": {"text": f.recommendation},
                "defaultConfiguration": {"level": level_map.get(f.severity, "warning")},
            }
        loc_uri = f.file or "README.md"
        loc_line = max(1, int(f.line or 1))
        results.append(
            {
                "ruleId": rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f"{f.message} — {f.recommendation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": loc_uri},
                            "region": {"startLine": loc_line},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MinionGuard",
                        "version": VERSION,
                        "informationUri": "https://github.com/tuananh810-fake/minion-guard",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def format_report_markdown(report: AuditReport) -> str:
    lines = [
        f"# MinionGuard v{VERSION} Pre-Release Audit — {report.verdict}",
        f"- **Target:** `{report.target_path}`",
        f"- **Verdict:** **{report.verdict}**",
        f"- **Risk Score:** `{report.risk_score}/100`",
        f"- **Scope:** `{report.scanned_scope}` (suppressed: `{report.suppressed_count}`)",
        f"- **Summary:** {report.summary}",
        "",
        "## Findings",
    ]
    if not report.findings:
        lines.append("- No issues detected. Repository is clean and ready for release.")
    else:
        for f in report.findings:
            lines.append(f"- **[{f.severity.upper()} · {f.category}]** {f.message} — *{f.recommendation}*")
    return "\n".join(lines)


def render_notion_html_report(
    target: str,
    report: AuditReport | str,
    stats: dict[str, object] | None = None,
) -> str:
    if isinstance(report, AuditReport):
        verdict = report.verdict
        risk_score: int | str = report.risk_score
        report_text = format_report_markdown(report)
    else:
        report_text = str(report)
        risk_score = "-"
        m = re.search(r"(?:verdict\s*[:*]*\s*|\bAudit\s+[—-]\s*)(BLOCK|WARN|PASS)\b", report_text, re.IGNORECASE)
        verdict = m.group(1).upper() if m else "PASS"

    palette = {
        "BLOCK": ("#fdf2f1", "#c43d32"),
        "WARN": ("#fbf6eb", "#b4690e"),
        "PASS": ("#edf6f4", "#0f7b6c"),
    }
    pill_bg, pill_fg = palette.get(verdict, ("#edf6f4", "#0f7b6c"))
    st = stats or {}
    esc_target = _html.escape(target)
    esc_body = _html.escape(report_text)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MinionGuard Audit Report — {verdict}</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,sans-serif;background:#fff;color:#37352f;margin:0;line-height:1.6}}
.wrap{{max-width:860px;margin:0 auto;padding:44px 24px 64px}}
.kicker{{font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:#9b9a97;margin-bottom:8px}}
h1{{font-size:30px;margin:0 0 12px;letter-spacing:-.02em}}
.pill{{display:inline-block;padding:4px 12px;border-radius:6px;font-weight:600;font-size:13px;background:{pill_bg};color:{pill_fg}}}
.meta{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:24px 0}}
.m{{background:#fbfbfa;border:1px solid #e9e9e7;border-radius:8px;padding:12px 14px}}
.ml{{font-size:12px;color:#787774}}.mv{{font-size:18px;font-weight:700;margin-top:2px}}
pre{{background:#fbfbfa;border:1px solid #e9e9e7;border-radius:8px;padding:20px;white-space:pre-wrap;font-family:Consolas,monospace;font-size:13.5px;overflow-x:auto}}
</style></head><body><div class="wrap">
<div class="kicker">MinionGuard v{VERSION} • OpenMinion {openminion.__version__} Pre-Release Security Report</div>
<h1>Repository Audit &nbsp;<span class="pill">{verdict}</span></h1>
<div style="color:#6b6a65;font-size:14px">Target: <code>{esc_target}</code></div>
<div class="meta">
  <div class="m"><div class="ml">Risk Score</div><div class="mv">{risk_score}/100</div></div>
  <div class="m"><div class="ml">Tool Calls</div><div class="mv">{st.get('tool_calls', 5)}</div></div>
  <div class="m"><div class="ml">Tool Errors</div><div class="mv">{st.get('tool_errors', 0)}</div></div>
  <div class="m"><div class="ml">Latency</div><div class="mv">{st.get('duration_ms', '-')} ms</div></div>
</div>
<pre>{esc_body}</pre>
</div></body></html>"""
