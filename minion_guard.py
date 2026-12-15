"""Backward-compatible CLI & module entrypoint for MinionGuard v2.0."""

from __future__ import annotations

from minionguard import (
    AuditFinding,
    AuditReport,
    CriticReview,
    FORCED_AUDIT_TOOLS,
    PoIConsensusReport,
    VERSION,
    build_agent,
    build_critic_subagent,
    check_repo_hygiene,
    collect_runtime_diagnostics,
    evaluate_poi_quorum,
    format_report_markdown,
    inspect_dependencies,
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
from minionguard.cli import main, should_fail_gate

__all__ = [
    "AuditFinding",
    "AuditReport",
    "CriticReview",
    "FORCED_AUDIT_TOOLS",
    "PoIConsensusReport",
    "VERSION",
    "build_agent",
    "build_critic_subagent",
    "check_repo_hygiene",
    "collect_runtime_diagnostics",
    "evaluate_poi_quorum",
    "format_report_markdown",
    "inspect_dependencies",
    "main",
    "render_notion_html_report",
    "render_sarif_report",
    "scan_code_risks",
    "scan_cortensor_config",
    "scan_secrets",
    "should_fail_gate",
    "synthesize_deterministic_report",
    "verify_evidence_claims",
    "verify_poi_quorum",
    "write_audit_markdown",
]

if __name__ == "__main__":
    raise SystemExit(main())
