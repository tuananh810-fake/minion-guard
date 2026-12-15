"""Backward-compatible CLI & module entrypoint for MinionGuard v2.1."""

from __future__ import annotations

from minionguard import (
    AuditDelta,
    AuditFinding,
    AuditReport,
    CriticReview,
    FORCED_AUDIT_TOOLS,
    PoIConsensusReport,
    VERSION,
    build_agent,
    build_critic_subagent,
    build_peer_handoff_agent,
    check_repo_hygiene,
    collect_runtime_diagnostics,
    diff_against_memory_bundle,
    evaluate_poi_quorum,
    export_memory_bundle,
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
    "AuditDelta",
    "AuditFinding",
    "AuditReport",
    "CriticReview",
    "FORCED_AUDIT_TOOLS",
    "PoIConsensusReport",
    "VERSION",
    "build_agent",
    "build_critic_subagent",
    "build_peer_handoff_agent",
    "check_repo_hygiene",
    "collect_runtime_diagnostics",
    "diff_against_memory_bundle",
    "evaluate_poi_quorum",
    "export_memory_bundle",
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
