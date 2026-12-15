"""OpenMinion Agent + Read-Only Critic Subagent wiring and deterministic synthesis."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from openminion import Agent, Handoff, subagent, tool

from .cortensor_tools import scan_cortensor_config
from .models import AuditFinding, AuditReport, CriticReview, FORCED_AUDIT_TOOLS
from .scanners import (
    check_repo_hygiene,
    inspect_dependencies,
    scan_code_risks,
    scan_secrets,
    write_audit_markdown,
)


def invoke_tool(tool_obj, *args, **kwargs):
    if callable(tool_obj):
        return tool_obj(*args, **kwargs)
    if hasattr(tool_obj, "func"):
        return tool_obj.func(*args, **kwargs)
    raise TypeError(f"Unsupported tool wrapper: {type(tool_obj)}")


def synthesize_deterministic_report(
    repo_path: str,
    changed_only: bool = False,
    staged_only: bool = False,
) -> AuditReport:
    """Execute all 5 read-only @tool scanners deterministically and emit a validated AuditReport."""
    target = str(Path(repo_path).resolve())
    sec = json.loads(invoke_tool(scan_secrets, target, changed_only=changed_only, staged_only=staged_only))
    code = json.loads(invoke_tool(scan_code_risks, target, changed_only=changed_only, staged_only=staged_only))
    hyg = json.loads(invoke_tool(check_repo_hygiene, target))
    dep = json.loads(invoke_tool(inspect_dependencies, target))
    cort = json.loads(invoke_tool(scan_cortensor_config, target, changed_only=changed_only, staged_only=staged_only))

    suppressed_total = (
        int(sec.get("suppressed_count", 0))
        + int(code.get("suppressed_count", 0))
        + int(cort.get("suppressed_count", 0))
    )
    scope = "staged" if staged_only else ("diff" if changed_only else "full")
    findings: list[AuditFinding] = []

    for hit in sec.get("secret_hits", []):
        findings.append(
            AuditFinding(
                severity="critical",
                category="secrets",
                message=f"Leaked {hit['type']} in {hit['file']}:{hit['line']} ({hit['preview']})",
                recommendation="Revoke the credential immediately, purge from git history, and load via env vars.",
                file=str(hit["file"]),
                line=int(hit["line"]),
            )
        )

    for haz in cort.get("cortensor_hazards", []):
        findings.append(
            AuditFinding(
                severity=haz.get("severity", "warning"),
                category="cortensor_config",
                message=f"{haz['type']} at {haz['file']}:{haz['line']}",
                recommendation=str(haz.get("recommendation", "Harden Cortensor/OpenMinion configuration.")),
                file=str(haz["file"]),
                line=int(haz["line"]),
            )
        )

    if hyg.get("env_tracked_by_git"):
        findings.append(
            AuditFinding(
                severity="critical",
                category="hygiene",
                message=".env file is currently tracked in git index.",
                recommendation="Run `git rm --cached .env`, add `.env` to `.gitignore`, and rotate exposed secrets.",
                file=".env",
                line=1,
            )
        )
    elif hyg.get("has_local_env_file") and not hyg.get("gitignore_blocks_env"):
        findings.append(
            AuditFinding(
                severity="warning",
                category="hygiene",
                message="Local .env exists without a matching .env rule in .gitignore.",
                recommendation="Add `.env` to `.gitignore` before committing.",
                file=".gitignore",
                line=1,
            )
        )

    for risk in code.get("code_risks", []):
        findings.append(
            AuditFinding(
                severity=risk.get("severity", "warning"),
                category="code_risk",
                message=f"{risk['type']} at {risk['file']}:{risk['line']}",
                recommendation=risk.get("recommendation", "Remediate unsafe code pattern before release."),
                file=str(risk["file"]),
                line=int(risk["line"]),
            )
        )

    for key, label in (("has_readme", "README.md"), ("has_license", "LICENSE"), ("has_gitignore", ".gitignore")):
        if not hyg.get(key):
            findings.append(
                AuditFinding(
                    severity="warning",
                    category="hygiene",
                    message=f"Missing required release file: {label}",
                    recommendation=f"Add a clear {label} file at repository root.",
                    file=label,
                    line=1,
                )
            )

    for pkg in dep.get("unpinned_python_deps", []):
        findings.append(
            AuditFinding(
                severity="warning",
                category="dependencies",
                message=f"Unpinned Python dependency in requirements.txt: {pkg}",
                recommendation=f"Pin version constraint (e.g. `{pkg}>=x.y.z` or `{pkg}==x.y.z`).",
                file="requirements.txt",
                line=1,
            )
        )

    for pkg in dep.get("unpinned_node_deps", []):
        findings.append(
            AuditFinding(
                severity="warning",
                category="dependencies",
                message=f"Wildcard/floating Node dependency in package.json: {pkg}",
                recommendation="Replace `*` or `latest` with an explicit semver range.",
                file="package.json",
                line=1,
            )
        )

    crit_count = sum(1 for f in findings if f.severity == "critical")
    warn_count = sum(1 for f in findings if f.severity == "warning")

    if crit_count > 0:
        verdict: Literal["PASS", "WARN", "BLOCK"] = "BLOCK"
        risk_score = min(100, 75 + 10 * crit_count + 3 * warn_count)
        summary = f"Release BLOCKED ({scope} scan): detected {crit_count} critical issue(s) and {warn_count} warning(s)."
    elif warn_count > 0:
        verdict = "WARN"
        risk_score = min(70, 12 * warn_count)
        summary = f"Release WARN ({scope} scan): 0 critical issues, but {warn_count} warning(s) need attention."
    else:
        verdict = "PASS"
        risk_score = 0
        summary = f"Release PASS ({scope} scan): scanned {sec.get('scanned_files', 0)} file(s) with 0 critical issues, clean hygiene, Cortensor config OK, and pinned dependencies."

    return AuditReport(
        target_path=target,
        verdict=verdict,
        risk_score=risk_score,
        summary=summary,
        findings=findings,
        suppressed_count=suppressed_total,
        scanned_scope=scope,
    )


@tool(
    name="verify_evidence_claims",
    description="Cross-check a proposed AuditReport JSON against deterministic ground-truth scanner evidence to detect fabricated or missed findings.",
    min_scope="READ_ONLY",
    idempotent=True,
    tags=("critic", "verification", "read-only"),
)
def verify_evidence_claims(repo_path: str, proposed_report_json: str) -> str:
    ground_truth = synthesize_deterministic_report(repo_path)
    proposed = AuditReport.model_validate_json(proposed_report_json)
    gt_keys = {(f.category, f.file or "", int(f.line or 0)) for f in ground_truth.findings}
    pr_keys = {(f.category, f.file or "", int(f.line or 0)) for f in proposed.findings}

    hallucinated = [f"{c}:{fn}:{ln}" for (c, fn, ln) in sorted(pr_keys - gt_keys)]
    missed_crit = [
        f.message
        for f in ground_truth.findings
        if f.severity == "critical" and (f.category, f.file or "", int(f.line or 0)) not in pr_keys
    ]
    verdict_mismatch = proposed.verdict != ground_truth.verdict
    grounded = (not hallucinated) and (not missed_crit) and (not verdict_mismatch)
    review = CriticReview(
        grounded=grounded,
        hallucinated_claims=hallucinated,
        missed_criticals=missed_crit,
        reviewer_note=(
            "Verified 100% grounded against deterministic tool evidence."
            if grounded
            else f"Mismatch detected (proposed={proposed.verdict}, truth={ground_truth.verdict})."
        ),
    )
    return review.model_dump_json(indent=2)


def build_peer_handoff_agent(model: str | None = None) -> Agent:
    """Build an offline-constructible peer critic Agent for OpenMinion Handoff delegation."""
    return Agent(
        name="remediation-critic-peer",
        instructions=(
            "You are a read-only evidence critic peer agent. Call verify_evidence_claims on the "
            "proposed AuditReport JSON and return a strict CriticReview without modifying files."
        ),
        tools=[verify_evidence_claims],
        output_type=CriticReview,
        model=model,
    )


def build_agent(
    model: str | None = None,
    allow_write: bool = False,
    structured_output: bool = True,
    session_id: str | None = None,
    include_handoff: bool = False,
) -> Agent:
    tools = [
        scan_secrets,
        scan_code_risks,
        check_repo_hygiene,
        inspect_dependencies,
        scan_cortensor_config,
    ]
    if allow_write:
        tools.append(write_audit_markdown)

    handoffs = None
    if include_handoff:
        peer = build_peer_handoff_agent(model=model)
        handoffs = [
            Handoff(
                target=peer,
                name="transfer_to_remediation_critic",
                description="Hand off final AuditReport JSON to read-only remediation critic for evidence verification.",
            )
        ]

    instructions = (
        "You are MinionGuard v2.1, a pre-release security and Cortensor/OpenMinion readiness auditor. "
        "Always run all 5 forced read-only scanners before returning AuditReport. "
        "Verdict MUST be BLOCK if any secret_hits > 0, critical cortensor_hazards > 0, or env_tracked_by_git is true; "
        "WARN if warnings exist; otherwise PASS with risk_score 0. Never invent findings."
    )
    return Agent(
        name="MinionGuard",
        instructions=instructions,
        tools=tools,
        forced_tools=list(FORCED_AUDIT_TOOLS),
        handoffs=handoffs,
        output_type=AuditReport if structured_output else None,
        model=model,
        session_id=session_id,
    )


def build_critic_subagent(parent: Agent, model: str | None = None) -> Agent:
    """Create a bounded read-only OpenMinion subagent that verifies primary audit claims."""
    return subagent(
        parent,
        name="remediation-critic",
        instructions=(
            "You are a read-only evidence critic subagent. Call verify_evidence_claims on the "
            "proposed AuditReport JSON and return a strict CriticReview without modifying files."
        ),
        tools=[verify_evidence_claims],
        output_type=CriticReview,
        model=model,
        timeout_seconds=30,
        memory_posture="none",
    )
