"""MinionGuard v1.3 — Pre-Release Security & Repo Readiness Agent on OpenMinion 0.1.26.

Built for Cortensor Hackathon #5.
Demonstrates real OpenMinion 0.1 SDK building blocks + production DevSecOps ergonomics:
  - @tool with idempotent / dangerous / tags metadata (5 tools)
  - Real forced_tools=["scan_secrets", "scan_code_risks", "check_repo_hygiene", "inspect_dependencies"]
  - Real Pydantic output_type=AuditReport structured output validation
  - Human-in-the-loop approval_callback for dangerous file writes
  - Explicit ProviderError / TurnTimeoutError / AgentOutputValidationError handling
  - Git diff-only scanning (--diff / --staged) + inline `# minionguard: ignore` & `.minionguardignore`
  - Smart Cost Guard (--smart-gate) saving LLM / $COR tokens on obvious critical secret leaks
  - Standards-compliant SARIF 2.1.0 export (--sarif) for GitHub Code Scanning & CI exit gating (--fail-on block|warn)
"""

from __future__ import annotations

import argparse
import fnmatch
import html as _html
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

import openminion
from openminion import (
    Agent,
    AgentOutputValidationError,
    ProviderError,
    TurnTimeoutError,
    tool,
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Google/Gemini API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("OpenAI-style API Key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("Anthropic API Key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("Stripe Live Secret Key", re.compile(r"sk_live_[0-9A-Za-z]{20,}")),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("GitHub Personal Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Hardcoded Database URI", re.compile(r"(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis)://[^:\s'\"`]+:[^@\s'\"`]{4,}@[^\s'\"`]+")),
    ("Private Key PEM Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

CODE_RISK_PATTERNS: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "warning",
        "Subprocess shell=True (Command Injection risk)",
        re.compile(r"subprocess\.(?:run|Popen|call|check_output|check_call)\([^)]*shell\s*=\s*True"),
        "Pass an argument list with shell=False instead of invoking a shell.",
    ),
    (
        "warning",
        "Dynamic eval()/exec() execution",
        re.compile(r"(?<![A-Za-z0-9_.])(?:eval|exec)\s*\("),
        "Replace eval()/exec() with ast.literal_eval() or explicit parsing.",
    ),
    (
        "warning",
        "Unsafe yaml.load() without SafeLoader",
        re.compile(r"yaml\.load\s*\((?![^)]*SafeLoader)[^)]*\)"),
        "Use yaml.safe_load() to prevent arbitrary object deserialization.",
    ),
    (
        "warning",
        "TLS verification disabled (verify=False)",
        re.compile(r"verify\s*=\s*False"),
        "Enable TLS certificate verification (verify=True) before release.",
    ),
]

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".openminion",
    "sample_vulnerable_repo",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp",
    ".mp4", ".mov", ".avi", ".wav", ".mp3", ".ogg",
    ".pdf", ".zip", ".gz", ".tar", ".7z", ".exe", ".dll", ".so",
    ".sqlite", ".sqlite3", ".db", ".pyc", ".pyo", ".woff", ".woff2", ".ttf",
}

CODE_EXTENSIONS = {".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".sh"}

FORCED_AUDIT_TOOLS = [
    "scan_secrets",
    "scan_code_risks",
    "check_repo_hygiene",
    "inspect_dependencies",
]


class AuditFinding(BaseModel):
    severity: Literal["critical", "warning", "info"]
    category: Literal["secrets", "code_risk", "hygiene", "dependencies", "other"]
    message: str
    recommendation: str
    file: str | None = None
    line: int | None = None


class AuditReport(BaseModel):
    target_path: str
    verdict: Literal["PASS", "WARN", "BLOCK"]
    risk_score: int = Field(ge=0, le=100, description="0 = safest, 100 = highest release risk")
    summary: str
    findings: list[AuditFinding] = Field(default_factory=list)
    suppressed_count: int = 0
    scanned_scope: str = "full"


INLINE_IGNORE_RE = re.compile(r"minionguard\s*:\s*ignore", re.IGNORECASE)


def _load_ignore_patterns(root: Path) -> list[str]:
    ignore_file = root / ".minionguardignore"
    if not ignore_file.is_file():
        return []
    patterns: list[str] = []
    for raw in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            patterns.append(line.replace("\\", "/"))
    return patterns


def _is_ignored_rel(rel_posix: str, patterns: list[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(Path(rel_posix).name, pat):
            return True
    return False


def _get_git_changed_files(root: Path, staged_only: bool = False) -> set[str] | None:
    """Return relative POSIX paths of modified/staged files in git, or None if not a git repo."""
    if not (root / ".git").exists():
        return None
    try:
        changed: set[str] = set()
        if staged_only:
            cmds = [["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"]]
        else:
            cmds = [
                ["git", "diff", "--name-only", "--diff-filter=ACMR", "HEAD"],
                ["git", "ls-files", "--others", "--exclude-standard"],
            ]
        for cmd in cmds:
            proc = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, timeout=4, check=False)
            if proc.returncode == 0:
                for ln in proc.stdout.splitlines():
                    p = ln.strip().replace("\\", "/")
                    if p:
                        changed.add(p)
        return changed
    except OSError:
        return None


def _iter_text_files(root: Path, max_files: int = 120, only_files: set[str] | None = None):
    scanned = 0
    ignore_patterns = _load_ignore_patterns(root)
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        rel_posix = str(rel).replace("\\", "/")
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if ignore_patterns and _is_ignored_rel(rel_posix, ignore_patterns):
            continue
        if only_files is not None and rel_posix not in only_files:
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() in BINARY_EXTENSIONS:
            continue
        try:
            if path.stat().st_size > 256_000:
                continue
        except OSError:
            continue
        scanned += 1
        if scanned > max_files:
            break
        yield path, rel


def _is_env_tracked_by_git(root: Path) -> bool:
    if not (root / ".git").exists():
        return False
    try:
        proc = subprocess.run(
            ["git", "ls-files", "--error-unmatch", ".env"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return proc.returncode == 0
    except OSError:
        return False


@tool(
    name="scan_secrets",
    description="Scan text files in a repository directory for accidentally committed API keys, database URIs, or private keys. Supports diff-only scanning and inline `# minionguard: ignore` suppressions.",
    idempotent=True,
    tags=("security", "read-only"),
)
def scan_secrets(repo_path: str, max_files: int = 120, changed_only: bool = False, staged_only: bool = False) -> str:
    root = Path(repo_path).resolve()
    if not root.exists():
        return json.dumps({"error": f"Path does not exist: {root}"})

    only_files = _get_git_changed_files(root, staged_only=staged_only) if (changed_only or staged_only) else None
    hits: list[dict[str, str | int]] = []
    scanned = 0
    suppressed = 0
    for path, rel in _iter_text_files(root, max_files=max_files, only_files=only_files):
        scanned += 1
        # Do not flag local gitignored .env as a committed secret (hygiene tool tracks .env protection)
        if rel.name == ".env" and not _is_env_tracked_by_git(root):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = text.splitlines()
        for label, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                line_no = text[: match.start()].count("\n") + 1
                line_text = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
                if INLINE_IGNORE_RE.search(line_text):
                    suppressed += 1
                    continue
                hits.append(
                    {
                        "type": label,
                        "file": str(rel).replace("\\", "/"),
                        "line": line_no,
                        "preview": match.group(0)[:6] + "...[REDACTED]",
                    }
                )
    return json.dumps(
        {
            "scanned_files": scanned,
            "scope": "staged" if staged_only else ("diff" if changed_only else "full"),
            "suppressed_count": suppressed,
            "secret_hits": hits,
        },
        indent=2,
    )


@tool(
    name="scan_code_risks",
    description="Scan source code files for pre-release security anti-patterns (shell=True, eval/exec, unsafe yaml.load, TLS verify=False). Supports diff-only scanning and inline `# minionguard: ignore`.",
    idempotent=True,
    tags=("security", "sast", "read-only"),
)
def scan_code_risks(repo_path: str, max_files: int = 120, changed_only: bool = False, staged_only: bool = False) -> str:
    root = Path(repo_path).resolve()
    if not root.exists():
        return json.dumps({"error": f"Path does not exist: {root}"})

    only_files = _get_git_changed_files(root, staged_only=staged_only) if (changed_only or staged_only) else None
    risks: list[dict[str, str | int]] = []
    scanned = 0
    suppressed = 0
    for path, rel in _iter_text_files(root, max_files=max_files, only_files=only_files):
        if path.suffix.lower() not in CODE_EXTENSIONS:
            continue
        # Skip self-definition of regex rules inside minion_guard.py / test_tools.py
        if rel.name in {"minion_guard.py", "test_tools.py"}:
            continue
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = text.splitlines()
        for severity, label, pattern, rec in CODE_RISK_PATTERNS:
            for match in pattern.finditer(text):
                line_no = text[: match.start()].count("\n") + 1
                line_text = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
                if INLINE_IGNORE_RE.search(line_text):
                    suppressed += 1
                    continue
                risks.append(
                    {
                        "severity": severity,
                        "type": label,
                        "file": str(rel).replace("\\", "/"),
                        "line": line_no,
                        "recommendation": rec,
                    }
                )
    return json.dumps(
        {
            "scanned_code_files": scanned,
            "scope": "staged" if staged_only else ("diff" if changed_only else "full"),
            "suppressed_count": suppressed,
            "code_risks": risks,
        },
        indent=2,
    )


@tool(
    name="check_repo_hygiene",
    description="Check essential open-source & hackathon repository files (README, LICENSE, .gitignore, .env leakage).",
    idempotent=True,
    tags=("hygiene", "read-only"),
)
def check_repo_hygiene(repo_path: str) -> str:
    root = Path(repo_path).resolve()
    if not root.exists():
        return json.dumps({"error": f"Path does not exist: {root}"})

    entries = {p.name.lower() for p in root.iterdir()}
    has_readme = any(name.startswith("readme") for name in entries)
    has_license = any(name.startswith("license") for name in entries)
    has_gitignore = ".gitignore" in entries
    has_env_file = ".env" in entries
    gitignore_blocks_env = False
    if has_gitignore:
        gi_text = (root / ".gitignore").read_text(encoding="utf-8", errors="ignore")
        gitignore_blocks_env = any(ln.strip() in {".env", ".env*", "*.env"} for ln in gi_text.splitlines())

    env_tracked = _is_env_tracked_by_git(root)

    return json.dumps(
        {
            "repo_path": str(root),
            "has_readme": has_readme,
            "has_license": has_license,
            "has_gitignore": has_gitignore,
            "has_local_env_file": has_env_file,
            "gitignore_blocks_env": gitignore_blocks_env,
            "env_tracked_by_git": env_tracked,
        },
        indent=2,
    )


@tool(
    name="inspect_dependencies",
    description="Inspect Python (requirements.txt, pyproject.toml) or Node (package.json) manifests for unpinned package versions.",
    idempotent=True,
    tags=("dependencies", "read-only"),
)
def inspect_dependencies(repo_path: str) -> str:
    root = Path(repo_path).resolve()
    req_file = root / "requirements.txt"
    pyproject_file = root / "pyproject.toml"
    pkg_file = root / "package.json"
    result: dict[str, object] = {
        "manifests_found": [],
        "unpinned_python_deps": [],
        "unpinned_node_deps": [],
    }

    if req_file.exists():
        result["manifests_found"].append("requirements.txt")  # type: ignore[union-attr]
        lines = [
            ln.strip()
            for ln in req_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("-")
        ]
        unpinned = [ln for ln in lines if not any(op in ln for op in ("==", ">=", "~=", "<=", "!="))]
        result["python_dep_count"] = len(lines)
        result["unpinned_python_deps"] = unpinned

    if pyproject_file.exists():
        result["manifests_found"].append("pyproject.toml")  # type: ignore[union-attr]

    if pkg_file.exists():
        result["manifests_found"].append("package.json")  # type: ignore[union-attr]
        try:
            pkg = json.loads(pkg_file.read_text(encoding="utf-8", errors="ignore"))
            all_deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
            unpinned_node = [
                f"{name}@{ver}"
                for name, ver in all_deps.items()
                if str(ver).strip().lower() in {"*", "latest", ""}
            ]
            result["node_dep_count"] = len(all_deps)
            result["unpinned_node_deps"] = unpinned_node
        except json.JSONDecodeError:
            result["package_json_error"] = "Invalid JSON"

    return json.dumps(result, indent=2)


@tool(
    name="write_audit_markdown",
    description="Write a formatted RELEASE_AUDIT.md summary file into the target repository.",
    dangerous=True,
    tags=("write", "remediation"),
)
def write_audit_markdown(repo_path: str, markdown_content: str) -> str:
    out_path = Path(repo_path).resolve() / "RELEASE_AUDIT.md"
    out_path.write_text(markdown_content, encoding="utf-8")
    return f"Wrote audit report to {out_path}"


def _invoke_tool(tool_obj, *args, **kwargs):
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
    """Run all 4 read-only @tool scanners deterministically and return a validated AuditReport."""
    target = str(Path(repo_path).resolve())
    sec = json.loads(_invoke_tool(scan_secrets, target, changed_only=changed_only, staged_only=staged_only))
    code = json.loads(_invoke_tool(scan_code_risks, target, changed_only=changed_only, staged_only=staged_only))
    hyg = json.loads(_invoke_tool(check_repo_hygiene, target))
    dep = json.loads(_invoke_tool(inspect_dependencies, target))

    suppressed_total = int(sec.get("suppressed_count", 0)) + int(code.get("suppressed_count", 0))
    scope = "staged" if staged_only else ("diff" if changed_only else "full")

    findings: list[AuditFinding] = []
    hits = sec.get("secret_hits", [])
    for hit in hits:
        findings.append(
            AuditFinding(
                severity="critical",
                category="secrets",
                message=f"Leaked {hit['type']} in {hit['file']}:{hit['line']} ({hit['preview']})",
                recommendation="Revoke the credential immediately, remove it from git history, and load via environment variables.",
                file=str(hit["file"]),
                line=int(hit["line"]),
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
        summary = f"Release BLOCKED ({scope} scan): detected {crit_count} critical security issue(s) and {warn_count} warning(s)."
    elif warn_count > 0:
        verdict = "WARN"
        risk_score = min(70, 12 * warn_count)
        summary = f"Release WARN ({scope} scan): 0 leaked secrets, but {warn_count} hygiene/code/dependency warning(s) need attention."
    else:
        verdict = "PASS"
        risk_score = 0
        summary = f"Release PASS ({scope} scan): scanned {sec.get('scanned_files', 0)} file(s) with 0 leaked secrets, clean hygiene, and pinned dependencies."

    return AuditReport(
        target_path=target,
        verdict=verdict,
        risk_score=risk_score,
        summary=summary,
        findings=findings,
        suppressed_count=suppressed_total,
        scanned_scope=scope,
    )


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
                        "version": "1.3.0",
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
        f"# MinionGuard Pre-Release Audit — {report.verdict}",
        f"- **Target:** `{report.target_path}`",
        f"- **Verdict:** **{report.verdict}**",
        f"- **Risk Score:** `{report.risk_score}/100`",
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


def build_agent(
    model: str | None = None,
    allow_write: bool = False,
    structured_output: bool = True,
) -> Agent:
    tools = [scan_secrets, scan_code_risks, check_repo_hygiene, inspect_dependencies]
    if allow_write:
        tools.append(write_audit_markdown)

    instructions = (
        "You are MinionGuard, a rigorous pre-release security and repository readiness auditor. "
        "Always run scan_secrets, scan_code_risks, check_repo_hygiene, and inspect_dependencies on the target path "
        "before producing your final AuditReport. "
        "Verdict MUST be BLOCK if any secret_hits > 0 or env_tracked_by_git is true; "
        "WARN if code_risks, missing README/LICENSE/.gitignore, or unpinned dependencies exist; "
        "otherwise PASS with risk_score 0. Never invent findings not returned by tools."
    )
    return Agent(
        name="MinionGuard",
        instructions=instructions,
        tools=tools,
        forced_tools=list(FORCED_AUDIT_TOOLS),
        output_type=AuditReport if structured_output else None,
        model=model,
    )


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
        # Match explicit verdict header/label only — never substring-match words like "gitignore_blocks_env"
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
<div class="kicker">MinionGuard v1.3 • OpenMinion {openminion.__version__} Pre-Release Security Report</div>
<h1>Repository Audit &nbsp;<span class="pill">{verdict}</span></h1>
<div style="color:#6b6a65;font-size:14px">Target: <code>{esc_target}</code></div>
<div class="meta">
  <div class="m"><div class="ml">Risk Score</div><div class="mv">{risk_score}/100</div></div>
  <div class="m"><div class="ml">Tool Calls</div><div class="mv">{st.get('tool_calls', 4)}</div></div>
  <div class="m"><div class="ml">Tool Errors</div><div class="mv">{st.get('tool_errors', 0)}</div></div>
  <div class="m"><div class="ml">Latency</div><div class="mv">{st.get('duration_ms', '-')} ms</div></div>
</div>
<pre>{esc_body}</pre>
</div></body></html>"""


def should_fail_gate(verdict: str, fail_on: str) -> bool:
    if fail_on == "block":
        return verdict == "BLOCK"
    if fail_on == "warn":
        return verdict in {"BLOCK", "WARN"}
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MinionGuard v1.3 — OpenMinion 0.1 Pre-Release Repo Auditor")
    parser.add_argument("target", nargs="?", default=".", help="Path to local repository to audit")
    parser.add_argument("--model", default=None, help="Optional model override (defaults to openminion setup config)")
    parser.add_argument("--session-id", default=None, help="Optional session ID for OpenMinion memory")
    parser.add_argument("--timeout", type=float, default=90.0, help="Turn timeout in seconds")
    parser.add_argument("--write-report", action="store_true", help="Enable dangerous write_audit_markdown tool")
    parser.add_argument("--html-report", default=None, help="Optional path to export a Notion-style HTML audit report")
    parser.add_argument("--sarif", default=None, help="Optional path to export a SARIF 2.1.0 report for GitHub Code Scanning")
    parser.add_argument("--json", dest="json_output", action="store_true", help="Output structured AuditReport JSON")
    parser.add_argument("--diff", dest="changed_only", action="store_true", help="Scan only git-modified/untracked files (80-95%% faster)")
    parser.add_argument("--staged", dest="staged_only", action="store_true", help="Scan only git-staged files (ideal for pre-commit hooks)")
    parser.add_argument(
        "--smart-gate",
        action="store_true",
        help="Cost Guard: short-circuit critical deterministic BLOCK findings without burning LLM / $COR tokens",
    )
    parser.add_argument(
        "--offline-audit",
        action="store_true",
        help="Run all 4 @tool scanners locally without an LLM API key and emit validated AuditReport",
    )
    parser.add_argument(
        "--fail-on",
        choices=("none", "block", "warn"),
        default="none",
        help="CI/CD exit gate: return exit code 1 if verdict meets threshold",
    )
    args = parser.parse_args(argv)

    target = str(Path(args.target).resolve())
    t0 = time.perf_counter()
    report_obj: AuditReport | None = None
    stats: dict[str, object] | None = None

    if args.offline_audit:
        report_obj = synthesize_deterministic_report(
            target, changed_only=args.changed_only, staged_only=args.staged_only
        )
        stats = {
            "mode": "offline-deterministic",
            "scope": report_obj.scanned_scope,
            "suppressed_count": report_obj.suppressed_count,
            "tool_calls": 4,
            "tool_errors": 0,
            "llm_calls": 0,
            "estimated_llm_cost_usd": 0.0,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        }
    elif args.smart_gate:
        precheck = synthesize_deterministic_report(
            target, changed_only=args.changed_only, staged_only=args.staged_only
        )
        if precheck.verdict == "BLOCK":
            report_obj = precheck
            stats = {
                "mode": "smart-gate-fast-block",
                "scope": precheck.scanned_scope,
                "suppressed_count": precheck.suppressed_count,
                "tool_calls": 4,
                "tool_errors": 0,
                "llm_calls": 0,
                "estimated_llm_cost_usd": 0.0,
                "tokens_saved_estimate": 4200,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            }

    if report_obj is None:
        if not args.json_output:
            print(f"[MinionGuard v1.3] OpenMinion SDK v{openminion.__version__} | Auditing: {target}")

        agent = build_agent(model=args.model, allow_write=args.write_report, structured_output=True)

        def confirm_action(tool_name: str, tool_args: dict[str, object], call_id: str) -> bool:
            if tool_name == "write_audit_markdown":
                if not args.json_output:
                    print(f"[Approval Gate] Dangerous tool requested: {tool_name} ({call_id})")
                return os.environ.get("MINIONGUARD_AUTO_APPROVE") == "1"
            if not args.json_output:
                print(f"[Tool Approved] {tool_name}({tool_args})")
            return True

        session_id = args.session_id or f"minionguard-{int(time.time())}"
        prompt = f"Audit the repository at '{target}' using all forced inspection tools and return a validated AuditReport."
        try:
            result = agent.run(
                prompt,
                session_id=session_id,
                timeout_seconds=args.timeout,
                approval_callback=confirm_action,
            )
            if isinstance(getattr(result, "output", None), AuditReport):
                report_obj = result.output
            else:
                raw_text = result.text if hasattr(result, "text") else str(result)
                if "closure judgment unavailable" in raw_text.lower() or not raw_text.strip():
                    report_obj = synthesize_deterministic_report(
                        target, changed_only=args.changed_only, staged_only=args.staged_only
                    )
                else:
                    report_obj = AuditReport.model_validate_json(raw_text)
            stats = result.stats if hasattr(result, "stats") and result.stats else None
        except ProviderError as exc:
            print(f"[ProviderError] Model provider call failed: {exc}", file=sys.stderr)
            print("Tip: Configure a provider via `openminion setup --provider gemini` or pass `--offline-audit`.", file=sys.stderr)
            return 2
        except TurnTimeoutError as exc:
            print(f"[TurnTimeoutError] Turn exceeded {args.timeout}s: {exc}", file=sys.stderr)
            return 3
        except (AgentOutputValidationError, ValueError) as exc:
            # Resilient structured fallback when an upstream model breaks JSON formatting
            if not args.json_output:
                print(f"[Validation Fallback] Synthesizing deterministic AuditReport after model output error: {exc}", file=sys.stderr)
            report_obj = synthesize_deterministic_report(
                target, changed_only=args.changed_only, staged_only=args.staged_only
            )

    assert report_obj is not None

    if args.json_output:
        print(report_obj.model_dump_json(indent=2))
    else:
        print("\n" + "=" * 60)
        print(format_report_markdown(report_obj))
        print("=" * 60)
        if stats:
            print(f"[OpenMinion Run Stats] {stats}")

    if args.html_report:
        out_html = Path(args.html_report).resolve()
        out_html.write_text(render_notion_html_report(target, report_obj, stats), encoding="utf-8")
        if not args.json_output:
            print(f"[MinionGuard] Exported Notion-style HTML report -> {out_html}")

    if args.sarif:
        out_sarif = Path(args.sarif).resolve()
        out_sarif.write_text(json.dumps(render_sarif_report(report_obj), indent=2), encoding="utf-8")
        if not args.json_output:
            print(f"[MinionGuard] Exported SARIF 2.1.0 report -> {out_sarif}")

    return 1 if should_fail_gate(report_obj.verdict, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
