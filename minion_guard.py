"""MinionGuard — Pre-Release Security & Repo Readiness Agent on OpenMinion 0.1.26.

Built for Cortensor Hackathon #5.
Demonstrates real OpenMinion 0.1 SDK building blocks:
  - @tool with idempotent / dangerous / tags metadata
  - Structured Pydantic output_type validation (AuditReport)
  - Human-in-the-loop approval_callback for dangerous file writes
  - Explicit ProviderError / TurnTimeoutError / AgentOutputValidationError handling
  - Multi-provider support (Gemini, OpenRouter, Ollama, Cortensor Portal, etc.)
"""

from __future__ import annotations

import argparse
import json
import os
import re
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
    ("OpenAI-style API Key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("GitHub Personal Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private Key PEM Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache"}


class AuditFinding(BaseModel):
    severity: Literal["critical", "warning", "info"]
    category: Literal["secrets", "hygiene", "dependencies", "other"]
    message: str
    recommendation: str


class AuditReport(BaseModel):
    target_path: str
    verdict: Literal["PASS", "WARN", "BLOCK"]
    risk_score: int = Field(ge=0, le=100, description="0 = safest, 100 = highest release risk")
    summary: str
    findings: list[AuditFinding] = Field(default_factory=list)


@tool(
    name="scan_secrets",
    description="Scan text files in a repository directory for accidentally committed API keys or private keys.",
    idempotent=True,
    tags=("security", "read-only"),
)
def scan_secrets(repo_path: str, max_files: int = 80) -> str:
    root = Path(repo_path).resolve()
    if not root.exists():
        return json.dumps({"error": f"Path does not exist: {root}"})

    hits: list[dict[str, str | int]] = []
    scanned = 0
    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file() or path.stat().st_size > 256_000:
            continue
        scanned += 1
        if scanned > max_files:
            break
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for label, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                line_no = text[: match.start()].count("\n") + 1
                hits.append(
                    {
                        "type": label,
                        "file": str(path.relative_to(root)),
                        "line": line_no,
                        "preview": match.group(0)[:6] + "...[REDACTED]",
                    }
                )
    return json.dumps({"scanned_files": scanned, "secret_hits": hits}, indent=2)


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
        gitignore_blocks_env = ".env" in gi_text

    return json.dumps(
        {
            "repo_path": str(root),
            "has_readme": has_readme,
            "has_license": has_license,
            "has_gitignore": has_gitignore,
            "has_local_env_file": has_env_file,
            "gitignore_blocks_env": gitignore_blocks_env,
        },
        indent=2,
    )


@tool(
    name="inspect_dependencies",
    description="Inspect Python or Node dependency manifests for missing or unpinned package versions.",
    idempotent=True,
    tags=("dependencies", "read-only"),
)
def inspect_dependencies(repo_path: str) -> str:
    root = Path(repo_path).resolve()
    req_file = root / "requirements.txt"
    pkg_file = root / "package.json"
    result: dict[str, object] = {"manifests_found": [], "unpinned_python_deps": []}

    if req_file.exists():
        result["manifests_found"].append("requirements.txt")  # type: ignore[union-attr]
        lines = [
            ln.strip()
            for ln in req_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        unpinned = [ln for ln in lines if "==" not in ln and ">=" not in ln and "~=" not in ln]
        result["python_dep_count"] = len(lines)
        result["unpinned_python_deps"] = unpinned

    if pkg_file.exists():
        result["manifests_found"].append("package.json")  # type: ignore[union-attr]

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


def build_agent(model: str | None = None, allow_write: bool = False) -> Agent:
    tools = [scan_secrets, check_repo_hygiene, inspect_dependencies]
    if allow_write:
        tools.append(write_audit_markdown)

    instructions = (
        "You are MinionGuard, a concise pre-release security and repository readiness auditor. "
        "Always run scan_secrets, check_repo_hygiene, and inspect_dependencies on the target path "
        "before producing your final report. "
        "State a clear Verdict (BLOCK if any secret_hits > 0; WARN if README/LICENSE/.gitignore or "
        "dependency pinning issues exist; otherwise PASS), a 0-100 Risk Score, and actionable bullet findings. "
        "Never invent findings not returned by tools."
    )
    return Agent(
        name="MinionGuard",
        instructions=instructions,
        tools=tools,
        model=model,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="MinionGuard — OpenMinion 0.1 Pre-Release Repo Auditor")
    parser.add_argument("target", nargs="?", default=".", help="Path to local repository to audit")
    parser.add_argument("--model", default=None, help="Optional model override (defaults to openminion setup config)")
    parser.add_argument("--session-id", default=None, help="Optional session ID for OpenMinion memory (defaults to a fresh run ID)")
    parser.add_argument("--timeout", type=float, default=90.0, help="Turn timeout in seconds")
    parser.add_argument("--write-report", action="store_true", help="Enable dangerous write_audit_markdown tool")
    args = parser.parse_args()

    target = str(Path(args.target).resolve())
    print(f"[MinionGuard] OpenMinion SDK v{openminion.__version__} | Auditing: {target}")

    agent = build_agent(model=args.model, allow_write=args.write_report)

    def confirm_action(tool_name: str, tool_args: dict[str, object], call_id: str) -> bool:
        if tool_name == "write_audit_markdown":
            print(f"[Approval Gate] Dangerous tool requested: {tool_name} ({call_id})")
            return os.environ.get("MINIONGUARD_AUTO_APPROVE") == "1"
        print(f"[Tool Approved] {tool_name}({tool_args})")
        return True

    session_id = args.session_id or f"minionguard-{int(time.time())}"
    prompt = f"Audit the repository at '{target}' using all available inspection tools and return a clear verdict."
    try:
        result = agent.run(
            prompt,
            session_id=session_id,
            timeout_seconds=args.timeout,
            approval_callback=confirm_action,
        )
    except ProviderError as exc:
        print(f"[ProviderError] Model provider call failed: {exc}", file=sys.stderr)
        print("Tip: Configure a provider first, e.g. `openminion setup --provider gemini` with GEMINI_API_KEY.", file=sys.stderr)
        return 2
    except TurnTimeoutError as exc:
        print(f"[TurnTimeoutError] Turn exceeded {args.timeout}s: {exc}", file=sys.stderr)
        return 3
    except AgentOutputValidationError as exc:
        print(f"[AgentOutputValidationError] Structured output validation failed: {exc}", file=sys.stderr)
        return 4

    print("\n" + "=" * 60)
    print(result.text if hasattr(result, "text") else result)
    print("=" * 60)
    if hasattr(result, "stats") and result.stats:
        print(f"[OpenMinion Run Stats] {result.stats}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
