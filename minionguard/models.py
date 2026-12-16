"""Pydantic schemas and shared scanner constants for MinionGuard v2.1."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field

VERSION = "2.1.0"

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Google/Gemini API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("OpenAI-style API Key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("Anthropic API Key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("Stripe Live Secret Key", re.compile(r"sk_live_[0-9A-Za-z]{20,}")),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("GitHub Personal Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    (
        "Hardcoded Database URI",
        re.compile(r"(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis)://[^:\s'\"`]+:[^@\s'\"`]{4,}@[^\s'\"`]+"),
    ),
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
    "repro",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp",
    ".mp4", ".mov", ".avi", ".wav", ".mp3", ".ogg",
    ".pdf", ".zip", ".gz", ".tar", ".7z", ".exe", ".dll", ".so",
    ".sqlite", ".sqlite3", ".db", ".pyc", ".pyo", ".woff", ".woff2", ".ttf",
}

CODE_EXTENSIONS = {".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".sh"}

SELF_SCAN_SKIP_FILES = {
    "minion_guard.py",
    "minionguard/models.py",
    "minionguard/scanners.py",
    "minionguard/cortensor_tools.py",
    "test_tools.py",
    "docs/sandbox.js",
}

FORCED_AUDIT_TOOLS = [
    "scan_secrets",
    "scan_code_risks",
    "check_repo_hygiene",
    "inspect_dependencies",
    "scan_cortensor_config",
]

INLINE_IGNORE_RE = re.compile(r"minionguard\s*:\s*ignore", re.IGNORECASE)


class AuditFinding(BaseModel):
    severity: Literal["critical", "warning", "info"]
    category: Literal["secrets", "code_risk", "hygiene", "dependencies", "cortensor_config", "other"]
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


class CriticReview(BaseModel):
    grounded: bool = Field(description="True only if every finding matches verified tool evidence.")
    hallucinated_claims: list[str] = Field(default_factory=list)
    missed_criticals: list[str] = Field(default_factory=list)
    reviewer_note: str


class PoIConsensusReport(BaseModel):
    miner_count: int
    quorum_reached: bool
    agreement_ratio: float = Field(ge=0.0, le=1.0)
    mean_cosine_similarity: float = Field(ge=0.0, le=1.0)
    mean_js_divergence: float = Field(ge=0.0, le=1.0)
    outlier_miners: list[str] = Field(default_factory=list)
    consensus_verdict: str
    attestation_sha256: str


class AuditDelta(BaseModel):
    baseline_version: str = "memory_bundle.v1"
    baseline_verdict: str = "UNKNOWN"
    new_findings: list[str] = Field(default_factory=list)
    resolved_findings: list[str] = Field(default_factory=list)
    unchanged_count: int = 0
    trend: Literal["IMPROVED", "REGRESSED", "UNCHANGED"] = "UNCHANGED"
