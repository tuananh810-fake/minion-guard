"""Core OpenMinion @tool security, SAST, hygiene, dependency, and remediation scanners."""

from __future__ import annotations

import fnmatch
import json
import subprocess
from pathlib import Path

from openminion import tool

from .models import (
    BINARY_EXTENSIONS,
    CODE_EXTENSIONS,
    CODE_RISK_PATTERNS,
    INLINE_IGNORE_RE,
    SECRET_PATTERNS,
    SELF_SCAN_SKIP_FILES,
    SKIP_DIRS,
)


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


def iter_text_files(root: Path, max_files: int = 150, only_files: set[str] | None = None):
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
        if not path.is_file() or path.suffix.lower() in BINARY_EXTENSIONS:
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


def is_minionguard_self_scan(root: Path) -> bool:
    return (root / "minionguard" / "scanners.py").is_file()


def is_env_tracked_by_git(root: Path) -> bool:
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
    description="Scan text files in a repository for leaked API keys, DB URIs, or private keys. Supports diff-only scanning and `# minionguard: ignore`.",
    min_scope="READ_ONLY",
    idempotent=True,
    tags=("security", "read-only"),
)
def scan_secrets(repo_path: str, max_files: int = 150, changed_only: bool = False, staged_only: bool = False) -> str:
    root = Path(repo_path).resolve()
    if not root.exists():
        return json.dumps({"error": f"Path does not exist: {root}"})

    only_files = _get_git_changed_files(root, staged_only=staged_only) if (changed_only or staged_only) else None
    hits: list[dict[str, str | int]] = []
    scanned = 0
    suppressed = 0
    for path, rel in iter_text_files(root, max_files=max_files, only_files=only_files):
        scanned += 1
        if rel.name == ".env" and not is_env_tracked_by_git(root):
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
    description="Scan source code for SAST anti-patterns (shell=True, eval/exec, unsafe yaml.load, TLS verify=False).",
    min_scope="READ_ONLY",
    idempotent=True,
    tags=("security", "sast", "read-only"),
)
def scan_code_risks(repo_path: str, max_files: int = 150, changed_only: bool = False, staged_only: bool = False) -> str:
    root = Path(repo_path).resolve()
    if not root.exists():
        return json.dumps({"error": f"Path does not exist: {root}"})

    only_files = _get_git_changed_files(root, staged_only=staged_only) if (changed_only or staged_only) else None
    self_scan = is_minionguard_self_scan(root)
    risks: list[dict[str, str | int]] = []
    scanned = 0
    suppressed = 0
    for path, rel in iter_text_files(root, max_files=max_files, only_files=only_files):
        rel_posix = str(rel).replace("\\", "/")
        if path.suffix.lower() not in CODE_EXTENSIONS or (self_scan and rel_posix in SELF_SCAN_SKIP_FILES):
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
    min_scope="READ_ONLY",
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

    return json.dumps(
        {
            "repo_path": str(root),
            "has_readme": has_readme,
            "has_license": has_license,
            "has_gitignore": has_gitignore,
            "has_local_env_file": has_env_file,
            "gitignore_blocks_env": gitignore_blocks_env,
            "env_tracked_by_git": is_env_tracked_by_git(root),
        },
        indent=2,
    )


@tool(
    name="inspect_dependencies",
    description="Inspect Python (requirements.txt, pyproject.toml) or Node (package.json) manifests for unpinned dependencies.",
    min_scope="READ_ONLY",
    idempotent=True,
    tags=("dependencies", "read-only"),
)
def inspect_dependencies(repo_path: str) -> str:
    root = Path(repo_path).resolve()
    req_file, pyproject_file, pkg_file = root / "requirements.txt", root / "pyproject.toml", root / "package.json"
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
        result["python_dep_count"] = len(lines)
        result["unpinned_python_deps"] = [
            ln for ln in lines if not any(op in ln for op in ("==", ">=", "~=", "<=", "!="))
        ]
    if pyproject_file.exists():
        result["manifests_found"].append("pyproject.toml")  # type: ignore[union-attr]
    if pkg_file.exists():
        result["manifests_found"].append("package.json")  # type: ignore[union-attr]
        try:
            pkg = json.loads(pkg_file.read_text(encoding="utf-8", errors="ignore"))
            all_deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
            result["node_dep_count"] = len(all_deps)
            result["unpinned_node_deps"] = [
                f"{name}@{ver}" for name, ver in all_deps.items() if str(ver).strip().lower() in {"*", "latest", ""}
            ]
        except json.JSONDecodeError:
            result["package_json_error"] = "Invalid JSON"
    return json.dumps(result, indent=2)


@tool(
    name="write_audit_markdown",
    description="Write a formatted RELEASE_AUDIT.md summary file into the target repository (requires approval_callback).",
    min_scope="WRITE_SAFE",
    dangerous=True,
    tags=("write", "remediation"),
)
def write_audit_markdown(repo_path: str, markdown_content: str) -> str:
    root = Path(repo_path).resolve()
    if not root.is_dir():
        return json.dumps({"error": f"Target repository directory does not exist: {root}"})
    out_path = (root / "RELEASE_AUDIT.md").resolve()
    if out_path.parent != root:
        return json.dumps({"error": "Refused path traversal outside target repository."})
    out_path.write_text(markdown_content, encoding="utf-8")
    return f"Wrote audit report to {out_path}"
