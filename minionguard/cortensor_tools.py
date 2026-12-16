"""Cortensor config hygiene, BFT PoI quorum, MemoryBundle delta tracking, and runtime diagnostics."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import openminion
from openminion import APIRuntime, Agent, MemoryBundle, OpenMinionConfig, tool

from .models import AuditDelta, AuditReport, INLINE_IGNORE_RE, PoIConsensusReport, SELF_SCAN_SKIP_FILES, VERSION
from .scanners import _get_git_changed_files, is_env_tracked_by_git, is_minionguard_self_scan, iter_text_files

CORTENSOR_HAZARD_RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "critical",
        "OpenMinion security policy globally disabled (OPENMINION_DISABLE_SECURITY_POLICY=true)",
        re.compile(r"OPENMINION_DISABLE_SECURITY_POLICY\s*[:=]\s*['\"]?(?:1|true|yes)['\"]?", re.IGNORECASE),
        "Remove OPENMINION_DISABLE_SECURITY_POLICY and enforce explicit approval_callback / ActionPolicy scopes.",
    ),
    (
        "critical",
        "Plaintext Cortensor API key in config/source",
        re.compile(r"['\"]?cortensor[_.]?api[_.]?key['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]", re.IGNORECASE),
        "Load Cortensor Portal/Router credentials strictly from environment variables or OS keychain.",
    ),
    (
        "warning",
        "Legacy Cortensor /api/v1/ endpoint detected",
        re.compile(r"https?://[^\s'\"`]+/api/v1/(?:completions|chat)", re.IGNORECASE),
        "Migrate to Cortensor Mainnet Full Alpha `/api/v2/completions` endpoints.",
    ),
    (
        "warning",
        "OpenMinion api_mode='auto' paired with /chat/completions routing pitfall",
        re.compile(r"['\"]?api_mode['\"]?\s*[:=]\s*['\"]auto['\"]", re.IGNORECASE),
        "Pin explicit provider api_mode when targeting OpenAI-compatible or Cortensor Portal endpoints.",
    ),
]


@tool(
    name="scan_cortensor_config",
    description="Audit Cortensor & OpenMinion workspace files for policy bypasses, plaintext cortensor.api_key, legacy /api/v1/ URLs, and routing pitfalls.",
    min_scope="READ_ONLY",
    idempotent=True,
    tags=("cortensor", "openminion", "security", "read-only"),
)
def scan_cortensor_config(
    repo_path: str,
    max_files: int = 150,
    changed_only: bool = False,
    staged_only: bool = False,
) -> str:
    root = Path(repo_path).resolve()
    if not root.exists():
        return json.dumps({"error": f"Path does not exist: {root}"})

    only_files = _get_git_changed_files(root, staged_only=staged_only) if (changed_only or staged_only) else None
    self_scan = is_minionguard_self_scan(root)
    hazards: list[dict[str, str | int]] = []
    scanned = 0
    suppressed = 0
    target_exts = {".json", ".yaml", ".yml", ".toml", ".env", ".py", ".sh", ".ps1", ".ini", ".cfg"}
    for path, rel in iter_text_files(root, max_files=max_files, only_files=only_files):
        rel_posix = str(rel).replace("\\", "/")
        if self_scan and rel_posix in SELF_SCAN_SKIP_FILES:
            continue
        if path.suffix.lower() not in target_exts and not rel.name.startswith(".env"):
            continue
        if rel.name == ".env" and not is_env_tracked_by_git(root):
            continue
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = text.splitlines()
        for severity, label, pattern, rec in CORTENSOR_HAZARD_RULES:
            for match in pattern.finditer(text):
                line_no = text[: match.start()].count("\n") + 1
                line_text = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
                if INLINE_IGNORE_RE.search(line_text):
                    suppressed += 1
                    continue
                hazards.append(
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
            "scanned_config_files": scanned,
            "scope": "staged" if staged_only else ("diff" if changed_only else "full"),
            "suppressed_count": suppressed,
            "cortensor_hazards": hazards,
        },
        indent=2,
    )


def _tokenize(text: str) -> Counter[str]:
    return Counter(re.findall(r"[a-z0-9_]+", text.lower()))


def _cosine_sim(a: Counter[str], b: Counter[str]) -> float:
    if not a or not b:
        return 0.0
    dot = sum(a[k] * b[k] for k in a.keys() & b.keys())
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    return round(dot / (na * nb), 4) if na and nb else 0.0


def _js_divergence(a: Counter[str], b: Counter[str]) -> float:
    """Normalized Jensen-Shannon divergence in [0, 1] (log base 2)."""
    vocab = a.keys() | b.keys()
    if not vocab:
        return 0.0
    ta, tb = sum(a.values()), sum(b.values())
    if ta == 0 or tb == 0:
        return 1.0
    div = 0.0
    for tok in vocab:
        p = a[tok] / ta
        q = b[tok] / tb
        m = 0.5 * (p + q)
        if p > 0:
            div += 0.5 * p * math.log2(p / m)
        if q > 0:
            div += 0.5 * q * math.log2(q / m)
    return round(min(1.0, max(0.0, div)), 4)


def evaluate_poi_quorum(
    miner_outputs: list[dict[str, str]],
    similarity_threshold: float = 0.55,
    max_js_divergence: float = 0.45,
) -> PoIConsensusReport:
    """Compute 3+ miner BFT Proof-of-Inference semantic consensus and isolate Byzantine outliers."""
    if len(miner_outputs) < 2:
        raise ValueError("PoI quorum evaluation requires at least 2 miner outputs.")

    vecs = [_tokenize(f"{m.get('verdict', '')} {m.get('text', '')}") for m in miner_outputs]
    n = len(miner_outputs)
    pair_cos: list[float] = []
    pair_js: list[float] = []
    agree_counts = [0] * n

    for i in range(n):
        for j in range(i + 1, n):
            cos = _cosine_sim(vecs[i], vecs[j])
            js = _js_divergence(vecs[i], vecs[j])
            pair_cos.append(cos)
            pair_js.append(js)
            same_verdict = str(miner_outputs[i].get("verdict", "")).upper() == str(
                miner_outputs[j].get("verdict", "")
            ).upper()
            if same_verdict and cos >= similarity_threshold and js <= max_js_divergence:
                agree_counts[i] += 1
                agree_counts[j] += 1

    needed_peers = max(1, math.ceil((2 * n) / 3) - 1)
    inliers = [i for i, c in enumerate(agree_counts) if c >= needed_peers]
    outliers = [str(miner_outputs[i].get("miner_id", f"miner-{i+1}")) for i in range(n) if i not in inliers]
    quorum_reached = len(inliers) >= math.ceil((2 * n) / 3)

    verdict_votes = Counter(
        str(miner_outputs[i].get("verdict", "UNKNOWN")).upper() for i in (inliers or range(n))
    )
    consensus_verdict = verdict_votes.most_common(1)[0][0] if quorum_reached else "SPLIT_FAIL"
    agreement_ratio = round(len(inliers) / n, 4)

    normalized_miners = [
        {
            "miner_id": str(m.get("miner_id", f"miner-{idx + 1}")),
            "text": str(m.get("text", "")),
            "verdict": str(m.get("verdict", "")),
        }
        for idx, m in enumerate(miner_outputs)
    ]
    canonical = json.dumps(
        {
            "consensus_verdict": consensus_verdict,
            "miners": normalized_miners,
            "outliers": outliers,
            "quorum_reached": quorum_reached,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    attestation = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return PoIConsensusReport(
        miner_count=n,
        quorum_reached=quorum_reached,
        agreement_ratio=agreement_ratio,
        mean_cosine_similarity=round(sum(pair_cos) / len(pair_cos), 4),
        mean_js_divergence=round(sum(pair_js) / len(pair_js), 4),
        outlier_miners=outliers,
        consensus_verdict=consensus_verdict,
        attestation_sha256=attestation,
    )


@tool(
    name="verify_poi_quorum",
    description="Evaluate multi-miner Cortensor Proof-of-Inference (PoI) outputs for BFT 2/3 semantic agreement using Cosine similarity & Jensen-Shannon divergence.",
    min_scope="READ_ONLY",
    idempotent=True,
    tags=("cortensor", "poi", "consensus", "read-only"),
)
def verify_poi_quorum(miner_outputs_json: str) -> str:
    payload = json.loads(miner_outputs_json)
    report = evaluate_poi_quorum(payload)
    return report.model_dump_json(indent=2)


def export_memory_bundle(report: AuditReport) -> MemoryBundle:
    """Serialize an AuditReport into a portable OpenMinion MemoryBundle (memory_bundle.v1)."""
    items = [
        {
            "key": f"{f.severity}:{f.category}:{f.file or ''}:{int(f.line or 0)}",
            "severity": f.severity,
            "category": f.category,
            "file": f.file or "",
            "line": int(f.line or 0),
            "message": f.message,
        }
        for f in report.findings
    ]
    return MemoryBundle(
        items=items,
        metadata={
            "tool": "MinionGuard",
            "tool_version": VERSION,
            "target_path": report.target_path,
            "verdict": report.verdict,
            "risk_score": report.risk_score,
            "captured_at": datetime.now(timezone.utc).isoformat(),
        },
    )


def diff_against_memory_bundle(report: AuditReport, prior: MemoryBundle) -> AuditDelta:
    """Compare current AuditReport findings against a prior OpenMinion MemoryBundle."""
    cur_keys = {f"{f.severity}:{f.category}:{f.file or ''}:{int(f.line or 0)}" for f in report.findings}
    prev_keys = {str(it.get("key", "")) for it in (prior.items or []) if it.get("key")}
    new_f = sorted(cur_keys - prev_keys)
    res_f = sorted(prev_keys - cur_keys)
    unchanged = len(cur_keys & prev_keys)
    if new_f and not res_f:
        trend = "REGRESSED"
    elif res_f and not new_f:
        trend = "IMPROVED"
    elif len(new_f) > len(res_f):
        trend = "REGRESSED"
    elif len(res_f) > len(new_f):
        trend = "IMPROVED"
    else:
        trend = "UNCHANGED"
    return AuditDelta(
        baseline_version=prior.version,
        baseline_verdict=str((prior.metadata or {}).get("verdict", "UNKNOWN")),
        new_findings=new_f,
        resolved_findings=res_f,
        unchanged_count=unchanged,
        trend=trend,
    )


def collect_runtime_diagnostics() -> dict[str, object]:
    """Inspect live OpenMinion 0.1.26 SDK & APIRuntime building-block capabilities."""
    lazy_exports = sorted(getattr(openminion, "_LAZY_EXPORTS", {}).keys())
    api_methods = sorted(m for m in dir(APIRuntime) if not m.startswith("_"))
    return {
        "python_version": sys.version.split()[0],
        "minionguard_version": VERSION,
        "openminion_version": getattr(openminion, "__version__", "unknown"),
        "lazy_exports_count": len(lazy_exports),
        "lazy_exports": lazy_exports,
        "supports_subagent": "subagent" in lazy_exports,
        "supports_handoff": "Handoff" in lazy_exports,
        "supports_memory_bundle": "MemoryBundle" in lazy_exports,
        "supports_run_stream": hasattr(Agent, "run_stream"),
        "supports_api_runtime": "APIRuntime" in lazy_exports,
        "supports_config_class": OpenMinionConfig is not None,
        "approval_callback_contract": "(tool_name: str, tool_args: dict[str, Any], approval_id: str) -> bool | Awaitable[bool]",
        "api_runtime_diagnostics_methods": [
            m
            for m in (
                "capability_report",
                "capability_runtime_diagnostics",
                "runtime_posture",
                "tool_inventory_report",
                "scheduler_readiness",
                "durable_audit_log",
                "submit_turn",
            )
            if m in api_methods
        ],
    }
