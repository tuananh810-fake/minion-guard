"""CLI entrypoint for MinionGuard v2.1 (OpenMinion 0.1.26 — 10/10 Building Blocks)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from pathlib import Path

import openminion
from openminion import AgentOutputValidationError, MemoryBundle, ProviderError, TurnTimeoutError

from .agent_runtime import (
    build_agent,
    build_critic_subagent,
    synthesize_deterministic_report,
)
from .cortensor_tools import (
    collect_runtime_diagnostics,
    diff_against_memory_bundle,
    evaluate_poi_quorum,
    export_memory_bundle,
)
from .models import AuditReport, VERSION
from .reporters import format_report_markdown, render_notion_html_report, render_sarif_report


def should_fail_gate(verdict: str, fail_on: str) -> bool:
    if fail_on == "block":
        return verdict == "BLOCK"
    if fail_on == "warn":
        return verdict in {"BLOCK", "WARN"}
    return False


def _run_poi_demo(poi_file: str | None) -> int:
    if poi_file:
        samples = json.loads(Path(poi_file).read_text(encoding="utf-8"))
    else:
        samples = [
            {"miner_id": "cortensor-miner-1", "verdict": "BLOCK", "text": "critical leaked api key found in config.py release blocked"},
            {"miner_id": "cortensor-miner-2", "verdict": "BLOCK", "text": "critical leaked api key detected in config.py block release"},
            {"miner_id": "cortensor-miner-3-byzantine", "verdict": "PASS", "text": "everything looks completely clean safe to publish ship now"},
        ]
    report = evaluate_poi_quorum(samples)
    print(report.model_dump_json(indent=2))
    return 0 if report.quorum_reached else 4


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"MinionGuard v{VERSION} — OpenMinion 0.1.26 Pre-Release & Cortensor Auditor")
    parser.add_argument("target", nargs="?", default=".", help="Path to local repository to audit")
    parser.add_argument("--model", default=None, help="Optional model override")
    parser.add_argument("--session-id", default=None, help="Session ID for OpenMinion memory/session continuity")
    parser.add_argument("--resume", action="store_true", help="Resume an existing OpenMinion session_id")
    parser.add_argument("--stream", action="store_true", help="Stream live deltas via Agent.run_stream with cancel_event")
    parser.add_argument("--with-critic", action="store_true", help="Run read-only remediation-critic subagent after primary audit")
    parser.add_argument("--with-handoff", action="store_true", help="Attach peer OpenMinion Handoff to remediation-critic-peer")
    parser.add_argument("--memory-out", default=None, help="Export audit findings to an OpenMinion MemoryBundle JSON file")
    parser.add_argument("--memory-in", default=None, help="Compare against a prior OpenMinion MemoryBundle JSON baseline")
    parser.add_argument("--doctor", action="store_true", help="Print live OpenMinion 0.1.26 SDK & APIRuntime diagnostics and exit")
    parser.add_argument("--poi-demo", action="store_true", help="Run 3-miner BFT Proof-of-Inference (PoI) quorum verification demo")
    parser.add_argument("--poi-file", default=None, help="Path to JSON array of miner outputs for PoI quorum verification")
    parser.add_argument("--timeout", type=float, default=90.0, help="Turn timeout in seconds")
    parser.add_argument("--write-report", action="store_true", help="Enable dangerous WRITE_SAFE write_audit_markdown tool")
    parser.add_argument("--html-report", default=None, help="Export a Notion-style HTML audit report")
    parser.add_argument("--sarif", default=None, help="Export a SARIF 2.1.0 report for GitHub Code Scanning")
    parser.add_argument("--json", dest="json_output", action="store_true", help="Output structured AuditReport JSON")
    parser.add_argument("--diff", dest="changed_only", action="store_true", help="Scan only git-modified/untracked files")
    parser.add_argument("--staged", dest="staged_only", action="store_true", help="Scan only git-staged files")
    parser.add_argument("--smart-gate", action="store_true", help="Skip LLM / $COR call on obvious deterministic BLOCK findings")
    parser.add_argument("--offline-audit", action="store_true", help="Run all 5 @tool scanners deterministically without an API key")
    parser.add_argument("--fail-on", choices=("none", "block", "warn"), default="none", help="CI exit code gate")
    args = parser.parse_args(argv)

    if args.doctor:
        print(json.dumps(collect_runtime_diagnostics(), indent=2))
        return 0

    if args.poi_demo or args.poi_file:
        return _run_poi_demo(args.poi_file)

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
            "tool_calls": 5,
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
                "tool_calls": 5,
                "tool_errors": 0,
                "llm_calls": 0,
                "estimated_llm_cost_usd": 0.0,
                "tokens_saved_estimate": 4600,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            }

    if report_obj is None:
        if not args.json_output:
            print(f"[MinionGuard v{VERSION}] OpenMinion SDK v{openminion.__version__} | Auditing: {target}")

        session_id = args.session_id or f"minionguard-{int(time.time())}"
        agent = build_agent(
            model=args.model,
            allow_write=args.write_report,
            structured_output=True,
            session_id=session_id,
            include_handoff=args.with_handoff,
        )

        def confirm_action(tool_name: str, tool_args: dict[str, object], approval_id: str) -> bool:
            if tool_name == "write_audit_markdown":
                if not args.json_output:
                    print(f"[Approval Gate] WRITE_SAFE dangerous tool requested: {tool_name} (approval_id={approval_id})")
                return os.environ.get("MINIONGUARD_AUTO_APPROVE") == "1"
            if not args.json_output:
                print(f"[Tool Approved] {tool_name}({tool_args})")
            return True

        prompt = f"Audit the repository at '{target}' using all 5 forced inspection tools and return a validated AuditReport."
        cancel_event = threading.Event()
        try:
            if args.stream:
                def _on_delta(delta: object) -> None:
                    if not args.json_output:
                        sys.stderr.write(str(delta))
                        sys.stderr.flush()

                result = agent.run_stream(
                    prompt,
                    session_id=session_id,
                    on_delta=_on_delta,
                    timeout_seconds=args.timeout,
                    approval_callback=confirm_action,
                    cancel_event=cancel_event,
                    resume=args.resume,
                )
            else:
                result = agent.run(
                    prompt,
                    session_id=session_id,
                    timeout_seconds=args.timeout,
                    approval_callback=confirm_action,
                    cancel_event=cancel_event,
                    resume=args.resume,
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

            if args.with_critic:
                critic = build_critic_subagent(agent, model=args.model)
                critic_prompt = (
                    f"Verify this AuditReport for '{target}' using verify_evidence_claims:\n"
                    f"{report_obj.model_dump_json()}"
                )
                critic_res = critic.run(critic_prompt, timeout_seconds=30.0, approval_callback=confirm_action)
                if not args.json_output:
                    print(f"[Critic Subagent] {getattr(critic_res, 'output', critic_res)}")
        except ProviderError as exc:
            print(f"[ProviderError] Model provider call failed: {exc}", file=sys.stderr)
            return 2
        except TurnTimeoutError as exc:
            print(f"[TurnTimeoutError] Turn exceeded {args.timeout}s: {exc}", file=sys.stderr)
            return 3
        except (AgentOutputValidationError, ValueError) as exc:
            if not args.json_output:
                print(f"[Validation Fallback] Deterministic AuditReport after output error: {exc}", file=sys.stderr)
            report_obj = synthesize_deterministic_report(
                target, changed_only=args.changed_only, staged_only=args.staged_only
            )
        finally:
            close_fn = getattr(agent, "close", None)
            if callable(close_fn):
                close_fn()

    assert report_obj is not None
    delta_obj = None
    if args.memory_in:
        prior_bundle = MemoryBundle.from_json(Path(args.memory_in).read_text(encoding="utf-8"))
        delta_obj = diff_against_memory_bundle(report_obj, prior_bundle)
    if args.memory_out:
        out_mem = Path(args.memory_out).resolve()
        out_mem.write_text(export_memory_bundle(report_obj).to_json(), encoding="utf-8")

    if args.json_output:
        print(report_obj.model_dump_json(indent=2))
    else:
        print("\n" + "=" * 60)
        print(format_report_markdown(report_obj))
        if delta_obj is not None:
            print(
                f"\n[MemoryBundle Delta ({delta_obj.baseline_version})] "
                f"trend={delta_obj.trend} | new={len(delta_obj.new_findings)} | "
                f"resolved={len(delta_obj.resolved_findings)} | unchanged={delta_obj.unchanged_count}"
            )
        print("=" * 60)
        if stats:
            print(f"[OpenMinion Run Stats] {stats}")

    if args.html_report:
        out_html = Path(args.html_report).resolve()
        out_html.write_text(render_notion_html_report(target, report_obj, stats), encoding="utf-8")
    if args.sarif:
        out_sarif = Path(args.sarif).resolve()
        out_sarif.write_text(json.dumps(render_sarif_report(report_obj), indent=2), encoding="utf-8")

    return 1 if should_fail_gate(report_obj.verdict, args.fail_on) else 0
