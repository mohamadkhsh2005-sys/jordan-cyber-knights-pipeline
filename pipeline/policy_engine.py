import argparse
from datetime import datetime, timezone
import json
import os
import sys
from typing import Any, Dict, List
import urllib.parse
import urllib.request

from pipeline.adapters import (
    parse_bandit,
    parse_custom_analyzer,
    parse_trivy,
    parse_trufflehog,
)


def evaluate_policy(
    scans: List[Dict[str, Any]], policy: Dict[str, Any]
) -> Dict[str, Any]:
    reasons: List[str] = []
    blocking_findings: List[Dict[str, Any]] = []

    required_tools = set(policy.get("required_tools", []))
    blocking_severities = {
        s.upper() for s in policy.get("blocking_severities", [])
    }
    block_on_secret = bool(policy.get("block_on_secret_finding", True))
    block_on_unknown = bool(policy.get("block_on_unknown_severity", True))
    block_on_error = bool(policy.get("block_on_scan_error", True))
    block_on_missing = bool(policy.get("block_on_missing_required_tool", True))
    block_on_skipped = bool(policy.get("block_on_skipped_required_tool", True))

    scans_by_tool = {s.get("tool"): s for s in scans}

    # 1. Check required tools presence and status
    for tool in required_tools:
        if tool not in scans_by_tool:
            if block_on_missing:
                reasons.append(f"Required security tool missing from report: '{tool}'.")
            continue

        scan = scans_by_tool[tool]
        status = scan.get("status")
        if status == "error" and block_on_error:
            err_msg = scan.get("error") or "Unknown error"
            reasons.append(f"Required tool '{tool}' failed with error: {err_msg}")
        elif status == "skipped" and block_on_skipped:
            reasons.append(f"Required tool '{tool}' was skipped.")

    # 2. Evaluate all findings across all scans
    total_findings = 0
    for scan in scans:
        tool_name = scan.get("tool", "unknown")
        for finding in scan.get("findings", []):
            total_findings += 1
            severity = str(finding.get("severity", "UNKNOWN")).upper()
            category = str(finding.get("category", "")).lower()
            is_secret = (
                tool_name == "trufflehog"
                or "secret" in category
                or "password" in category
            )

            blocked_this_finding = False
            if is_secret and block_on_secret:
                blocked_this_finding = True
            elif severity == "UNKNOWN" and block_on_unknown:
                blocked_this_finding = True
            elif severity in blocking_severities:
                blocked_this_finding = True

            if blocked_this_finding:
                blocking_findings.append(
                    {
                        "tool": tool_name,
                        "rule_id": finding.get("rule_id"),
                        "severity": severity,
                        "file": finding.get("file"),
                        "line": finding.get("line"),
                        "message": finding.get("message"),
                        "recommendation": finding.get("recommendation"),
                    }
                )

    if blocking_findings:
        reasons.append(
            f"Detected {len(blocking_findings)} blocking security issue(s) violating policy."
        )

    decision = "BLOCKED" if reasons else "ALLOWED"

    return {
        "decision": decision,
        "allowed": decision == "ALLOWED",
        "policy_version": policy.get("policy_version", "1"),
        "total_findings": total_findings,
        "blocking_findings_count": len(blocking_findings),
        "reasons": reasons,
        "blocking_findings": blocking_findings,
    }


def write_github_summary(
    unified_report: Dict[str, Any], evaluation: Dict[str, Any], changed_files: List[str]
) -> None:
    summary_path = os.getenv("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return

    file_counts: Dict[str, int] = {}
    for bf in evaluation.get("blocking_findings", []):
        fname = bf.get("file") or "N/A"
        file_counts[fname] = file_counts.get(fname, 0) + 1

    all_files = sorted(set(changed_files) | set(file_counts.keys()))
    decision = evaluation["decision"]
    badge = "✅ ALLOWED" if decision == "ALLOWED" else "⛔ BLOCKED"

    lines = [
        f"## 🛡️ Jordan Cyber Knights — Security Gate Report ({badge})",
        "",
        f"- **Decision:** `{decision}`",
        f"- **Total Findings:** `{evaluation['total_findings']}` | **Blocking:** `{evaluation['blocking_findings_count']}`",
        f"- **Commit:** `{unified_report.get('commit_sha', '')[:7]}` on `{unified_report.get('branch', '')}`",
        "",
    ]

    if all_files:
        lines.extend([
            "### 📂 Per-File Status",
            "| File | Findings | Status |",
            "| :--- | :---: | :---: |",
        ])
        for fname in all_files:
            cnt = file_counts.get(fname, 0)
            status = "⛔ BLOCKED" if cnt > 0 else "✅ APPROVED"
            lines.append(f"| `{fname}` | {cnt} | {status} |")
        lines.append("")

    if evaluation["blocking_findings"]:
        lines.extend([
            "### 🔍 Blocking Issues & Recommended Fixes",
            "| Severity | Tool / Rule | File:Line | Issue | Recommended Fix |",
            "| :---: | :---: | :---: | :--- | :--- |",
        ])
        for bf in evaluation["blocking_findings"]:
            loc = f"{bf.get('file')}:{bf.get('line')}"
            issue = str(bf.get("message", "")).replace("|", "/")
            fix = str(bf.get("recommendation", "")).replace("|", "/")
            lines.append(
                f"| `{bf.get('severity')}` | `{bf.get('tool')}` / `{bf.get('rule_id')}` | `{loc}` | {issue} | {fix} |"
            )
        lines.append("")

    try:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write("\n".join(lines) + "\n")
    except Exception as exc:
        print(f"[policy_engine] Warning: Could not write GitHub summary ({exc}).")


def send_to_backend(backend_url: str, payload: Dict[str, Any]) -> None:
    if not backend_url:
        return
    try:
        endpoint = backend_url.rstrip("/") + "/api/reports"
        parsed = urllib.parse.urlparse(endpoint)
        if parsed.scheme not in ("http", "https"):
            print(
                f"[policy_engine] Warning: Rejected unsupported backend URL scheme '{parsed.scheme}'."
            )
            return

        req_data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=req_data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310
            print(f"[policy_engine] Report pushed to dashboard backend ({resp.status}).")
    except Exception as exc:
        print(
            f"[policy_engine] Warning: Could not push report to backend ({type(exc).__name__})."
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Jordan Cyber Knights Unified Report Aggregator & Policy Gate"
    )
    parser.add_argument("--policy", default="policy/policy.json", help="Policy JSON path")
    parser.add_argument("--custom", default="reports/custom.json", help="Custom analyzer report")
    parser.add_argument("--bandit", default="reports/bandit.json", help="Bandit report")
    parser.add_argument("--trufflehog", default="reports/secrets.json", help="TruffleHog report")
    parser.add_argument("--trivy", default="reports/trivy.json", help="Trivy report")
    parser.add_argument("--output", default="reports/unified_report.json", help="Final unified report")
    parser.add_argument("--backend-url", default=os.getenv("DASHBOARD_BACKEND_URL", ""), help="Backend URL")
    parser.add_argument("--run-id", default=os.getenv("GITHUB_RUN_ID", "local-run-1"))
    parser.add_argument("--repository", default=os.getenv("GITHUB_REPOSITORY", "mohamadkhsh2005-sys/jordan-cyber-knights-pipeline"))
    parser.add_argument("--commit-sha", default=os.getenv("GITHUB_SHA", "LOCAL_COMMIT_SHA"))
    parser.add_argument("--branch", default=os.getenv("GITHUB_REF_NAME", "main"))
    parser.add_argument("--author", default=os.getenv("GITHUB_ACTOR", "developer"))
    parser.add_argument("--commit-message", default=os.getenv("COMMIT_MESSAGE", "Code push"))

    args = parser.parse_args()

    with open(args.policy, "r", encoding="utf-8") as f:
        policy = json.load(f)

    scans = [
        parse_custom_analyzer(args.custom),
        parse_bandit(args.bandit),
        parse_trufflehog(args.trufflehog),
        parse_trivy(args.trivy),
    ]

    evaluation = evaluate_policy(scans, policy)

    changed_files: List[str] = []
    changed_list_path = "reports/changed_files.txt"
    if os.path.exists(changed_list_path):
        with open(changed_list_path, "r", encoding="utf-8") as cf:
            changed_files = [line.strip() for line in cf.read().splitlines() if line.strip()]

    unified_report = {
        "schema_version": "1",
        "run_id": args.run_id,
        "repository": args.repository,
        "commit_sha": args.commit_sha,
        "branch": args.branch,
        "author": args.author,
        "commit_message": args.commit_message,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "decision": evaluation["decision"],
        "changed_files": changed_files,
        "policy_evaluation": evaluation,
        "scans": scans,
    }

    out_dir = os.path.dirname(args.output)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(unified_report, f, indent=2, ensure_ascii=False)

    print("=" * 60)
    print(f"SECURITY GATE DECISION: {evaluation['decision']}")
    print(f"Total Findings: {evaluation['total_findings']} | Blocking: {evaluation['blocking_findings_count']}")
    for reason in evaluation["reasons"]:
        print(f" - {reason}")

    if evaluation["blocking_findings"]:
        print("-" * 60)
        print("BLOCKING FINDINGS DETAILS & REMEDIATION:")
        for i, bf in enumerate(evaluation["blocking_findings"], start=1):
            print(f"  {i}. [{bf.get('severity')}] ({bf.get('tool')}) {bf.get('rule_id')}")
            print(f"     File: {bf.get('file')}:{bf.get('line')}")
            print(f"     Issue: {bf.get('message')}")
            print(f"     Fix: {bf.get('recommendation')}")
    print("=" * 60)

    # Write clean visual report directly to GitHub Actions Summary tab
    write_github_summary(unified_report, evaluation, changed_files)

    # Send report to Manager Real-Time Dashboard
    send_to_backend(args.backend_url, unified_report)

    # Exit 1 blocks the GitHub Actions Pipeline / Pull Request merge
    return 0 if evaluation["allowed"] else 1


if __name__ == "__main__":
    sys.exit(main())