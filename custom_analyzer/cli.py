import argparse
import json
import os
import sys
from custom_analyzer.analyzer import run_scan


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Jordan Cyber Knights Custom Static Security Analyzer"
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to Python file or directory to analyze (default: current directory)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="custom_analyzer_report.json",
        help="Output JSON report path (default: custom_analyzer_report.json)",
    )
    parser.add_argument(
        "--run-id",
        default=os.getenv("GITHUB_RUN_ID", "local-run-1"),
        help="CI/CD Run ID",
    )
    parser.add_argument(
        "--repository",
        default=os.getenv(
            "GITHUB_REPOSITORY", "mohamadkhsh2005-sys/jordan-cyber-knights-pipeline"
        ),
        help="Repository name",
    )
    parser.add_argument(
        "--commit-sha",
        default=os.getenv("GITHUB_SHA", "LOCAL_COMMIT_SHA"),
        help="Git commit SHA",
    )
    parser.add_argument(
        "--branch",
        default=os.getenv("GITHUB_REF_NAME", "main"),
        help="Git branch name",
    )

    args = parser.parse_args()

    report = run_scan(
        target_path=args.target,
        run_id=args.run_id,
        repository=args.repository,
        commit_sha=args.commit_sha,
        branch=args.branch,
    )

    output_dir = os.path.dirname(args.output)
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    scan_result = report["scans"][0]
    print(
        f"[custom_analyzer] Status: {scan_result['status']} | "
        f"Findings: {len(scan_result['findings'])} | "
        f"Duration: {scan_result['duration_ms']}ms"
    )

    return 1 if scan_result["status"] == "error" else 0


if __name__ == "__main__":
    sys.exit(main())
