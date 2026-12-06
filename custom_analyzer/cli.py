from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyzer import build_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="custom_analyzer",
        description="Static AST security analyzer for Python files producing contract-compatible JSON reports.",
    )
    parser.add_argument("target", help="Path to a Python file or directory to analyze.")
    parser.add_argument(
        "-o",
        "--output",
        dest="output_path",
        default=None,
        help="Optional file path to write the JSON report (defaults to stdout).",
    )
    parser.add_argument("--run-id", default="local-run-1", help="Run identifier for the report.")
    parser.add_argument(
        "--repository",
        default="mohamadkhsh2005-sys/jordan-cyber-knights-pipeline",
        help="Repository name for the report.",
    )
    parser.add_argument("--commit-sha", default="HEAD", help="Commit SHA for the report.")
    parser.add_argument("--branch", default="custom-analyzer-ast", help="Branch name for the report.")

    args = parser.parse_args(argv)
    report = build_report(
        args.target,
        run_id=args.run_id,
        repository=args.repository,
        commit_sha=args.commit_sha,
        branch=args.branch,
    )

    serialized = json.dumps(report, indent=2)

    if args.output_path:
        out_file = Path(args.output_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(serialized + "\n", encoding="utf-8")
    else:
        print(serialized)

    scan = report["scans"][0]
    return 1 if scan["status"] == "error" else 0


if __name__ == "__main__":
    sys.exit(main())
