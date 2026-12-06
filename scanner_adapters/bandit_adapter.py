
import json
from pathlib import Path
import shutil
import subprocess

from scanner_adapters.models import hide_secrets, make_finding, make_result


def parse_bandit_report(report):
    out = []
    for item in report.get("results", []):
        out.append(make_finding(
            scanner="bandit",
            rule_id=item.get("test_id", "UNKNOWN"),
            severity=item.get("issue_severity", "MEDIUM"),
            file=item.get("filename", ""),
            line=item.get("line_number"),
            message=item.get("issue_text", ""),
            extra={"code": hide_secrets(item.get("code", ""))},
        ))
    return out


def run_bandit_scan(target):
    if not Path(target).exists():
        return make_result("bandit", target, "failed", error="Path not found")
    tool = shutil.which("bandit")
    if not tool:
        return make_result("bandit", target, "failed", error="Bandit not installed")

    proc = subprocess.run([tool, "-r", target, "-f", "json"], capture_output=True, text=True)
    if not proc.stdout:
        return make_result("bandit", target, "failed", error=proc.stderr or "Empty output")

    data = json.loads(proc.stdout)
    return make_result("bandit", target, "ok", findings=parse_bandit_report(data))